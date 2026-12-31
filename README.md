# owner-sign

Approve a reviewed GitHub pull request with a dedicated SSH signing key. The
CLI adds an empty signed commit directly above the commit you reviewed. CI can
check the signature, pull request number, and file tree on each new head.

This is useful when people and automation use the same GitHub account and
GitHub's normal review cannot record a separate approval. It works with GitHub
pull requests opened from branches in the same repository.

## Install

Use Git 2.34 or newer with SSH signature support, OpenSSH 8.8 or newer, Bash,
and the GitHub CLI. Authenticate `gh` to GitHub.com as a user with permission
to push to the pull request branch, and configure your Git committer identity.

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 owner-sign "$HOME/.local/bin/owner-sign"
owner-sign --init
```

The key defaults to `~/.config/owner-signing/ed25519` and can be set with
`OWNER_SIGNING_KEY`. Use a dedicated key with a passphrase and a signing
environment you control. A signature proves possession of that key. Keep the
key and any ability to use it away from automated sessions, including access
through an unlocked SSH agent.

## Set up the check

1. Put `owner-sign` at the target repository root and copy
   `examples/owner-signature.yml` to `.github/workflows/owner-signature.yml`.
2. Put your public key in `.github/owner-signers` on the protected default
   branch. Use one [OpenSSH allowed-signers entry][allowed-signers] per signer.
   For example, prefix the public key printed by `owner-sign --init` with
   `maintainer namespaces="git" `.
3. Open a demo PR from a branch in that repository. Confirm `owner signature`
   fails on the unsigned head. Review the changes, copy the full SHA of the head
   you reviewed, then run the command below. Confirm the check passes on the
   new signed head.
4. Require the `owner signature` check from GitHub Actions on the default
   branch. Require pull requests and up-to-date branches, and restrict direct
   pushes and ruleset bypass. Confirm the merge box blocks an unsigned head
   before relying on the check. The reference workflow targets regular PRs.

```sh
owner-sign 'OWNER/REPO#42' REVIEWED_COMMIT_SHA
```

Use the canonical GitHub owner and repository spelling. If the branch has
moved, review the new head before signing again. New commits require a new
signature. For a fork contribution, move the reviewed change to a branch in
the target repository and open a pull request from that branch.

The example runs the verifier and reads its allowed-signers file from the
default branch. It fetches the PR commit as Git data and never checks it out.
Keep the default branch, workflow, and Actions configuration under maintainer
control. This example assumes that the people and automation in the repository
cannot independently issue the required check. For a stronger boundary, use a
required workflow from a separately managed repository or an independent check
publisher whose credentials are reserved for the verifier.
If you revoke a signer, refresh or supersede pending approvals before merging.

## Local verification

From a Git checkout containing the approval commit and with a trusted
allowed-signers file:

```sh
bash /path/to/owner-sign --verify 'OWNER/REPO#42' HEAD_SHA /path/to/allowed-signers
```

To check a change to this repository, run `make verify`. It checks the
conventions in `docs/conventions.md`, checks the script's syntax, runs the
test suite, and writes a summary and per-step logs to `.verify/`. The first
run installs the pinned ast-grep and Qlty into `.tools/`.

The test suite needs Python 3.11 or newer, Git, Bash, and OpenSSH. It generates
disposable keys and uses a local Git remote.

[allowed-signers]: https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS
