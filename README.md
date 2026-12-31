# owner-sign

Let coding agents open pull requests on your repos while keeping human sign-off for sensitive changes.

When you and your agents share a GitHub account (or use an automation token with push access), GitHub's built-in "Approve" button stops being useful. You can't approve your own PR, and anything holding your token can approve a PR without you.

`owner-sign` solves this with a dedicated SSH signing key that lives only on your machine. After you review a PR, you run one command to push an empty, SSH-signed approval commit on top of the exact commit you reviewed. CI verifies the signature, checks that it names the right PR and didn't change any files, and lets the PR merge.

You can require a signature on every PR, or wire `owner-sign --verify` into a path filter or classifier in CI so routine agent PRs merge automatically while sensitive changes wait for your signature.

## How it works

```mermaid
sequenceDiagram
    participant Agent
    participant GitHub as GitHub PR + CI
    participant You as You (signing key)

    Agent->>GitHub: Opens PR at commit abc123
    GitHub-->>GitHub: Check runs (always, or when flagged sensitive)
    GitHub-->>Agent: Fails: no valid owner signature
    You->>GitHub: Reviews diff at abc123
    You->>GitHub: owner-sign 'owner/repo#42' abc123...
    Note right of You: Pushes empty SSH-signed commit for #42
    GitHub-->>GitHub: Verifies signature, PR number, unchanged tree
    GitHub-->>Agent: Check passes, ready to merge
```

If anyone pushes another commit after you sign, your approval commit is no longer at `HEAD`, so the check fails again until you review and sign the new commit.

## Install

Requires Git 2.34+, OpenSSH 8.8+, Bash, and the [GitHub CLI (`gh`)](https://cli.github.com/) authenticated to `github.com` as a user who can push to PR branches (with your Git `user.name` and `user.email` set).

Install the script on the machine you review from and create a signing key:

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 owner-sign "$HOME/.local/bin/owner-sign"
owner-sign --init
```

`owner-sign --init` generates an `ed25519` key at `~/.config/owner-signing/ed25519` (override with `OWNER_SIGNING_KEY`), asks for a passphrase, and prints the public key.

Keep this key off agent machines. Use a dedicated key with a passphrase on a machine you control, and don't leave it loaded in an unlocked `ssh-agent` that automated sessions can reach.

## Signing a PR

Review the PR diff, copy the full 40-character SHA of the head commit you reviewed, and run:

```sh
owner-sign 'owner/repo#42' 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b
```

On success, it prints the new signed head SHA:

```text
owner/repo#42 approved at 4e07408562bedb8b60ce05c1decfe3ad16b72230
```

Here is what it does:

1. Confirms the PR is open and comes from a branch in the same repository (not a fork).
2. Fetches the PR branch into a temporary bare repo and stops if `HEAD` has moved since you reviewed it.
3. Creates an empty commit with the same file tree, the message `chore: approve owner/repo#42`, and the trailer `Owner-approved: owner/repo#42`, signed with your SSH key.
4. Pushes it with `--force-with-lease` against the reviewed commit so a concurrent push won't be overwritten.

Use the exact GitHub `OWNER/REPO` spelling.

## Setting up a repository

### Option 1: Require a signature on every PR

1. Copy `owner-sign` to the root of your target repository and copy `examples/owner-signature.yml` to `.github/workflows/owner-signature.yml`.
2. Add your public key to `.github/owner-signers` on the protected default branch using the [OpenSSH allowed-signers format][allowed-signers], one line per signer:

   ```text
   owner namespaces="git" ssh-ed25519 AAAA...
   ```

   Replace `ssh-ed25519 AAAA...` with the line printed by `owner-sign --init`.

3. Open a test PR from a branch in the repo and confirm the `owner signature` check fails on the unsigned head. Review it, run `owner-sign`, and confirm the check passes on the signed head.
4. In GitHub branch protection or rulesets for the default branch:
   - Require the `owner signature` status check from GitHub Actions.
   - Require pull requests and up-to-date branches before merging.
   - Block direct pushes and ruleset bypasses.
   - Confirm the merge button actually blocks an unsigned PR before relying on it.

### Option 2: Require a signature only on sensitive PRs

`owner-sign` is just the signing and verification tool. It does not ship a classifier of its own; `examples/owner-signature.yml` checks every PR unconditionally.

To let routine agent PRs merge without waiting on you, call `owner-sign --verify` from your own CI check after a path filter or classifier:

- If your rules or classifier say the PR is low-risk (for example, docs or routine app code), exit `0` and skip verification.
- If the PR touches sensitive paths (auth, CI workflows, infra, billing) or your classifier flags it as sensitive, run:

  ```sh
  bash owner-sign --verify "$REPO#$PR" "$HEAD_SHA" .github/owner-signers
  ```

Keep your classifier, policy config, `owner-sign`, and `.github/owner-signers` on the protected default branch so a PR can't weaken the rules that check it.

## Security model and limits

- **Untrusted PR code is never checked out.** `examples/owner-signature.yml` runs on `pull_request_target`, checks out the default branch to read `owner-sign` and `.github/owner-signers`, and fetches the PR head only as Git data.
- **No replay or silent edits.** `--verify` checks that the head commit has a single parent, an identical tree to that parent (zero file changes), the exact `Owner-approved: OWNER/REPO#PR` trailer, and a valid SSH signature from `.github/owner-signers` (with GPG and X.509 disabled).
- **Same-repo branches on GitHub.com only.** Both the CLI and the example workflow reject fork PRs. To approve a fork contribution, move the reviewed change onto a branch in the target repository first.
- **Branch protection boundary.** The example workflow assumes agents and automation can't push to the default branch, edit Actions workflows, or forge the `owner signature` check. For a stronger boundary, run verification from a required workflow in a separate repository or from an independent check publisher whose credentials automation can't use.
- **Revoking a key.** Removing a key from `.github/owner-signers` only affects future check runs. Re-run checks or supersede pending PRs signed by a revoked key before merging.

## Local verification and development

To verify an approval commit locally against a trusted `allowed-signers` file:

```sh
bash /path/to/owner-sign --verify 'owner/repo#42' HEAD_SHA /path/to/allowed-signers
```

To check changes to this repository:

```sh
make verify
```

`make verify` checks the repo conventions (`docs/conventions.md`), checks Bash syntax, runs the unit tests, and writes logs to `.verify/`. On the first run it installs pinned versions of `ast-grep` and `qlty` into `.tools/`.

The test suite needs Python 3.11+, Git 2.34+, OpenSSH 8.8+, and Bash. It generates disposable keys and uses a local bare Git remote.

[allowed-signers]: https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS
