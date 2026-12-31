# owner-sign spec

## What it is

`owner-sign` is a single Bash script (`owner-sign` at the repo root) that
records an owner's approval of a GitHub pull request as an SSH-signed Git
commit, and verifies that approval in CI.

It is for a repository where people and automation share one GitHub account,
so GitHub's own review cannot record a separate approval (see `README.md`).

## Who uses it

- **The owner (signer)** runs `owner-sign --init` once to create a signing key,
  then `owner-sign OWNER/REPO#PR REVIEWED_SHA` after reviewing a pull request.
- **CI in the target repository** runs `owner-sign --verify` from the example
  workflow `examples/owner-signature.yml`, which the owner copies to
  `.github/workflows/owner-signature.yml` and makes a required check.
- **Contributors to this repository** change the script and its tests and run
  `make verify`.

## What it does

The script has three modes (`usage()` in `owner-sign`):

### `owner-sign --init`

If no file exists at the key path, creates an ed25519 key pair with
`ssh-keygen`: the private key at the key path and the public key at
`<path>.pub`. `ssh-keygen` asks for the passphrase. It then prints the public
key's type and base64 fields (`owner-sign:46-54`). The key path is `OWNER_SIGNING_KEY`, or
`${XDG_CONFIG_HOME:-$HOME/.config}/owner-signing/ed25519` when that is unset.

### `owner-sign OWNER/REPO#PR REVIEWED_SHA`

1. Checks the arguments: `OWNER/REPO#PR` and a full 40-character lowercase SHA.
2. Asks `gh pr view` on github.com for the pull request's head branch. The
   pull request must be open and from a branch in the same repository.
3. Fetches that branch into a temporary bare repository and stops if its head
   is not `REVIEWED_SHA` ("review the new head first").
4. Creates an empty commit (same tree as `REVIEWED_SHA`, with `REVIEWED_SHA` as
   its only parent) signed with the SSH key. Its message is
   `chore: approve OWNER/REPO#PR` with the trailer `Owner-approved: OWNER/REPO#PR`.
5. Pushes it to the branch with `--force-with-lease` against `REVIEWED_SHA`.

### `owner-sign --verify OWNER/REPO#PR HEAD_SHA ALLOWED_SIGNERS`

Passes when `HEAD_SHA`:

- has exactly one parent;
- has the same tree as that parent;
- has the trailer `Owner-approved: OWNER/REPO#PR`;
- has an SSH signature that `git verify-commit` accepts against the
  `ALLOWED_SIGNERS` file (OpenSSH allowed-signers format), with
  `gpg.minTrustLevel=fully` and the GPG and X.509 programs disabled.

It prints `OWNER/REPO#PR approved at HEAD_SHA` on success (`owner-sign:34`)
and exits nonzero on failure. The message on failure comes from the script
(`owner-sign: ...`, exit 1, `owner-sign:10-13`), from Git (for example a
`HEAD_SHA` missing from the local repository, exit 128), or from usage (exit
2) for a wrong argument count (`owner-sign:40`).

### Example CI workflow

`examples/owner-signature.yml` runs on `pull_request_target`, checks out the
default branch (`github.sha`), fetches `refs/pull/<n>/head` as Git data,
confirms it matches the event's head SHA and that the head repo is the base
repo, then runs `owner-sign --verify` with `.github/owner-signers` from the
default branch. The job is named `owner signature`.

## Behaviour the tests pin

`tests/test_owner_sign.py` (Python `unittest`, with a stub `gh` and a local
bare remote) covers:

- an approval keeps the reviewed files and verifies;
- a stale review (branch moved) is refused;
- an approval for a different PR number fails verification;
- a new commit on top of an approval fails verification;
- a signature from a key not in allowed-signers fails verification;
- an approval commit that changes files fails verification.

## Checking a change

`make verify` runs `make conventions` (see `docs/conventions.md`), then
`bash -n owner-sign` and `python3 -B -m unittest discover -s tests -v`, and
writes
`.verify/summary.md` plus one log per step in `.verify/`. `make verify-full`
runs the same steps. The `Tests` workflow (`.github/workflows/test.yml`) runs
only the syntax check and the tests on push and pull request.

Requirements, from `README.md`: Git 2.34+, OpenSSH 8.8+, Bash and an
authenticated `gh` for signing; Python 3.11+, Git, Bash and OpenSSH for the
tests.

## What it is not

- Not a GitHub review or GitHub App: it records approval as a commit and relies
  on a required status check.
- Not for fork pull requests: signing and the example workflow both refuse a
  head from another repository.
- Not for GitHub Enterprise Server: the script calls `gh` with
  `GH_HOST=github.com` and pushes to `https://github.com/...`.
- Not a key manager: `--init` creates one key pair and leaves passphrase,
  agent and storage choices to the owner (`owner-sign:46-54`, `README.md`,
  "Install").
- Not a branch-protection tool: the owner sets up the required check, rulesets
  and the `.github/owner-signers` file by hand (`README.md`, "Set up the
  check").

## Open questions

- Whether the project versions or releases the script. `README.md` installs it
  by copying the file.
