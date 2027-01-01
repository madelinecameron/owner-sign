# owner-sign

Let coding agents open pull requests on your repos while keeping human sign-off for sensitive changes.

When you and your agents share a GitHub account (or use an automation token with push access), GitHub's built-in "Approve" button stops being useful. You can't approve your own PR, and anything holding your token can approve a PR without you.

`owner-sign` solves this with a dedicated SSH signing key that lives only on your machine. After you review a PR, you run one command to push an empty, SSH-signed approval commit on top of the exact commit you reviewed. CI verifies the signature, checks that it names the right PR and didn't change any files, and lets the PR merge.

You can require a signature on every PR, or use one of the classifier workflows in `examples/` so routine agent PRs merge on their own while sensitive changes wait for your signature.

## How it works

![A change to auth/login.py blocks merging until owner-sign pushes an empty signed commit and the owner signature check passes.](docs/demo.gif)

The demo uses a local signing key and a simulated GitHub PR. The `owner signature` check verifies the commit against your repository's allowed signers independently of GitHub's Verified badge.

```mermaid
sequenceDiagram
    participant Agent
    participant GitHub as GitHub PR + CI
    participant You as You (signing key)

    Agent->>GitHub: Opens PR at commit abc123
    GitHub-->>GitHub: Check runs (all PRs, path rules, or classifier)
    GitHub-->>Agent: Fails if sensitive and unsigned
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

## Approving from a web page

`server/` is an optional page that shows a pull request and lets you approve it with a passkey, so you can approve from a dashboard you already use and from any device that has the passkey. It posts your signed approval as a comment. The branch does not change, so the reviews and checks on it still count.

- The passkey stays in your password manager or device. The host holds no signing key.
- An approval is an SSH signature over the repository, the pull request number, the default branch and the exact commit. It is worth nothing on another pull request or commit. To take one back, push a new commit or request changes: deleting the comment is not enough, because someone may have a copy.
- The page reaches GitHub as a GitHub App of yours, not as your account. Give the App Contents read and Pull requests write, no webhook, and install it on the repositories you approve for. The page does not start while the App has any other permission. Each token lasts an hour and covers one repository.
- It listens on a Unix socket behind `tailscale serve` and answers only your Tailscale login. A tagged machine has no login, so it gets 403. Every process on a machine without a tag counts as you, so give each machine that runs agents a tag.
- A browser lets every page on the same host name ask for the passkey, whatever its port. Your CI must check that the signature came from your page (below).
- The button shows in a window you opened from the page itself or from the address bar, and inside the dashboard that frames it (`OWNER_SIGN_PARENT`). The dashboard's frame needs `allow="publickey-credentials-get ORIGIN"` with the page's origin.
- Inside the dashboard the button works only while the browser confirms that nothing covers, fades or shrinks the pull request's name, commit and the button, and only while your mouse moves over the page for a second and then clicks. A keyboard, a touch or a mouse that stopped first has to press twice: the first press names the pull request. Chrome and Edge can confirm what is visible. Other browsers show a link that opens the page in its own window.
- The file list and the diffs inside the dashboard are not protected: a dashboard that someone took over can cover them, or swap pages between two presses. Use the window when you do not trust the dashboard.
- It approves only a pull request into the default branch, and lists the files it cannot show in full.

Someone who controls the host cannot approve without you, but can show you one pull request while you approve another. Deploy it to a host you trust.

To set it up:

1. Put the settings listed at the top of `server/signer.py` in `/srv/owner-sign/app.env` and run `server/install.sh` as root.
2. Open `/passkey` on the page, make a passkey and try it.
3. Add the line it prints to `.github/owner-signers` on the default branch.

The passkey belongs to the page's host name. A page on another host name needs a new one.

Your CI decides what an approval allows. It reads the comment, which is `Owner approval: HEAD_SHA`, an empty line and the signature in a `text` block, and checks it against the list on the default branch:

```sh
printf 'owner-pr-approval-v1\n%s\n%s\n%s\n%s\n' OWNER/REPO PR BASE HEAD_SHA |
  ssh-keygen -Y verify -f owner-signers -I owner-pr -n owner-pr-approval -s signature
```

`ssh-keygen` does not check which page asked or whether the passkey verified you. Read both from the signature: in a `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` signature the flags byte must have bits 1 and 4, and the origin must be `OWNER_SIGN_ORIGIN`. `ssh-keygen` also ignores text after the `END` line: refuse a signature that has any.

The example workflows below check signed commits only.

## Setting up a repository

All three example workflows create the same `owner signature` status check on your protected default branch. Pick the one that matches how strict you want to be:

| Example workflow | Requires `owner-sign` when | Extra setup |
| --- | --- | --- |
| [`examples/owner-signature.yml`](examples/owner-signature.yml) | Every PR | None |
| [`examples/owner-signature-paths.yml`](examples/owner-signature-paths.yml) | PR touches a path matching `.github/sensitive-paths` | Copy [`examples/sensitive-paths`](examples/sensitive-paths) to `.github/sensitive-paths` |
| [`examples/owner-signature-classifier.yml`](examples/owner-signature-classifier.yml) | PR touches gate files or an LLM classifier flags the diff as sensitive | Set `CLASSIFIER_API_KEY` secret (and optional `CLASSIFIER_API_URL` / `CLASSIFIER_MODEL` variables) |

### 1. Add `owner-sign`, your signers file, and one workflow

1. Copy `owner-sign` to the root of your target repository.
2. Add your public key to `.github/owner-signers` on the default branch using the [OpenSSH allowed-signers format][allowed-signers], one line per signer:

   ```text
   owner namespaces="git" ssh-ed25519 AAAA...
   ```

   Replace `ssh-ed25519 AAAA...` with the line printed by `owner-sign --init`.

3. Copy one of the workflows from `examples/` to `.github/workflows/owner-signature.yml`:

   - **Every PR (`examples/owner-signature.yml`):** verifies `owner-sign` on every pull request head. Simplest option when you want to sign off on everything.
   - **Path-based classifier (`examples/owner-signature-paths.yml`):** also copy [`examples/sensitive-paths`](examples/sensitive-paths) to `.github/sensitive-paths` and edit the globs for your repo (auth, migrations, infra, etc.). The workflow diffs `BASE_SHA...HEAD_SHA` with `--no-renames` (so renaming a sensitive file out of the way still triggers it), skips verification when no sensitive paths match, and fails closed if `.github/sensitive-paths` is missing or empty. The gate files themselves (`owner-sign`, `.github/owner-signers`, `.github/sensitive-paths`, `.github/workflows/*`) always require a signature.
   - **LLM diff classifier (`examples/owner-signature-classifier.yml`):** catches sensitive changes that path rules miss (for example, a security or billing change inside regular app code). Add a `CLASSIFIER_API_KEY` repo secret; it calls any OpenAI-compatible Chat Completions endpoint (`CLASSIFIER_API_URL`, default OpenAI) with `CLASSIFIER_MODEL` (default `gpt-4.1-mini`). To keep it safe and cheap:
     - If `HEAD` already has a valid owner signature, it passes immediately without calling the API.
     - Protected gate files (`owner-sign`, `.github/owner-signers`, `.github/workflows/*`) always require a signature and can never be waived by the model.
     - Oversized diffs (over 60 KB), API errors, missing keys, or unexpected responses all fail closed and require `owner-sign`.

### 2. Test it and enforce branch protection

1. Open a test PR from a branch in the repo (touching a sensitive file if using a classifier workflow) and confirm the `owner signature` check fails.
2. Review the diff, run the `owner-sign` command printed in the check log, and confirm `owner signature` turns green.
3. In GitHub branch protection or rulesets for the default branch:
   - Require the `owner signature` status check from GitHub Actions.
   - Require pull requests and up-to-date branches before merging.
   - Block direct pushes and ruleset bypasses.
   - Confirm the merge button actually blocks an unsigned PR before relying on it.

## Security model and limits

- **Untrusted PR code is never checked out.** All example workflows run on `pull_request_target`, check out the default branch to read `owner-sign`, `.github/owner-signers`, and any policy files, and fetch the PR head only as Git data.
- **No replay or silent edits.** `--verify` checks that the head commit has a single parent, an identical tree to that parent (zero file changes), the exact `Owner-approved: OWNER/REPO#PR` trailer, and a valid SSH signature from `.github/owner-signers` (with GPG and X.509 disabled).
- **Same-repo branches on GitHub.com only.** Both the CLI and the example workflows reject fork PRs. To approve a fork contribution, move the reviewed change onto a branch in the target repository first.
- **Keep classifier policy on the default branch.** Treat any LLM classifier as a convenience filter, not a hard security boundary: an attacker-controlled diff is untrusted text. Pair it with deterministic path rules for critical files, and always fail closed on errors or large diffs.
- **Branch protection boundary.** The example workflows assume agents and automation can't push to the default branch, edit Actions workflows, or forge the `owner signature` check. For a stronger boundary, run verification from a required workflow in a separate repository or from an independent check publisher whose credentials automation can't use.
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
