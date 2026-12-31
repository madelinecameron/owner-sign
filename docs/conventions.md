# Conventions

How this repo does its recurring things. `make conventions` checks the ones a
rule can express (rule files in `rules/`); `make verify` runs it first.

## Module layout

The tool is one Bash script, `owner-sign`, at the repository root, so a target
repository can copy it next to its workflow. Its tests are one Python file,
`tests/test_owner_sign.py`, and `examples/owner-signature.yml` is the reference
CI workflow that calls `owner-sign --verify`. The script defines its helpers
first (`usage`, `die`, `validate`, `verify`) and runs the command at top level.

## Config and environment

The script reads its one setting, the signing key path, in a single line:
`OWNER_SIGNING_KEY`, else `$XDG_CONFIG_HOME/owner-signing/ed25519`, else
`$HOME/.config/owner-signing/ed25519` (`owner-sign:46`). Everything else comes
from arguments, which `validate` checks with regular expressions before use
(`owner-sign:15`).

Git settings the script relies on are passed per command with `git -c`, not
written to a config file: the verifier's trust settings (`owner-sign:31`) and
the signing settings (`owner-sign:80`).

## GitHub access

The script talks to GitHub through the `gh` CLI with `GH_HOST=github.com`
(`owner-sign:65`) and through `git` with `gh auth git-credential` as the
credential helper (`owner-sign:74`). It has no HTTP client of its own.

## Output, errors and exit codes

- Results go to stdout with `printf` (`owner-sign:34`, `owner-sign:82`).
  Rule `printf-not-echo`.
- Failures go through `die 'message'`, which prints `owner-sign: message` to
  stderr and exits 1 (`owner-sign:10`). Checks are written as
  `condition || die '...'` (`owner-sign:16`). Rule `exit-1-through-die`.
- Wrong arguments print the usage to stderr and exit 2 (`owner-sign:40`).
- The script runs under `set -euo pipefail` (`owner-sign:2`), so an unchecked
  failing command also stops it.

There is no logger; the script's output is these lines.

## Temporary state and data

The script keeps state in Git, not in files of its own. It works in a bare
repository made with `mktemp -d` and removed by an `EXIT` trap
(`owner-sign:71`), and runs Git there through the `g` wrapper with
`git -C "$tmp"` (`owner-sign:74`). There is no database.

## Tests

- Tests use the standard library's `unittest` and run with
  `python3 -B -m unittest discover -s tests` (`Makefile`, `verify_fast`).
  Rule `tests-use-unittest`.
- Each test builds its own world in a `tempfile.TemporaryDirectory`: a bare
  local remote, a fresh SSH key and a stub `gh` on `PATH`
  (`tests/test_owner_sign.py:13`). Git is pointed at the local remote with
  `url.<remote>.insteadOf` in the test's own `HOME`.
- Commands run through `run_command`, which passes `env=self.env`
  (`tests/test_owner_sign.py:48`). Rule `subprocess-run-passes-env`.
  The tests build that dict instead of changing `os.environ`. Rule
  `no-environ-mutation`.
- A test of a refusal calls with `check=False`, then asserts a nonzero exit
  code and a phrase from the `die` message
  (`tests/test_owner_sign.py:77`).

## Deprecated APIs

The repo keeps no list of deprecated commands or flags; see the open
questions.

## Checks

- `make conventions` runs the ast-grep rules in `rules/` (pinned in
  `requirements-conventions.txt`) and fails on a finding that is not in
  `.conventions-baseline`. It then runs `qlty smells` against
  `origin/main`, which reports duplication and complexity and does not fail
  the step. Its log is `.verify/conventions.log`.
- After fixing or deliberately accepting findings, `make conventions-baseline`
  rewrites the baseline from the current findings.
- `owner-sign` has no file extension, so `sgconfig.yml` maps it to Bash with
  `languageGlobs`. Add a new script there to put it under the Bash rules.

## Open questions

- Deprecated APIs: should the script avoid particular Git or OpenSSH options
  (for example, to keep the Git 2.34 and OpenSSH 8.8 minimums in `README.md`)?
  No rule checks this.
