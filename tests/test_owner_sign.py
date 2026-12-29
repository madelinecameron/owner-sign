import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "owner-sign"
REF = "example/project#7"


class OwnerSign(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.root / "work"
        self.remote = self.root / "remote.git"
        self.key = self.root / "key"
        self.signers = self.root / "allowed-signers"
        bindir = self.root / "bin"
        bindir.mkdir()
        gh = bindir / "gh"
        gh.write_text('#!/bin/sh\n[ "$1 $2" = "pr view" ] || exit 1\nprintf "%s\\n" review\n')
        gh.chmod(0o755)
        self.env = {
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test owner",
            "GIT_AUTHOR_EMAIL": "owner@example.invalid",
            "GIT_COMMITTER_NAME": "Test owner",
            "GIT_COMMITTER_EMAIL": "owner@example.invalid",
            "OWNER_SIGNING_KEY": str(self.key),
        }
        self.run_command("git", "init", "-q", "--bare", str(self.remote))
        self.run_command("git", "init", "-q", "-b", "review", str(self.repo))
        self.run_command(
            "git", "config", "--global", f"url.{self.remote}.insteadOf", "https://github.com/example/project.git"
        )
        self.run_command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key))
        self.signers.write_text('owner namespaces="git" ' + self.key.with_suffix(".pub").read_text())
        self.git("commit", "-q", "--allow-empty", "-m", "Initial commit")
        (self.repo / "change.txt").write_text("Reviewed change\n")
        self.git("add", "change.txt")
        self.git("commit", "-qm", "Change files")
        self.reviewed = self.git("rev-parse", "HEAD")
        self.git("push", "-q", str(self.remote), "review")

    def run_command(self, *args, cwd=None, check=True):
        result = subprocess.run(args, cwd=cwd, env=self.env, text=True, capture_output=True)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return result

    def git(self, *args):
        return self.run_command("git", *args, cwd=self.repo).stdout.strip()

    def cli(self, *args, check=True):
        return self.run_command("bash", str(CLI), *args, cwd=self.repo, check=check)

    def approve(self):
        self.cli(REF, self.reviewed)
        self.git("fetch", str(self.remote), "review")
        return self.git("rev-parse", "FETCH_HEAD")

    def verify(self, head, ref=REF, check=True):
        return self.cli("--verify", ref, head, str(self.signers), check=check)

    def test_approves_reviewed_files_and_verifies_signature(self):
        head = self.approve()
        self.assertEqual(self.git("rev-parse", f"{head}^"), self.reviewed)
        self.assertEqual(self.git("diff", self.reviewed, head), "")
        self.verify(head)

    def test_refuses_stale_review(self):
        self.git("commit", "-q", "--allow-empty", "-m", "Update pull request")
        self.git("push", "-q", str(self.remote), "review")
        result = self.cli(REF, self.reviewed, check=False)
        self.assertIn("pull request moved", result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_refuses_approval_for_another_pull_request(self):
        result = self.verify(self.approve(), ref="example/project#8", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("approval must name", result.stderr)

    def test_a_new_commit_requires_a_new_approval(self):
        self.git("switch", "--detach", self.approve())
        self.git("commit", "-q", "--allow-empty", "-m", "Update pull request")
        result = self.verify(self.git("rev-parse", "HEAD"), check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_refuses_signature_from_an_untrusted_key(self):
        other_key = self.root / "other"
        self.run_command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other_key))
        self.signers.write_text("other " + other_key.with_suffix(".pub").read_text())
        result = self.verify(self.approve(), check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires a trusted SSH signature", result.stderr)

    def test_refuses_approval_that_changes_the_reviewed_files(self):
        (self.repo / "change.txt").write_text("Unreviewed change\n")
        self.git("add", "change.txt")
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                 "commit", "-qS", "-m", "Approve", "-m", f"Owner-approved: {REF}")
        result = self.verify(self.git("rev-parse", "HEAD"), check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("leave the reviewed files intact", result.stderr)


if __name__ == "__main__":
    unittest.main()
