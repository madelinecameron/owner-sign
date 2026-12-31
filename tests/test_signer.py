import http.client
import json
from pathlib import Path
import re
import socket
import sys
import threading
import unittest
from unittest import mock
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import signer  # noqa: E402
from test_owner_sign import REF, OwnerSign  # noqa: E402

LOGIN = "owner@example.invalid"
PANEL = "https://signer.example.invalid"
PARENT = "https://desk.example.invalid"


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=20)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


class Panel(OwnerSign):
    def setUp(self):
        super().setUp()
        files = [
            {"filename": "a<b>.txt", "status": "modified", "additions": 1, "deletions": 1, "patch": "@@\n-old\n+<new>"},
            {"filename": "logo.png", "status": "added", "additions": 0, "deletions": 0},
        ]
        self.pull = {
            "state": "open", "title": "Change <files>", "changed_files": 2, "additions": 1, "deletions": 1,
            "user": {"login": "agent"}, "base": {"ref": "main"}, "head": {"sha": self.reviewed},
        }
        (self.root / "files.json").write_text(json.dumps([files]))
        self.write_pull()
        gh = self.root / "bin/gh"
        gh.write_text(
            f'#!/bin/sh\ncase "$*" in\n"pr view"*) printf "%s\\n" review;;\n'
            f"*/files*) cat '{self.root}/files.json';;\napi*) cat '{self.root}/pull.json';;\n*) exit 1;;\nesac\n"
        )
        env = {
            **self.env, "OWNER_SIGN_LOGIN": LOGIN, "OWNER_SIGN_ORIGIN": PANEL, "OWNER_SIGN_PARENT": PARENT,
            "GH_TOKEN": "token", "GIT_USER_NAME": "Test owner", "GIT_USER_EMAIL": "owner@example.invalid",
        }
        self.signer = signer.Signer(env, self.key)
        self.signer.env["GIT_CONFIG_NOSYSTEM"] = "1"
        self.path = str(self.root / "sock")
        self.server = signer.Server(self.path, signer.handler(self.signer))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.enterContext(mock.patch.object(signer.struct, "unpack", lambda *a: (1, self.uid, 1)))
        self.enterContext(mock.patch.object(signer.BaseHTTPRequestHandler, "log_message", lambda *a: None))
        self.enterContext(mock.patch.object(signer, "print", lambda *a, **k: None, create=True))
        self.uid = 0
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def write_pull(self):
        (self.root / "pull.json").write_text(json.dumps(self.pull))

    def ask(self, method="GET", path=None, body=None, login=LOGIN, origin=PANEL):
        connection = Unix(self.path)
        self.addCleanup(connection.close)
        headers = {"Tailscale-User-Login": login} if login else {}
        if method == "POST" and origin:
            headers["Origin"] = origin
        connection.request(method, path or "/?ref=" + quote(REF, safe=""), body, headers)
        response = connection.getresponse()
        return response.status, response.read().decode(), response.headers

    def post(self, sha=None, ref=REF, **over):
        return self.ask("POST", "/sign", urlencode({"ref": ref, "sha": sha or self.reviewed}), **over)

    def head(self):
        return self.run_command("git", "--git-dir", str(self.remote), "rev-parse", "review").stdout.strip()

    def test_the_panel_shows_the_change_escaped(self):
        status, body, headers = self.ask()
        self.assertEqual(status, 200)
        for text in ("Change &lt;files&gt;", "a&lt;b&gt;.txt", "+&lt;new&gt;", "No text diff", self.reviewed):
            self.assertIn(text, body)
        self.assertNotIn("<new>", body)
        self.assertIn(f"frame-ancestors {PARENT}", headers["Content-Security-Policy"])
        self.assertIsNone(headers["Access-Control-Allow-Origin"])

    def test_the_owner_signs_the_commit_shown(self):
        status, body, _ = self.post()
        self.assertEqual(status, 200, body)
        signed = re.search(r'"signed": "([0-9a-f]{40})"', body)[1]
        self.assertEqual(self.head(), signed)
        self.git("fetch", "-q", str(self.remote), "review")
        self.cli("--verify", REF, signed, str(self.signers))

    def test_only_the_version_asked_about_is_shown(self):
        path = "/?ref=" + quote(REF, safe="") + "&head="
        status, body, _ = self.ask(path=path + self.reviewed[:8])
        self.assertEqual(status, 200)
        self.assertIn("Approve and sign", body)
        other = "0" * 8 if self.reviewed[0] != "0" else "1" * 8
        status, body, _ = self.ask(path=path + other)
        self.assertEqual(status, 409)
        self.assertIn('"moved": true', body)
        self.assertNotIn("<form", body)
        self.assertEqual(self.ask(path=path)[0], 404)

    def test_the_key_is_made_once_and_private(self):
        state = self.root / "state"
        state.mkdir()
        key = signer.signing_key(state)
        made = key.read_bytes()
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(signer.signing_key(state).read_bytes(), made)

    def test_a_moved_branch_is_not_signed(self):
        old = self.reviewed
        self.git("commit", "-q", "--allow-empty", "-m", "Later push")
        self.git("push", "-q", str(self.remote), "review")
        head = self.head()
        status, body, _ = self.post(old)
        self.assertEqual(status, 409)
        self.assertIn("pull request moved", body)
        self.assertEqual(self.head(), head)

    def test_only_the_owner_through_tailscale_gets_in(self):
        for over in ({"login": None}, {"login": "agent@example.invalid"}):
            self.assertEqual(self.ask(**over)[0], 403)
            self.assertEqual(self.post(**over)[0], 403)
        self.uid = 1000
        self.assertEqual(self.ask()[0], 403)
        self.assertEqual(self.post()[0], 403)
        self.assertEqual(self.head(), self.reviewed)

    def test_only_the_panel_itself_can_post(self):
        for origin in (None, PARENT, "https://evil.example.invalid", "null"):
            self.assertEqual(self.post(origin=origin)[0], 403)
        self.assertEqual(self.head(), self.reviewed)

    def test_bad_input_is_refused(self):
        for ref, sha in (("--help", None), (REF + "\n", None), (REF, "abc"), (REF, "--verify")):
            self.assertEqual(self.post(sha, ref)[0], 400)
        self.assertEqual(self.ask(path="/?ref=x")[0], 404)
        self.assertEqual(self.ask("POST", "/sign", "x" * 4097)[0], 403)

    def test_a_closed_or_partly_listed_pull_request_has_no_button(self):
        for change, text in (({"changed_files": 3}, "every changed file"), ({"state": "closed"}, "not open")):
            self.pull = {**self.pull, **change}
            self.write_pull()
            status, body, _ = self.ask()
            self.assertEqual(status, 502)
            self.assertIn(text, body)
            self.assertNotIn("<form", body)
            self.assertIn('"refused": true', body)

    def test_the_secrets_are_not_in_a_page(self):
        for _, body, _ in (self.ask(), self.post(), self.post("0" * 40)):
            self.assertNotIn("PRIVATE KEY", body)
            self.assertNotIn(str(self.key), body)


del OwnerSign

if __name__ == "__main__":
    unittest.main()
