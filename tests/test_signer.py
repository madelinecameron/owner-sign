import base64
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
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
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Panel(OwnerSign):
    def setUp(self):
        super().setUp()
        files = [
            {
                "filename": "a<b>.txt", "status": "modified", "additions": 1, "deletions": 1, "changes": 2,
                "patch": "@@\n-old\n+<new>",
            },
            {"filename": "logo.png", "status": "added", "additions": 0, "deletions": 0, "changes": 0},
        ]
        self.pull = {
            "state": "open", "title": "Change <files>", "changed_files": 2, "additions": 1, "deletions": 1,
            "user": {"login": "agent"}, "base": {"ref": "main", "sha": "b" * 40, "repo": {"default_branch": "main"}}, "head": {"sha": self.reviewed},
        }
        self.write_files(files)
        self.write_pull()
        gh = self.root / "bin/gh"
        gh.write_text(
            f'#!/bin/sh\ncase "$*" in\n"pr view"*) printf "%s\\n" review;;\n'
            f"*/compare/{'b' * 40}...{self.reviewed}) cat '{self.root}/files.json';;\n"
            f"\"api --hostname github.com repos/\"*/pulls/7) cat '{self.root}/pull.json';;\n*) exit 1;;\nesac\n"
        )
        env = {
            **self.env, "OWNER_SIGN_LOGIN": LOGIN, "OWNER_SIGN_ORIGIN": PANEL, "OWNER_SIGN_PARENT": PARENT,
            "GIT_USER_NAME": "Test owner", "GIT_USER_EMAIL": "owner@example.invalid",
        }
        self.signer = signer.Signer(env, self.key, mock.Mock(**{"token.return_value": "app-token"}))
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

    def write_files(self, files):
        (self.root / "files.json").write_text(json.dumps({"files": files}))

    def write_pull(self):
        (self.root / "pull.json").write_text(json.dumps(self.pull))

    def ask(self, method="GET", path=None, body=None, login=LOGIN, origin=PANEL, dest="document"):
        connection = Unix(self.path)
        self.addCleanup(connection.close)
        headers = {"Tailscale-User-Login": login} if login else {}
        if dest:
            headers["Sec-Fetch-Dest"] = dest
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
        status, body, headers = self.ask(dest="iframe")
        self.assertEqual(status, 200)
        for text in ("Change &lt;files&gt;", "a&lt;b&gt;.txt", "+&lt;new&gt;", "No text diff", self.reviewed):
            self.assertIn(text, body)
        self.assertNotIn("<new>", body)
        self.assertIn(f"frame-ancestors {PARENT}", headers["Content-Security-Policy"])
        self.assertIsNone(headers["Access-Control-Allow-Origin"])

    def test_the_framed_panel_cannot_sign(self):
        for dest in ("iframe", None):
            _, body, _ = self.ask(dest=dest)
            self.assertNotIn("<form", body)
            self.assertIn(f"head={self.reviewed}", body)
            self.assertEqual(self.post(dest=dest)[0], 403)
        self.assertEqual(self.head(), self.reviewed)
        _, body, headers = self.ask()
        self.assertIn("<form", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_hidden_characters_are_shown(self):
        text = "@@\n+    # tidy\r    evil()\n+a\u2028-b\u202ec\u200b\u3164\ufe0f"
        self.assertEqual(
            signer.patch(text),
            '@@\n<span class="add">+    # tidy\\u000d    evil()</span>\n'
            '<span class="add">+a\\u2028-b\\u202ec\\u200b\\u3164\\ufe0f</span>',
        )
        self.pull["title"] = "Fix \u202etxt"
        self.write_pull()
        self.assertIn("Fix \\u202etxt", self.ask()[1])

    def test_files_not_fully_shown_are_named_above_the_button(self):
        whole = {"filename": "whole", "status": "modified", "additions": 1, "deletions": 0, "changes": 1, "patch": "@@\n+x"}
        cut = {**whole, "filename": "cut", "additions": 2, "changes": 2}
        long = {**whole, "filename": "long", "patch": "@@\n+" + "x" * signer.MOST_PATCH}
        mode = {**whole, "filename": "mode", "additions": 0, "changes": 0, "patch": None}
        moved = {**mode, "filename": "moved", "status": "renamed", "previous_filename": "old"}
        self.assertEqual([signer.complete(f) for f in (whole, cut, long, mode, moved)], [True, False, False, False, False])
        body = self.ask()[1]
        self.assertLess(body.index("<li>logo.png</li>"), body.index("<form"))
        self.assertNotIn("<li>a&lt;b", body)

    def test_only_the_default_branch_can_be_the_base(self):
        self.pull["base"]["ref"] = "prep"
        self.write_pull()
        status, body, _ = self.ask()
        self.assertEqual(status, 502)
        self.assertIn("default branch", body)
        self.assertNotIn("<form", body)

    def test_a_command_that_hangs_is_stopped_with_its_children(self):
        mark = self.root / "late"
        with mock.patch.object(signer, "SECONDS", 0.3):
            with self.assertRaisesRegex(signer.Refused, "too long"):
                self.signer.run("sh", "-c", f"(sleep 1; touch '{mark}') & wait", token="")
        time.sleep(1.2)
        self.assertFalse(mark.exists())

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

    def test_a_stranger_is_refused_before_the_body_arrives(self):
        connection = Unix(self.path)
        self.addCleanup(connection.close)
        connection.putrequest("POST", "/sign")
        connection.putheader("Content-Length", "100")
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 403)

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

    def test_only_a_signature_gets_a_token_that_can_write(self):
        self.ask()
        self.signer.app.token.assert_called_once_with("example/project", signer.READ)
        self.signer.app.token.reset_mock()
        self.assertEqual(self.post()[0], 200)
        self.signer.app.token.assert_called_once_with("example/project", signer.WRITE)

    def test_a_command_gets_the_app_token(self):
        self.signer.run("sh", "-c", 'test "$GH_TOKEN" = sample', token="sample")

    def test_no_token_means_no_button_and_no_signature(self):
        self.signer.app.token.side_effect = signer.Refused("not installed on example/project")
        status, body, _ = self.ask()
        self.assertEqual(status, 502)
        self.assertIn("not installed", body)
        self.assertNotIn("<form", body)
        self.assertEqual(self.post()[0], 409)
        self.assertEqual(self.head(), self.reviewed)

    def test_the_secrets_are_not_in_a_page(self):
        for _, body, _ in (self.ask(), self.post(), self.post("0" * 40)):
            self.assertNotIn("app-token", body)
            self.assertNotIn("PRIVATE KEY", body)
            self.assertNotIn(str(self.key), body)


class App(unittest.TestCase):
    def setUp(self):
        self.key = Path(self.enterContext(tempfile.TemporaryDirectory())) / "app.pem"
        self.openssl("genrsa", "-out", self.key, "2048")
        self.app = signer.App("12", self.key)
        self.asked = []

    def openssl(self, *args, text=None):
        subprocess.run(["openssl", *args], env={"PATH": os.environ["PATH"]}, input=text, check=True, capture_output=True)

    def answer(self, request, timeout):
        self.asked.append(request)
        if request.full_url.endswith("/installation"):
            return io.BytesIO(b'{"id": 34}')
        return io.BytesIO(b'{"token": "short-lived"}')

    def test_a_token_covers_one_repository(self):
        with mock.patch.object(signer.urllib.request, "urlopen", self.answer):
            self.assertEqual(self.app.token("example/project", signer.READ), "short-lived")
        find, mint = self.asked
        self.assertEqual(find.full_url, "https://api.github.com/repos/example/project/installation")
        self.assertEqual(mint.full_url, "https://api.github.com/app/installations/34/access_tokens")
        self.assertEqual(json.loads(mint.data), {"repositories": ["project"], "permissions": signer.READ})

    def test_the_app_key_signs_the_request(self):
        text, _, signature = self.app.jwt().rpartition(".")
        head, claims = (json.loads(base64.urlsafe_b64decode(part + "==")) for part in text.split("."))
        self.assertEqual(head["alg"], "RS256")
        self.assertEqual(claims["iss"], "12")
        self.assertLessEqual(claims["exp"] - claims["iat"], 600)
        public, signed = self.key.with_name("public.pem"), self.key.with_name("signature")
        self.openssl("rsa", "-in", self.key, "-pubout", "-out", public)
        signed.write_bytes(base64.urlsafe_b64decode(signature + "=="))
        self.openssl("dgst", "-sha256", "-verify", public, "-signature", signed, text=text.encode())

    def test_a_broken_key_is_a_refusal(self):
        self.key.write_text("not a key")
        with self.assertRaisesRegex(signer.Refused, "cannot use its App key"):
            self.app.token("example/project", signer.READ)

    def test_a_refusal_says_what_to_fix(self):
        for code, why in ((401, "App id and key"), (404, "not installed on example/project"), (422, "lacks a permission")):
            error = urllib.error.HTTPError("https://api.github.com", code, "", {}, io.BytesIO())
            with mock.patch.object(signer.urllib.request, "urlopen", side_effect=error):
                with self.assertRaisesRegex(signer.Refused, why):
                    self.app.token("example/project", signer.READ)


del OwnerSign

if __name__ == "__main__":
    unittest.main()
