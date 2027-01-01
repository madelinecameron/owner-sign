import base64
import contextlib
import hashlib
import html
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import signer  # noqa: E402

LOGIN = "owner@example.invalid"
HOST = "signer.example.invalid"
PANEL = f"https://{HOST}"
PARENT = "https://desk.example.invalid"
REF = "example/project#7"
HEAD = "a" * 40
BASE = "b" * 40


class Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=20)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class SoftPasskey:
    """A passkey in software. use() returns what a browser posts after navigator.credentials.get."""

    def __init__(self, directory):
        self.key = Path(directory) / "passkey.pem"
        self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key)
        self.spki = self.openssl("ec", "-in", self.key, "-pubout", "-outform", "DER")

    def openssl(self, *args, data=None):
        return subprocess.run(["openssl", *args], input=data, env={"PATH": os.environ["PATH"]}, check=True, capture_output=True).stdout

    def line(self):
        return signer.signer_line(base64.b64encode(self.spki), HOST, signer.APPROVAL)

    def use(self, challenge, flags=5, host=HOST, origin=PANEL, extensions=b""):
        client = json.dumps(
            {"type": "webauthn.get", "challenge": signer.b64url(challenge), "origin": origin, "crossOrigin": False},
            separators=(",", ":"),
        ).encode()
        seen = hashlib.sha256(host.encode()).digest() + bytes([flags]) + struct.pack(">I", 9) + extensions
        signature = self.openssl("dgst", "-sha256", "-sign", self.key, data=seen + hashlib.sha256(client).digest())
        parts = {"authenticator": seen, "client": client, "signature": signature}
        return {name: base64.b64encode(part).decode() for name, part in parts.items()}


class Panel(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.passkey = SoftPasskey(self.root)
        self.files = [
            {
                "filename": "a<b>.txt", "status": "modified", "additions": 1, "deletions": 1, "changes": 2,
                "patch": "@@\n-old\n+<new>",
            },
            {"filename": "logo.png", "status": "added", "additions": 0, "deletions": 0, "changes": 0},
        ]
        self.pull = {
            "number": 7, "state": "open", "title": "Change <files>", "changed_files": 2, "additions": 1, "deletions": 1,
            "user": {"login": "agent"}, "head": {"sha": HEAD},
            "base": {"ref": "main", "sha": BASE, "repo": {"default_branch": "main", "full_name": "example/project"}},
        }
        self.trusted = {"example/project": self.passkey.line() + "\n"}
        self.comments = []
        self.app = mock.Mock(**{"token.side_effect": lambda repo, permissions: f"app-token {repo}"})
        self.app.ask.side_effect = self.github
        env = {
            "OWNER_SIGN_LOGIN": LOGIN, "OWNER_SIGN_ORIGIN": PANEL, "OWNER_SIGN_PARENT": PARENT,
            "OWNER_SIGN_SIGNERS": "example/policy",
        }
        self.path = str(self.root / "sock")
        self.server = signer.Server(self.path, signer.handler(signer.Signer(env, self.app)))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.enterContext(mock.patch.object(signer.BaseHTTPRequestHandler, "log_message", lambda *a: None))
        self.enterContext(mock.patch.object(signer, "print", lambda *a, **k: None, create=True))
        self.uid = 0
        self.enterContext(mock.patch.object(signer, "peer_uid", lambda connection: self.uid))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def github(self, path, token, body=None):
        repo = re.match(r"/repos/([^/]+/[^/]+)/", path)[1]
        self.assertEqual(token, f"app-token {repo}")
        if path == "/repos/example/project/pulls/7":
            return self.pull
        if path == f"/repos/example/project/compare/{BASE}...{HEAD}":
            return {"files": self.files}
        if path == f"/repos/{repo}/contents/{signer.SIGNERS}" and repo in self.trusted:
            return {"content": base64.encodebytes(self.trusted[repo].encode()).decode()}
        if path == "/repos/example/project/issues/7/comments" and body:
            self.comments.append(body["body"])
            return {"html_url": "https://github.com/example/project/pull/7#issuecomment-1"}
        raise urllib.error.HTTPError(path, 404, "", {}, io.BytesIO())

    def ask(self, method="GET", path=None, body=None, login=LOGIN, origin=PANEL, dest="document", site="same-origin"):
        connection = Unix(self.path)
        self.addCleanup(connection.close)
        headers = {"Tailscale-User-Login": login} if login else {}
        if dest:
            headers["Sec-Fetch-Dest"] = dest
        if site:
            headers["Sec-Fetch-Site"] = site
        if method == "POST" and origin:
            headers["Origin"] = origin
        # A refusal can arrive before the body is sent.
        with contextlib.suppress(BrokenPipeError):
            connection.request(method, path or "/?ref=" + quote(REF, safe=""), body, headers)
        response = connection.getresponse()
        return response.status, response.read().decode(), response.headers

    def message(self, sha=HEAD):
        return signer.approval("example/project", 7, "main", sha)

    def post(self, sha=HEAD, ref=REF, used=None, **over):
        used = used or self.passkey.use(signer.challenge(signer.APPROVAL, self.message(sha)))
        return self.ask("POST", "/sign", urlencode({"ref": ref, "sha": sha, **used}), **over)

    def refused(self, answer, reason, status=409):
        self.assertEqual(answer[0], status, answer[1])
        self.assertIn(reason, html.unescape(answer[1]))
        self.assertEqual(self.comments, [])

    def test_a_window_another_page_opened_has_no_button(self):
        self.assertIn("<form", self.ask(site="none")[1])
        _, body, _ = self.ask(site="same-site")
        self.assertNotIn("<form", body)
        self.assertIn(f"head={HEAD}", body)

    def test_another_site_costs_no_github_call(self):
        for site in ("cross-site", None):
            status, body, _ = self.ask(site=site)
            self.assertEqual(status, 200)
            self.assertNotIn("<form", body)
            self.assertIn('target="_blank"', body)
        self.app.token.assert_not_called()

    def test_a_broken_trusted_line_is_passed_over(self):
        broken = f"owner-pr {signer.KEY_TYPE.decode()} AAAAA\n"
        self.trusted["example/project"] = broken + self.passkey.line() + "\n"
        self.assertEqual(self.post()[0], 200)

    def test_the_panel_shows_the_change_escaped(self):
        status, body, headers = self.ask(dest="iframe")
        self.assertEqual(status, 200)
        for text in ("Change &lt;files&gt;", "a&lt;b&gt;.txt", "+&lt;new&gt;", "No text diff", HEAD):
            self.assertIn(text, body)
        self.assertNotIn("<new>", body)
        self.assertIn(f"frame-ancestors {PARENT}", headers["Content-Security-Policy"])
        self.assertIsNone(headers["Access-Control-Allow-Origin"])

    def test_the_framed_panel_can_sign(self):
        _, body, headers = self.ask(dest="iframe", site="same-site")
        self.assertIn('<form method="post" action="/sign"', body)
        self.assertIn('target="_blank"', body)
        self.assertLess(body.index('<section id="ask">'), body.index("<h1>"))
        self.assertLess(body.index("</form>"), body.index("</section>"))
        self.assertIn(f"frame-ancestors {PARENT}", headers["Content-Security-Policy"])
        status, body, headers = self.post(dest="iframe")
        self.assertEqual(status, 200)
        self.assertIn(f'"head": "{HEAD}"', body)
        self.assertIn(f"frame-ancestors {PARENT}", headers["Content-Security-Policy"])
        self.assertEqual(len(self.comments), 1)

    def test_only_a_frame_or_a_window_can_sign(self):
        for dest in (None, "embed", "object", "empty"):
            self.assertNotIn("<form", self.ask(dest=dest)[1])
            self.assertEqual(self.post(dest=dest)[0], 403)
        self.assertEqual(self.ask("POST", "/passkey", "", dest="iframe")[0], 403)
        self.assertEqual(self.comments, [])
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
        self.files[:] = [{**cut, "filename": f"cut{n}"} for n in range(5)]
        self.pull["changed_files"] = 5
        body = self.ask()[1]
        self.assertEqual(body.count("<li>cut"), signer.MOST_NAMED)
        self.assertIn("<li>and 2 more, named below</li>", body)

    def test_only_the_default_branch_can_be_the_base(self):
        self.pull["base"]["ref"] = "prep"
        status, body, _ = self.ask()
        self.assertEqual(status, 502)
        self.assertIn("default branch", body)
        self.assertNotIn("<form", body)
        self.refused(self.post(), "default branch")

    def test_the_owner_approves_the_commit_shown(self):
        signed = re.search(r'data-challenge="([^"]+)"', self.ask()[1])[1]
        status, body, _ = self.post(used=self.passkey.use(base64.b64decode(signed)))
        self.assertEqual(status, 200, body)
        self.assertIn(f'"head": "{HEAD}"', body)
        self.assertIn('"signed": "https://github.com/', body)
        (comment,) = self.comments
        prefix = f"Owner approval: {HEAD}\n\n```text\n"
        self.assertTrue(comment.startswith(prefix) and comment.endswith("\n```"))
        (self.root / "signature").write_text(comment[len(prefix):-4] + "\n")
        (self.root / "signers").write_text(self.passkey.line() + "\n")
        for message, good in ((self.message(), True), (self.message("c" * 40), False)):
            result = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", self.root / "signers", "-I", "owner-pr", "-n", "owner-pr-approval",
                 "-s", self.root / "signature"], env={"PATH": os.environ["PATH"]}, input=message, capture_output=True,
            )
            self.assertEqual(result.returncode == 0, good, result.stderr)

    def test_a_passkey_that_signed_something_else_approves_nothing(self):
        right = signer.challenge(signer.APPROVAL, self.message())
        for used in (
            self.passkey.use(signer.challenge(signer.APPROVAL, self.message("c" * 40))),
            self.passkey.use(signer.challenge(signer.APPROVAL, signer.approval("example/project", 8, "main", HEAD))),
            self.passkey.use(signer.challenge(signer.TRIAL, self.message())),
            self.passkey.use(right, host="other.example.invalid"),
            self.passkey.use(right, origin="https://other.example.invalid"),
        ):
            self.refused(self.post(used=used), "not on the repository's list")

    def test_a_passkey_must_check_who_uses_it(self):
        used = self.passkey.use(signer.challenge(signer.APPROVAL, self.message()), flags=1)
        self.refused(self.post(used=used), "did not check that it was you")

    def test_browser_extensions_are_part_of_the_signature(self):
        used = self.passkey.use(signer.challenge(signer.APPROVAL, self.message()), flags=0x85, extensions=b"\xa0")
        self.assertEqual(self.post(used=used)[0], 200)

    def test_only_a_trusted_passkey_counts(self):
        other = SoftPasskey(self.enterContext(tempfile.TemporaryDirectory()))
        for lines in (
            "",
            "laptop " + self.passkey.line().partition(" ")[2],
            self.passkey.line().replace("owner-pr-approval", "git"),
            other.line(),
        ):
            self.trusted["example/project"] = lines + "\n"
            self.refused(self.post(), "not on the repository's list")
        self.trusted["example/project"] = other.line() + "\n" + self.passkey.line() + "\n"
        self.assertEqual(self.post()[0], 200)

    def test_a_repository_without_a_list_uses_the_policy_repository(self):
        self.trusted = {"example/policy": self.trusted["example/project"]}
        self.assertEqual(self.post()[0], 200)

    def test_an_own_list_wins_over_the_policy_repository(self):
        self.trusted = {"example/policy": self.trusted["example/project"], "example/project": ""}
        self.refused(self.post(), "not on the repository's list")

    def test_no_list_approves_nothing(self):
        self.trusted = {}
        self.refused(self.post(), "example/policy has no")

    def test_broken_passkey_answers_are_refused(self):
        good = self.passkey.use(signer.challenge(signer.APPROVAL, self.message()))
        for broken in ({}, {**good, "client": "?"}, {**good, "authenticator": "AAAA"}):
            self.refused(self.post(used=broken or {"x": "y"}), "no passkey signature")
        for der in (b"", b"0", b"\x30\x02\x02\x09", bytes(70)):
            with self.assertRaises(signer.Refused):
                signer.ecdsa(der)

    def test_a_passkey_is_tried_before_its_line_is_shown(self):
        _, body, headers = self.ask(path="/passkey")
        self.assertIn("Create a passkey", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        signed = base64.b64decode(re.search(r'data-challenge="([^"]+)"', body)[1])
        key = base64.b64encode(self.passkey.spki).decode()
        status, body, _ = self.ask("POST", "/passkey", urlencode({"key": key, **self.passkey.use(signed)}))
        self.assertEqual(status, 200, body)
        self.assertIn(self.passkey.line(), html.unescape(body))
        other = self.passkey.use(signer.challenge(signer.APPROVAL, b""))
        self.refused(self.ask("POST", "/passkey", urlencode({"key": key, **other})), "could not be checked")
        for bad in ("", "AAAA", "?"):
            self.refused(self.ask("POST", "/passkey", urlencode({"key": bad, **self.passkey.use(signed)})), "P-256")
        self.assertEqual(self.ask(path="/passkey", dest="iframe")[0], 404)
        self.app.token.assert_not_called()

    def test_only_the_version_asked_about_is_shown(self):
        path = "/?ref=" + quote(REF, safe="") + "&head="
        status, body, _ = self.ask(path=path + HEAD[:8])
        self.assertEqual(status, 200)
        self.assertIn("Approve with passkey", body)
        other = "0" * 8 if HEAD[0] != "0" else "1" * 8
        status, body, _ = self.ask(path=path + other)
        self.assertEqual(status, 409)
        self.assertIn('"moved": true', body)
        self.assertNotIn("<form", body)
        self.assertEqual(self.ask(path=path)[0], 404)

    def test_a_moved_branch_is_not_approved(self):
        self.pull["head"]["sha"] = "c" * 40
        self.refused(self.post(), "pull request moved")

    def test_only_the_owner_through_tailscale_gets_in(self):
        for over in ({"login": None}, {"login": "agent@example.invalid"}):
            self.assertEqual(self.ask(**over)[0], 403)
            self.assertEqual(self.post(**over)[0], 403)
        self.uid = 1000
        self.assertEqual(self.ask()[0], 403)
        self.assertEqual(self.post()[0], 403)
        self.assertEqual(self.comments, [])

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
        self.assertEqual(self.comments, [])

    def test_bad_input_is_refused(self):
        for ref, sha in (("--help", HEAD), (REF + "\n", HEAD), (REF, "abc"), (REF, "--verify")):
            self.assertEqual(self.post(sha, ref)[0], 400)
        self.assertEqual(self.ask(path="/?ref=x")[0], 404)
        self.assertEqual(self.ask("POST", "/sign", "x" * (signer.MOST_BODY + 1))[0], 403)

    def test_a_closed_or_partly_listed_pull_request_has_no_button(self):
        for change, text in (({"changed_files": 3}, "every changed file"), ({"state": "closed"}, "not open")):
            self.pull = {**self.pull, **change}
            status, body, _ = self.ask()
            self.assertEqual(status, 502)
            self.assertIn(text, body)
            self.assertNotIn("<form", body)
            self.assertIn('"refused": true', body)

    def test_only_an_approval_gets_a_token_that_can_comment(self):
        self.ask()
        self.app.token.assert_called_once_with("example/project", signer.READ)
        self.assertNotIn("write", signer.READ.values())
        self.app.token.reset_mock()
        self.assertEqual(self.post()[0], 200)
        self.app.token.assert_called_once_with("example/project", signer.WRITE)
        self.assertEqual(signer.WRITE["contents"], "read")

    def test_no_token_means_no_button_and_no_approval(self):
        self.app.token.side_effect = signer.Refused("not installed on example/project")
        answer = self.ask()
        self.refused(answer, "not installed", 502)
        self.assertNotIn("<form", answer[1])
        self.refused(self.post(), "not installed")

    def test_the_app_token_is_not_in_a_page(self):
        for _, body, _ in (self.ask(), self.post(), self.post("0" * 40)):
            self.assertNotIn("app-token", body)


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

    def test_an_app_that_can_do_more_is_named(self):
        for extra, want in (({}, []), ({"contents": "write", "workflows": "write"}, ["contents: write", "workflows: write"])):
            installed = [{"permissions": {"metadata": "read", **signer.WRITE}}, {"permissions": {**signer.READ, **extra}}]
            with mock.patch.object(self.app, "ask", return_value=installed):
                self.assertEqual(self.app.excess(), want)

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


if __name__ == "__main__":
    unittest.main()
