#!/usr/bin/env python3
"""A signing panel for owner-sign, for a page the owner already uses.

It listens on a Unix socket behind `tailscale serve`, shows one pull request
and runs `owner-sign` when the owner presses Approve and sign. The signing key
and the GitHub App's key stay with this service's user. A request is served only when

- the peer of the socket is root, which is the local tailscaled;
- Tailscale names OWNER_SIGN_LOGIN as the sender (a tagged machine, such as an
  agent's, has no login);
- a signature is posted from this panel itself, in a window of its own.
  OWNER_SIGN_PARENT may embed the panel, but the embedded one has no button: a
  page can put a transparent frame under the owner's pointer.

Only a pull request into the default branch can be signed: a signature names
the pull request, whose base can be changed later.

A signature covers the exact commit the panel showed: `owner-sign` refuses a
branch that moved. A page that asks about one version adds &head=SHA, the start
of its commit, and the panel shows no other version.

The first start makes the signing key in STATE_DIRECTORY, so it never exists
anywhere else. It approves nothing until its public half is on a repository's
allowed-signers file.

It reaches GitHub as a GitHub App. Each token lasts an hour and covers one
repository, and only the one made for a signature can write.

Settings: OWNER_SIGN_LOGIN, OWNER_SIGN_ORIGIN (this panel), OWNER_SIGN_PARENT
(the embedding page), OWNER_SIGN_APP_ID, OWNER_SIGN_APP_KEY (the App's private
key as PEM, in double quotes; its line breaks may be written as \\n),
GIT_USER_NAME and GIT_USER_EMAIL. systemd sets RUNTIME_DIRECTORY and
STATE_DIRECTORY.
"""

import base64
import html
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

CLI = Path(__file__).resolve().parents[1] / "owner-sign"
REF = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
HEAD = re.compile(r"[0-9a-f]{7,40}")
MOST_BODY = 4096
MOST_PATCH = 60_000
SECONDS = 60
API = "https://api.github.com"
READ = {"contents": "read", "pull_requests": "read"}
WRITE = {"contents": "write", "pull_requests": "read", "workflows": "write"}
# Control, format (bidi, zero width), line and paragraph separators, and code
# points without a meaning.
HIDDEN = {"Cc", "Cf", "Zl", "Zp", "Cn", "Co", "Cs"}
# Letters and marks that show as nothing: Hangul fillers and variation selectors.
BLANK = {0x115F, 0x1160, 0x3164, 0xFFA0, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}
STYLE = """
:root{--ink:#181e27;--muted:#5a6575;--line:#dce0e4}
*{box-sizing:border-box}
body{margin:0;padding:16px 20px;font:15px/1.5 system-ui,sans-serif;color:var(--ink);background:#fff;overflow-wrap:anywhere}
h1{font-size:18px;margin:0}
p{margin:6px 0 12px;color:var(--muted);font-size:13px}
details{border-top:1px solid var(--line);padding:10px 0}
summary{cursor:pointer;color:#174acf;font-weight:560}
pre{margin:10px 0 0;padding:12px;max-height:420px;overflow:auto;white-space:pre-wrap;background:#20283a;color:#e8edf8;border-radius:6px;font:12px/1.6 monospace}
button,.button{display:inline-block;font:inherit;font-weight:560;color:#fff;background:#174acf;border:0;border-radius:6px;padding:10px 16px;cursor:pointer;text-decoration:none}
button:disabled{opacity:.5}
.warn{border:1px solid #e3b341;background:#fff8e1;border-radius:6px;padding:10px 14px;margin:0 0 14px}
.warn ul{margin:6px 0 0;padding-left:20px}
form p{margin:8px 0 14px}
.add{color:#8fe0b0}.del{color:#ffb0a8}
"""
TELL = """
const told = %s;
const tell = (more) => parent !== self && parent.postMessage({...told, height: document.documentElement.offsetHeight, ...more}, %s);
new ResizeObserver(() => tell()).observe(document.documentElement);
addEventListener("message", (e) => {
  if (e.origin === location.origin && e.data.signed && e.data.ref === told.ref) tell({signed: e.data.signed, head: e.data.head});
});
if (told.signed && opener) {
  opener.postMessage(told, location.origin);
  setTimeout(close, 1500);
}
const form = document.querySelector("form");
if (form) {
  const button = form.querySelector("button");
  let timer;
  const arm = () => {
    clearTimeout(timer);
    button.disabled = true;
    if (document.hasFocus()) timer = setTimeout(() => (button.disabled = false), 1000);
  };
  addEventListener("focus", arm);
  addEventListener("blur", arm);
  arm();
  form.addEventListener("submit", () => {
    removeEventListener("focus", arm);
    removeEventListener("blur", arm);
    button.textContent = "Signing\\u2026";
    setTimeout(() => (button.disabled = true));
  });
}
"""


class Refused(Exception):
    pass


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class App:
    """A GitHub App. key is the path of its private key."""

    def __init__(self, app_id, key):
        self.app_id = app_id
        self.key = key

    def jwt(self):
        now = int(time.time())
        claims = {"iat": now - 60, "exp": now + 540, "iss": self.app_id}
        text = ".".join(b64url(json.dumps(part).encode()) for part in ({"alg": "RS256", "typ": "JWT"}, claims))
        try:
            signed = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", self.key], input=text.encode(), capture_output=True, check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            raise Refused("The signer cannot use its App key.") from None
        return f"{text}.{b64url(signed.stdout)}"

    def ask(self, path, jwt, body=None):
        request = urllib.request.Request(
            API + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    def token(self, repo, permissions):
        """A token for repo alone, with these permissions."""
        jwt = self.jwt()
        try:
            installed = self.ask(f"/repos/{repo}/installation", jwt)["id"]
            body = {"repositories": [repo.split("/")[1]], "permissions": permissions}
            return self.ask(f"/app/installations/{installed}/access_tokens", jwt, body)["token"]
        except urllib.error.HTTPError as e:
            why = {
                401: "GitHub does not accept the signer's App id and key.",
                404: f"The signer's GitHub App is not installed on {repo}, or its App id is wrong.",
                422: "The signer's GitHub App lacks a permission it needs.",
            }.get(e.code, f"GitHub gave the signer no token: HTTP {e.code}.")
            raise Refused(why) from None
        except OSError:
            raise Refused("GitHub did not answer.") from None


class Signer:
    def __init__(self, env, key, app):
        self.app = app
        self.login = env["OWNER_SIGN_LOGIN"]
        self.origin = env["OWNER_SIGN_ORIGIN"]
        self.parent = env["OWNER_SIGN_PARENT"]
        name, email = env["GIT_USER_NAME"], env["GIT_USER_EMAIL"]
        self.env = {
            "PATH": env["PATH"],
            "HOME": str(Path(key).parent),
            "OWNER_SIGNING_KEY": str(key),
            "GIT_AUTHOR_NAME": name,
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": name,
            "GIT_COMMITTER_EMAIL": email,
        }

    def run(self, *args, token):
        process = subprocess.Popen(
            args, env={**self.env, "GH_TOKEN": token}, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            out, err = process.communicate(timeout=SECONDS)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise Refused("GitHub took too long. Check the pull request before you try again.") from None
        if process.returncode:
            raise Refused((err.strip().splitlines() or ["no reason given"])[-1])
        return out

    def api(self, path, token):
        return json.loads(self.run("gh", "api", "--hostname", "github.com", path, token=token))

    def pull(self, ref):
        repo, number = REF.fullmatch(ref).groups()
        token = self.app.token(repo, READ)
        pull = self.api(f"repos/{repo}/pulls/{number}", token)
        if pull["state"] != "open":
            raise Refused("This pull request is not open.")
        if pull["base"]["ref"] != pull["base"]["repo"]["default_branch"]:
            raise Refused("This pull request does not go into the default branch.")
        # Read by commit, so a push between the two reads cannot swap the files.
        base, head = pull["base"]["sha"], pull["head"]["sha"]
        files = self.api(f"repos/{repo}/compare/{base}...{head}", token).get("files", [])
        if len(files) != pull["changed_files"]:
            raise Refused("GitHub did not list every changed file. Read it on GitHub.")
        return pull, files

    def sign(self, ref, sha):
        token = self.app.token(ref.split("#")[0], WRITE)
        return self.run(str(CLI), ref, sha, token=token).split()[-1]


def plain(text):
    """text escaped, with each character that can hide or reorder text shown
    as its code. GitHub breaks lines at LF only; a browser also breaks at CR."""
    return html.escape(
        "".join(
            c
            if c in "\n\t" or unicodedata.category(c) not in HIDDEN and ord(c) not in BLANK
            else f"\\u{ord(c):04x}"
            for c in text
        )
    )


def patch(text):
    lines = []
    for line in text[:MOST_PATCH].split("\n"):
        kind = {"+": "add", "-": "del"}.get(line[:1])
        line = plain(line)
        lines.append(f'<span class="{kind}">{line}</span>' if kind else line)
    if len(text) > MOST_PATCH:
        lines.append("The rest of this file is on GitHub.")
    return "\n".join(lines)


def complete(file):
    """Whether the page shows every changed line of file."""
    text = file.get("patch")
    if not text or len(text) > MOST_PATCH:
        return False
    marks = [line[:1] for line in text.split("\n")]
    return (marks.count("+"), marks.count("-")) == (file["additions"], file["deletions"])


def show(ref, pull, files, action):
    """The page for one version of a pull request. action is the form that
    signs it, or the link to the page that has the form."""
    missing = [plain(f["filename"]) for f in files if not complete(f)]
    out = [
        f"<h1>{plain(pull['title'])}</h1>",
        f"<p>{plain(ref)} by {plain(pull['user']['login'])} into {plain(pull['base']['ref'])}"
        f" · {pull['head']['sha'][:12]} · {len(files)} files, +{pull['additions']} −{pull['deletions']}</p>",
    ]
    if missing:
        out.append(
            '<div class="warn"><b>Not fully shown here. Read on GitHub before you sign:</b><ul>'
            + "".join(f"<li>{name}</li>" for name in missing)
            + "</ul></div>"
        )
    out.append("<p>File modes and symbolic links are not marked here.</p>")
    out.append(action)
    for file in files:
        name = plain(file["filename"])
        if file.get("previous_filename"):
            name = f"{plain(file['previous_filename'])} → {name}"
        body = patch(file["patch"]) if file.get("patch") else "No text diff. The file is binary, too large, or only its mode or name changed."
        out.append(
            f"<details><summary>{name} <small>{plain(file['status'])} +{file['additions']} −{file['deletions']}</small>"
            f"</summary><pre>{body}</pre></details>"
        )
    return "".join(out)


def sign_form(ref, sha):
    return (
        f'<form method="post" action="/sign"><input type="hidden" name="ref" value="{html.escape(ref)}">'
        f'<input type="hidden" name="sha" value="{sha}"><button disabled>Approve and sign</button>'
        "<p>Signs exactly this version. A later push needs a new signature.</p></form>"
    )


def sign_link(ref, sha):
    return (
        f'<a class="button" href="/?{html.escape(urlencode({"ref": ref, "head": sha}))}" target="_blank" rel="opener">'
        "Review and sign</a><p>Opens the signer in its own window.</p>"
    )


def handler(signer):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def address_string(self):
            return "tailscale-serve"

        def allowed(self):
            peer = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            _, uid, _ = struct.unpack("3i", peer)
            if uid or self.headers.get_all("Tailscale-User-Login", []) != [signer.login]:
                return False
            own = self.headers.get_all("Origin", []) == [signer.origin]
            return self.command == "GET" or own and self.alone()

        def alone(self):
            """Whether the browser shows this page in a window of its own."""
            return self.headers.get_all("Sec-Fetch-Dest", []) == ["document"]

        def page(self, status, body, **told):
            nonce = secrets.token_urlsafe(16)
            framed_by = "'none'" if self.alone() else signer.parent
            script = TELL % (json.dumps(told).replace("<", "\\u003c"), json.dumps(signer.parent))
            data = (
                f'<!doctype html><html lang="en"><meta charset="utf-8"><title>Sign</title><style nonce="{nonce}">{STYLE}'
                f'</style><body>{body}<script nonce="{nonce}">{script}</script>'
            ).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
                f"form-action 'self'; base-uri 'none'; frame-ancestors {framed_by}",
            )
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, status, reason, **told):
            self.page(status, f"<h1>Not signed</h1><p>{plain(reason)}</p>", refused=True, **told)

        def do_GET(self):
            url = urlsplit(self.path)
            if not self.allowed():
                self.send_error(403)
                return
            query = parse_qs(url.query, keep_blank_values=True)
            ref = query.get("ref", [""])[0]
            head = query.get("head", [None])[0]
            if url.path != "/" or not REF.fullmatch(ref) or head is not None and not HEAD.fullmatch(head):
                self.refuse(404, "Expected /?ref=OWNER/REPO%23PR, and &head=SHA for one version.")
                return
            try:
                pull, files = signer.pull(ref)
                if not pull["head"]["sha"].startswith(head or ""):
                    self.refuse(409, "This pull request has a newer version than the one you were asked about.",
                                ref=ref, moved=True)
                    return
                action = (sign_form if self.alone() else sign_link)(ref, pull["head"]["sha"])
                self.page(200, show(ref, pull, files, action), ref=ref)
            except Refused as e:
                self.refuse(502, str(e), ref=ref)

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if not self.allowed() or not 0 <= size <= MOST_BODY:
                self.close_connection = True
                self.send_error(403)
                return
            body = self.rfile.read(size)
            form = parse_qs(body.decode(errors="replace"))
            ref, sha = (form.get(k, [""])[0] for k in ("ref", "sha"))
            if self.path != "/sign" or not REF.fullmatch(ref) or not SHA.fullmatch(sha):
                self.refuse(400, "Expected a pull request and a full commit SHA.")
                return
            try:
                signed = signer.sign(ref, sha)
            except Refused as e:
                print(f"signer: {ref} at {sha} not signed: {e}", file=sys.stderr)
                self.refuse(409, str(e), ref=ref)
                return
            print(f"signer: {ref} at {sha} signed as {signed}", file=sys.stderr)
            self.page(200, f"<h1>Signed</h1><p>{html.escape(ref)} at {signed[:12]}</p>", ref=ref, signed=signed, head=sha)

    return Handler


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def signing_key(state):
    key = Path(state) / "ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner-sign panel", "-f", key], check=True)
    return key


def main():
    os.umask(0o077)
    key = signing_key(os.environ["STATE_DIRECTORY"])
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    app_key = runtime / "app.pem"
    app_key.write_text(os.environ["OWNER_SIGN_APP_KEY"].replace("\\n", "\n"))
    app = App(os.environ["OWNER_SIGN_APP_ID"], app_key)
    app.jwt()  # a key that does not work stops the service here
    signer = Signer(os.environ, key, app)
    path = runtime / "sock"
    path.unlink(missing_ok=True)
    with Server(str(path), handler(signer)) as server:
        print(f"signer: serving {path}")
        server.serve_forever()


if __name__ == "__main__":
    main()
