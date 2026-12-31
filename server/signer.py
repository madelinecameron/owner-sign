#!/usr/bin/env python3
"""A signing panel for owner-sign, for a page the owner already uses.

It listens on a Unix socket behind `tailscale serve`, shows one pull request
and runs `owner-sign` when the owner presses Approve and sign. The signing key
and the GitHub token stay with this service's user. A request is served only when

- the peer of the socket is root, which is the local tailscaled;
- Tailscale names OWNER_SIGN_LOGIN as the sender (a tagged machine, such as an
  agent's, has no login);
- a signature is posted from this panel itself, not from the page that embeds
  it. OWNER_SIGN_PARENT may embed the panel and nothing else.

A signature covers the exact commit the panel showed: `owner-sign` refuses a
branch that moved. A page that asks about one version adds &head=SHA, the start
of its commit, and the panel shows no other version.

The first start makes the signing key in STATE_DIRECTORY, so it never exists
anywhere else. It approves nothing until its public half is on a repository's
allowed-signers file.

Settings: OWNER_SIGN_LOGIN, OWNER_SIGN_ORIGIN (this panel), OWNER_SIGN_PARENT
(the embedding page), GH_TOKEN, GIT_USER_NAME and GIT_USER_EMAIL. systemd sets
RUNTIME_DIRECTORY and STATE_DIRECTORY.
"""

import html
import json
import os
import re
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CLI = Path(__file__).resolve().parents[1] / "owner-sign"
REF = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
HEAD = re.compile(r"[0-9a-f]{7,40}")
MOST_BODY = 4096
MOST_PATCH = 60_000
STYLE = """
:root{--ink:#181e27;--muted:#5a6575;--line:#dce0e4}
*{box-sizing:border-box}
body{margin:0;padding:16px 20px;font:15px/1.5 system-ui,sans-serif;color:var(--ink);background:#fff;overflow-wrap:anywhere}
h1{font-size:18px;margin:0}
p{margin:6px 0 12px;color:var(--muted);font-size:13px}
details{border-top:1px solid var(--line);padding:10px 0}
summary{cursor:pointer;color:#174acf;font-weight:560}
pre{margin:10px 0 0;padding:12px;max-height:420px;overflow:auto;background:#20283a;color:#e8edf8;border-radius:6px;font:12px/1.6 monospace}
button{font:inherit;font-weight:560;color:#fff;background:#174acf;border:0;border-radius:6px;padding:10px 16px;cursor:pointer}
form p{margin:8px 0 14px}
.add{color:#8fe0b0}.del{color:#ffb0a8}
"""
TELL = """
const tell = (more) => parent.postMessage({...%s, height: document.documentElement.offsetHeight, ...more}, %s);
new ResizeObserver(() => tell()).observe(document.documentElement);
document.querySelector("form")?.addEventListener("submit", (e) => {
  const button = e.target.querySelector("button");
  button.textContent = "Signing\\u2026";
  setTimeout(() => (button.disabled = true));
});
"""


class Refused(Exception):
    pass


class Signer:
    def __init__(self, env, key):
        self.login = env["OWNER_SIGN_LOGIN"]
        self.origin = env["OWNER_SIGN_ORIGIN"]
        self.parent = env["OWNER_SIGN_PARENT"]
        name, email = env["GIT_USER_NAME"], env["GIT_USER_EMAIL"]
        self.env = {
            "PATH": env["PATH"],
            "HOME": str(Path(key).parent),
            "GH_TOKEN": env["GH_TOKEN"],
            "OWNER_SIGNING_KEY": str(key),
            "GIT_AUTHOR_NAME": name,
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": name,
            "GIT_COMMITTER_EMAIL": email,
        }

    def run(self, *args):
        result = subprocess.run(args, env=self.env, text=True, capture_output=True, timeout=60)
        if result.returncode:
            raise Refused((result.stderr.strip().splitlines() or ["no reason given"])[-1])
        return result.stdout

    def api(self, path, *args):
        return json.loads(self.run("gh", "api", "--hostname", "github.com", path, *args))

    def pull(self, ref):
        repo, number = REF.fullmatch(ref).groups()
        pull = self.api(f"repos/{repo}/pulls/{number}")
        pages = self.api(f"repos/{repo}/pulls/{number}/files?per_page=100", "--paginate", "--slurp")
        files = [file for page in pages for file in page]
        if pull["state"] != "open":
            raise Refused("This pull request is not open.")
        if len(files) != pull["changed_files"]:
            raise Refused("GitHub did not list every changed file. Read it on GitHub.")
        return pull, files

    def sign(self, ref, sha):
        return self.run(str(CLI), ref, sha).split()[-1]


def patch(text):
    lines = []
    for line in text[:MOST_PATCH].splitlines():
        kind = {"+": "add", "-": "del"}.get(line[:1])
        line = html.escape(line)
        lines.append(f'<span class="{kind}">{line}</span>' if kind else line)
    if len(text) > MOST_PATCH:
        lines.append("The rest of this file is on GitHub.")
    return "\n".join(lines)


def show(ref, pull, files):
    out = [
        f"<h1>{html.escape(pull['title'])}</h1>",
        f"<p>{html.escape(ref)} by {html.escape(pull['user']['login'])} into {html.escape(pull['base']['ref'])}"
        f" · {pull['head']['sha'][:12]} · {len(files)} files, +{pull['additions']} −{pull['deletions']}</p>",
    ]
    out.append(
        f'<form method="post" action="/sign"><input type="hidden" name="ref" value="{html.escape(ref)}">'
        f'<input type="hidden" name="sha" value="{pull["head"]["sha"]}"><button>Approve and sign</button>'
        "<p>Signs exactly this version. A later push needs a new signature.</p></form>"
    )
    for file in files:
        name = html.escape(file["filename"])
        if file.get("previous_filename"):
            name = f"{html.escape(file['previous_filename'])} → {name}"
        body = patch(file["patch"]) if file.get("patch") else "No text diff. Read it on GitHub."
        out.append(
            f"<details><summary>{name} <small>{file['status']} +{file['additions']} −{file['deletions']}</small>"
            f"</summary><pre>{body}</pre></details>"
        )
    return "".join(out)


def handler(signer):
    class Handler(BaseHTTPRequestHandler):
        def address_string(self):
            return "tailscale-serve"

        def allowed(self):
            peer = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            _, uid, _ = struct.unpack("3i", peer)
            if uid or self.headers.get_all("Tailscale-User-Login", []) != [signer.login]:
                return False
            return self.command == "GET" or self.headers.get_all("Origin", []) == [signer.origin]

        def page(self, status, body, **told):
            nonce = secrets.token_urlsafe(16)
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
                f"form-action 'self'; base-uri 'none'; frame-ancestors {signer.parent}",
            )
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, status, reason, **told):
            self.page(status, f"<h1>Not signed</h1><p>{html.escape(reason)}</p>", refused=True, **told)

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
                self.page(200, show(ref, pull, files), ref=ref)
            except (Refused, subprocess.TimeoutExpired) as e:
                self.refuse(502, str(e), ref=ref)

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(max(size, 0), MOST_BODY))
            if not self.allowed() or size > MOST_BODY:
                self.close_connection = True
                self.send_error(403)
                return
            form = parse_qs(body.decode(errors="replace"))
            ref, sha = (form.get(k, [""])[0] for k in ("ref", "sha"))
            if self.path != "/sign" or not REF.fullmatch(ref) or not SHA.fullmatch(sha):
                self.refuse(400, "Expected a pull request and a full commit SHA.")
                return
            try:
                signed = signer.sign(ref, sha)
            except (Refused, subprocess.TimeoutExpired) as e:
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
    path = Path(os.environ["RUNTIME_DIRECTORY"]) / "sock"
    path.unlink(missing_ok=True)
    with Server(str(path), handler(Signer(os.environ, key))) as server:
        print(f"signer: serving {path}")
        server.serve_forever()


if __name__ == "__main__":
    main()
