#!/usr/bin/env python3
"""A signing panel for a page the owner already uses.

It listens on a Unix socket behind `tailscale serve`, shows one pull request
and, when the owner approves it with a passkey, posts the signed approval as a
comment. The passkey stays with the owner: this host holds no signing key. A
request is served only when

- the peer of the socket is root, which is the local tailscaled;
- Tailscale names OWNER_SIGN_LOGIN as the sender (a tagged machine, such as an
  agent's, has no login);
- an approval is posted from this panel itself, in a window of its own or
  embedded in OWNER_SIGN_PARENT. A page can put a transparent frame under the
  owner's pointer, so the embedded button works only after the browser has
  confirmed for a second that nothing covers, fades or shrinks the pull
  request's name and the button (IntersectionObserver with trackVisibility). A
  page can also swap two frames under the pointer, so the mouse must have moved
  over this frame without a pause for a second. Any other press only names
  the pull request and asks for a second press. A browser that cannot tell
  what covers the frame gets a link to a window instead. A window that another page
  opened has no button, as that page can change what it shows.

An approval is an SSH signature in the namespace owner-pr-approval. It names
the repository, the pull request, the default branch and the exact commit the
panel showed. A page that asks about one version adds &head=SHA, the start of
its commit, and the panel shows no other version.

The trusted passkeys are the `owner-pr` lines of .github/owner-signers on the
default branch of the repository, or of OWNER_SIGN_SIGNERS when it has no such
file. /passkey makes a passkey, tries it and prints its line.

It reaches GitHub as a GitHub App. Each token lasts an hour and covers one
repository, and only the one made for an approval can comment.

Settings: OWNER_SIGN_LOGIN, OWNER_SIGN_ORIGIN (this panel), OWNER_SIGN_PARENT
(the embedding page), OWNER_SIGN_SIGNERS (OWNER/REPO), OWNER_SIGN_APP_ID,
OWNER_SIGN_APP_KEY (the App's private key as PEM, in double quotes; its line
breaks may be written as \\n). systemd sets RUNTIME_DIRECTORY.
"""

import base64
import hashlib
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
import tempfile
import time
import unicodedata
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

REF = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
HEAD = re.compile(r"[0-9a-f]{7,40}")
MOST_BODY = 8192
MOST_PATCH = 60_000
MOST_NAMED = 3  # the whole warning has to fit on a screen
API = "https://api.github.com"
READ = {"contents": "read", "pull_requests": "read"}
WRITE = {"contents": "read", "pull_requests": "write"}
SIGNERS = ".github/owner-signers"
PRINCIPAL = "owner-pr"
APPROVAL = "owner-pr-approval"
TRIAL = "owner-sign-trial"
KEY_TYPE = b"sk-ecdsa-sha2-nistp256@openssh.com"
PRESENT, VERIFIED = 1, 4
# Control, format (bidi, zero width), line and paragraph separators, and code
# points without a meaning.
HIDDEN = {"Cc", "Cf", "Zl", "Zp", "Cn", "Co", "Cs"}
# Letters and marks that show as nothing, such as Hangul fillers and variation selectors.
BLANK = {
    0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800, 0x3164, 0xFFA0,
    *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0),
}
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
form p{margin:8px 0 14px;min-height:3em}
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
  const status = form.querySelector("[role=status]");
  const rpId = location.hostname;
  let timer, busy;
  const framed = parent !== self;
  const note = status.textContent;
  let known = false, seen = false, pointer = null, asked = 0;
  const arm = () => {
    clearTimeout(timer);
    button.disabled = true;
    pointer = null;
    asked = 0;
    if ((framed ? seen : document.hasFocus()) && !busy) timer = setTimeout(() => (button.disabled = false), 1000);
  };
  const fits = () => document.querySelector("#ask").getBoundingClientRect().width >= 240 && devicePixelRatio >= 1;
  // Where the frame is on the screen. It drifts when the frame is moved or scaled.
  const place = (e) => [e.screenX - e.clientX, e.screenY - e.clientY];
  // A resting mouse gets no event when the frame is swapped away and back, so a pause starts the count again.
  const still = (e) => pointer && e.timeStamp - pointer.last < 400 && place(e).every((value, i) => Math.abs(value - pointer.place[i]) <= 1);
  const follow = (e) => {
    if (e.pointerType !== "mouse") pointer = null;
    else if (!still(e)) pointer = {place: place(e), since: e.timeStamp, from: [e.clientX, e.clientY], moved: false};
    else if (Math.hypot(e.clientX - pointer.from[0], e.clientY - pointer.from[1]) > 8) pointer.moved = true;
    if (pointer) pointer.last = e.timeStamp;
  };
  const meant = (e) => {
    if (!fits()) {
      arm();
      return false;
    }
    if (e.detail && still(e) && pointer.moved && e.timeStamp - pointer.since > 1000) return true;
    const waited = e.timeStamp - asked;
    if (asked && waited > 1000 && waited < 10000) return true;
    if (!asked || waited >= 10000) asked = e.timeStamp;
    status.textContent = `This approves ${told.ref}. Press again to approve.`;
    return false;
  };
  const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  const text = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const create = async () => {
    const made = await navigator.credentials.create({publicKey: {
      rp: {id: rpId, name: "Owner sign"},
      user: {id: crypto.getRandomValues(new Uint8Array(16)), name: form.dataset.login, displayName: "Pull request approvals"},
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{type: "public-key", alg: -7}],
      authenticatorSelection: {residentKey: "required", userVerification: "required"},
    }});
    form.elements.key.value = text(made.response.getPublicKey());
    button.textContent = "Try the passkey";
    status.textContent = "Created. Now use it once, to check that it can sign.";
  };
  const sign = async () => {
    const {response} = await navigator.credentials.get({publicKey: {
      challenge: bytes(form.dataset.challenge), rpId, userVerification: "required",
    }});
    form.elements.authenticator.value = text(response.authenticatorData);
    form.elements.client.value = text(response.clientDataJSON);
    form.elements.signature.value = text(response.signature);
    form.submit();
  };
  if (framed) {
    const watch = new IntersectionObserver((entries) => {
      const last = entries.at(-1);
      const now = last.isVisible === true && last.intersectionRatio === 1 && fits();
      if (known && now === seen) return;
      known = true;
      seen = now;
      if (!busy) status.textContent = seen ? note : "Scroll until this whole box is in view to approve.";
      arm();
    }, {threshold: 1, trackVisibility: true, delay: 100});
    // The observer alone looks only every 100 ms, so a page could cover the name in between.
    // Observing again makes it look at every frame. Frames that stop coming disarm the button.
    const ask = document.querySelector("#ask");
    let drawn = performance.now();
    const look = () => {
      const now = performance.now();
      if (now - drawn > 100) arm();
      drawn = now;
      watch.unobserve(ask);
      watch.observe(ask);
      requestAnimationFrame(look);
    };
    if (watch.trackVisibility) look();
    else form.hidden = true;
    addEventListener("pointermove", follow);
    document.documentElement.addEventListener("pointerleave", () => (pointer = null));
    let width = innerWidth;
    addEventListener("resize", () => width !== innerWidth && ((width = innerWidth), arm()));
    button.addEventListener("click", (e) => meant(e) || e.preventDefault());
  } else {
    addEventListener("focus", arm);
    addEventListener("blur", arm);
  }
  arm();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = button.disabled = true;
    status.textContent = "Waiting for your passkey\\u2026";
    try {
      if (form.elements.key && !form.elements.key.value) await create();
      else return await sign();
    } catch (error) {
      status.textContent = "The passkey was not used: " + error.message;
    }
    busy = false;
    arm();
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

    def ask(self, path, bearer, body=None):
        request = urllib.request.Request(
            API + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {bearer}", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    def excess(self):
        """What the App may do beyond reading pull requests and commenting, in any place it is installed."""
        allowed = {("metadata", "read"), *READ.items(), *WRITE.items()}
        installed = self.ask("/app/installations?per_page=100", self.jwt())
        return sorted({f"{name}: {level}" for one in installed for name, level in one["permissions"].items()
                       if (name, level) not in allowed})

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


def string(data):
    return struct.pack(">I", len(data)) + data


def unpad(data):
    """An ASN.1 INTEGER's bytes as an SSH mpint."""
    data = data.lstrip(b"\0")
    return string(b"\0" + data if data[:1] >= b"\x80" else data)


def ecdsa(der):
    """An ASN.1 ECDSA signature as SSH writes it."""
    try:
        r_end = 4 + der[3]
        r, s = der[4:r_end], der[r_end + 2 :]
        if der[0] != 0x30 or der[1] != len(der) - 2 or der[2] != 2 or der[r_end] != 2 or der[r_end + 1] != len(s):
            raise ValueError
    except (IndexError, ValueError):
        raise Refused("The passkey gave a signature of another kind.") from None
    return unpad(r) + unpad(s)


def approval(repo, number, base, sha):
    return f"owner-pr-approval-v1\n{repo}\n{number}\n{base}\n{sha}\n".encode()


def challenge(namespace, message):
    """What a passkey signs: the same bytes `ssh-keygen -Y sign` does."""
    return b"SSHSIG" + b"".join(string(part) for part in (namespace.encode(), b"", b"sha512", hashlib.sha512(message).digest()))


class Passkey:
    """One use of a passkey, as a browser returned it."""

    def __init__(self, form, origin):
        self.origin = origin
        try:
            self.authenticator, self.client, self.signature = (
                base64.b64decode(form[name], validate=True) for name in ("authenticator", "client", "signature")
            )
            flags, counter = self.authenticator[32], self.authenticator[33:37]
        except (KeyError, IndexError, ValueError):
            raise Refused("The browser sent no passkey signature.") from None
        if flags & (PRESENT | VERIFIED) != PRESENT | VERIFIED:
            raise Refused("The passkey did not check that it was you.")
        self.used = bytes([flags]) + counter

    def armored(self, key, namespace):
        """An SSH signature by key, the base64 half of its allowed-signers line."""
        extensions = self.authenticator[37:]
        signature = (
            string(b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com") + string(ecdsa(self.signature)) + self.used
            + string(self.origin.encode()) + string(self.client) + string(extensions)
        )
        blob = b"SSHSIG" + struct.pack(">I", 1) + b"".join(
            string(part) for part in (base64.b64decode(key), namespace.encode(), b"", b"sha512", signature)
        )
        text = base64.b64encode(blob).decode()
        lines = [text[i : i + 70] for i in range(0, len(text), 70)]
        return "\n".join(["-----BEGIN SSH SIGNATURE-----", *lines, "-----END SSH SIGNATURE-----"])


def checked(signers, passkey, namespace, message):
    """The SSH signature of message by the passkey in signers that made it, or None."""
    with tempfile.TemporaryDirectory() as tmp:
        allowed, signature = Path(tmp, "signers"), Path(tmp, "signature")
        allowed.write_text(signers)
        for line in signers.splitlines():
            names, _, rest = line.partition(" ")
            key = re.search(rf"(?:^|\s){re.escape(KEY_TYPE.decode())}\s+([A-Za-z0-9+/=]+)", rest)
            if PRINCIPAL not in names.split(",") or not key:
                continue
            try:
                text = passkey.armored(key[1], namespace)
            except ValueError:  # a line with a broken key trusts nobody
                continue
            signature.write_text(text + "\n")
            result = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", PRINCIPAL, "-n", namespace, "-s", signature],
                input=message, capture_output=True, timeout=10,
            )
            if result.returncode == 0:
                return text
    return None


def signer_line(spki, host, namespace):
    """The allowed-signers line of a P-256 passkey made for host."""
    try:
        raw = base64.b64decode(spki, validate=True)
    except ValueError:
        raw = b""
    if len(raw) != 91 or raw[26] != 4:
        raise Refused("This passkey is not a P-256 key. Use another password manager or device.")
    key = b"".join(string(part) for part in (KEY_TYPE, b"nistp256", raw[26:], host.encode()))
    return f'{PRINCIPAL} namespaces="{namespace}" {KEY_TYPE.decode()} {base64.b64encode(key).decode()}'


class Signer:
    def __init__(self, env, app):
        self.app = app
        self.login = env["OWNER_SIGN_LOGIN"]
        self.origin = env["OWNER_SIGN_ORIGIN"]
        self.parent = env["OWNER_SIGN_PARENT"]
        self.fallback = env["OWNER_SIGN_SIGNERS"]

    def api(self, path, token, body=None):
        try:
            return self.app.ask(path, token, body)
        except urllib.error.HTTPError as e:
            raise Refused(f"GitHub refused: HTTP {e.code}.") from None
        except OSError:
            raise Refused("GitHub did not answer. Check the pull request before you try again.") from None

    def pull(self, ref, token):
        repo, number = REF.fullmatch(ref).groups()
        pull = self.api(f"/repos/{repo}/pulls/{number}", token)
        if pull["state"] != "open":
            raise Refused("This pull request is not open.")
        if pull["base"]["ref"] != pull["base"]["repo"]["default_branch"]:
            raise Refused("This pull request does not go into the default branch.")
        return pull

    def read(self, ref):
        repo = ref.split("#")[0]
        token = self.app.token(repo, READ)
        pull = self.pull(ref, token)
        # Read by commit, so a push between the two reads cannot swap the files.
        base, head = pull["base"]["sha"], pull["head"]["sha"]
        files = self.api(f"/repos/{repo}/compare/{base}...{head}", token).get("files", [])
        if len(files) != pull["changed_files"]:
            raise Refused("GitHub did not list every changed file. Read it on GitHub.")
        return pull, files

    def signers(self, repo, token):
        """The allowed-signers file for repo, from a default branch."""
        for name in dict.fromkeys((repo, self.fallback)):
            access = token if name == repo else self.app.token(name, READ)
            try:
                found = self.app.ask(f"/repos/{name}/contents/{SIGNERS}", access)
                return base64.b64decode(found["content"]).decode()
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise Refused(f"GitHub refused: HTTP {e.code}.") from None
            except OSError:
                raise Refused("GitHub did not answer.") from None
        raise Refused(f"{self.fallback} has no {SIGNERS}.")

    def approve(self, ref, sha, passkey):
        """Post the owner's approval of sha. Returns the address of the comment."""
        repo, number = REF.fullmatch(ref).groups()
        token = self.app.token(repo, WRITE)
        pull = self.pull(ref, token)
        if pull["head"]["sha"] != sha:
            raise Refused("This pull request moved. Review its new version.")
        text = checked(self.signers(repo, token), passkey, APPROVAL, message_for(pull))
        if not text:
            raise Refused("This passkey is not on the repository's list of trusted keys, or it signed something else.")
        body = f"Owner approval: {sha}\n\n```text\n{text}\n```"
        return self.api(f"/repos/{repo}/issues/{number}/comments", token, {"body": body})["html_url"]


def message_for(pull):
    base = pull["base"]
    return approval(base["repo"]["full_name"], pull["number"], base["ref"], pull["head"]["sha"])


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


def show(ref, pull, files, action, other=""):
    """The page for one version of a pull request. action is the form that
    signs it, or the link to the page that has the form. other is a second way
    to approve."""
    missing = [plain(f["filename"]) for f in files if not complete(f)]
    out = [
        f"<section id=\"ask\"><h1>{plain(pull['title'])}</h1>",
        f"<p>{plain(ref)} by {plain(pull['user']['login'])} into {plain(pull['base']['ref'])}"
        f" · {pull['head']['sha'][:12]} · {len(files)} files, +{pull['additions']} −{pull['deletions']}</p>",
    ]
    if missing:
        out.append(
            '<div class="warn"><b>Not fully shown here. Read on GitHub before you approve:</b><ul>'
            + "".join(f"<li>{name}</li>" for name in missing[:MOST_NAMED])
            + (f"<li>and {len(missing) - MOST_NAMED} more, named below</li>" if len(missing) > MOST_NAMED else "")
            + "</ul></div>"
        )
    out.append("<p>File modes and symbolic links are not marked here.</p>")
    out.append(f"{action}</section>{other}")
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


def passkey_form(action, signed, button, note, fields, **data):
    names = {**fields, "authenticator": "", "client": "", "signature": ""}
    data["challenge"] = base64.b64encode(signed).decode()
    return (
        f'<form method="post" action="{action}"'
        + "".join(f' data-{name}="{html.escape(value)}"' for name, value in data.items())
        + ">"
        + "".join(f'<input type="hidden" name="{name}" value="{html.escape(value)}">' for name, value in names.items())
        + f'<button disabled>{button}</button><p role="status">{note}</p></form>'
    )


def sign_form(ref, pull):
    return passkey_form(
        "/sign", challenge(APPROVAL, message_for(pull)), "Approve with passkey",
        "Approves exactly this version. A later push needs a new approval.", {"ref": ref, "sha": pull["head"]["sha"]},
    )


def window_link(ref, head, style, text):
    query = urlencode({"ref": ref, **({"head": head} if head else {})})
    return f'<a class="{style}" href="/?{html.escape(query)}" target="_blank" rel="opener">{text}</a>'


def sign_link(ref, head):
    return f"{window_link(ref, head, 'button', 'Review and approve')}<p>Opens the signer in its own window.</p>"


def peer_uid(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def handler(signer):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def address_string(self):
            return "tailscale-serve"

        def allowed(self):
            if peer_uid(self.connection) or self.headers.get_all("Tailscale-User-Login", []) != [signer.login]:
                return False
            own = self.headers.get_all("Origin", []) == [signer.origin]
            return self.command == "GET" or own and (self.alone() or self.framed() and self.path == "/sign")

        def alone(self):
            """Whether the browser shows this page in a window of its own."""
            return self.headers.get_all("Sec-Fetch-Dest", []) == ["document"]

        def framed(self):
            """Whether the browser shows this page in a frame, which only signer.parent may have."""
            return self.headers.get_all("Sec-Fetch-Dest", []) == ["iframe"]

        def sent_from(self, *sites):
            """Whether the page that led here is one of these, as the browser tells it (Sec-Fetch-Site)."""
            return self.headers.get("Sec-Fetch-Site") in sites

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
            self.page(status, f"<h1>Not approved</h1><p>{plain(reason)}</p>", refused=True, **told)

        def do_GET(self):
            url = urlsplit(self.path)
            if not self.allowed():
                self.send_error(403)
                return
            query = parse_qs(url.query, keep_blank_values=True)
            if url.path == "/passkey" and self.alone():
                self.page(200, "<h1>Make a passkey for approvals</h1>" + passkey_form(
                    "/passkey", challenge(TRIAL, b""), "Create a passkey",
                    "It trusts nothing yet. You add its line to a repository's list of trusted keys afterwards.",
                    {"key": ""}, login=signer.login,
                ))
                return
            ref = query.get("ref", [""])[0]
            head = query.get("head", [None])[0]
            if url.path != "/" or not REF.fullmatch(ref) or head is not None and not HEAD.fullmatch(head):
                self.refuse(404, "Expected /?ref=OWNER/REPO%23PR, and &head=SHA for one version.")
                return
            if not self.sent_from("none", "same-origin", "same-site"):  # cost GitHub calls only for the owner's pages
                self.page(200, f"<h1>{html.escape(ref)}</h1>{sign_link(ref, head)}", ref=ref)
                return
            try:
                pull, files = signer.read(ref)
                if not pull["head"]["sha"].startswith(head or ""):
                    self.refuse(409, "This pull request has a newer version than the one you were asked about.",
                                ref=ref, moved=True)
                    return
                head, other = pull["head"]["sha"], ""
                if self.framed():
                    action = sign_form(ref, pull)
                    other = f"<p>{window_link(ref, head, '', 'Approve in a window instead')}</p>"
                elif self.alone() and self.sent_from("none", "same-origin"):
                    action = sign_form(ref, pull)
                else:
                    action = sign_link(ref, head)
                self.page(200, show(ref, pull, files, action, other), ref=ref)
            except Refused as e:
                self.refuse(502, str(e), ref=ref)

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if not self.allowed() or not 0 <= size <= MOST_BODY:
                self.close_connection = True
                self.send_error(403)
                return
            body = self.rfile.read(size)
            form = {name: values[0] for name, values in parse_qs(body.decode(errors="replace")).items()}
            if self.path == "/passkey":
                self.enrol(form)
                return
            ref, sha = form.get("ref", ""), form.get("sha", "")
            if self.path != "/sign" or not REF.fullmatch(ref) or not SHA.fullmatch(sha):
                self.refuse(400, "Expected a pull request and a full commit SHA.")
                return
            try:
                comment = signer.approve(ref, sha, Passkey(form, signer.origin))
            except Refused as e:
                print(f"signer: {ref} at {sha} not approved: {e}", file=sys.stderr)
                self.refuse(409, str(e), ref=ref)
                return
            print(f"signer: {ref} at {sha} approved in {comment}", file=sys.stderr)
            self.page(200, f"<h1>Approved</h1><p>{html.escape(ref)} at {sha[:12]}</p>", ref=ref, signed=comment, head=sha)

        def enrol(self, form):
            host = urlsplit(signer.origin).hostname
            try:
                trial = signer_line(form.get("key", ""), host, TRIAL)
                if not checked(trial, Passkey(form, signer.origin), TRIAL, b""):
                    raise Refused("The passkey's signature could not be checked. Try another password manager or device.")
            except Refused as e:
                self.refuse(409, str(e))
                return
            line = signer_line(form["key"], host, APPROVAL)
            self.page(200, f"<h1>The passkey works</h1><p>Its line for {SIGNERS}:</p><pre>{html.escape(line)}</pre>")

    return Handler


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    os.umask(0o077)
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    app_key = runtime / "app.pem"
    app_key.write_text(os.environ["OWNER_SIGN_APP_KEY"].replace("\\n", "\n"))
    app = App(os.environ["OWNER_SIGN_APP_ID"], app_key)
    if excess := app.excess():  # a key that does not work stops the service here too
        sys.exit(f"signer: remove these permissions from the GitHub App first: {', '.join(excess)}")
    signer = Signer(os.environ, app)
    path = runtime / "sock"
    path.unlink(missing_ok=True)
    with Server(str(path), handler(signer)) as server:
        print(f"signer: serving {path}")
        server.serve_forever()


if __name__ == "__main__":
    main()
