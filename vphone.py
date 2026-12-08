#!/usr/bin/env python3
"""A software stand-in for the privacyIDEA Authenticator app, push token, poll-only mode.

It plays the *legitimate user's phone* so a lab can produce every answer a real person
can give, on demand and without a handset or a push gateway:

    approve        the user taps "allow"
    decline        the user taps "decline" and says nothing more
    report         the user declines and says "this was not me" (decline_reason=unknown_trigger)
    cancel         the user declines their own login (decline_reason=cancelled)
    ignore         the user does nothing (just do not call answer)
    wrong / guess  number matching: pick a wrong option, or pick one at random

The protocol is privacyIDEA's own and is documented in its source (lib/tokens/pushtoken.py):
two-step enrolment, signed polling, signed answers. Nothing here talks to anything but the
privacyIDEA server you point it at.

Library use:
    phone = Phone.enroll(api, "alice", realm="lab", pin="1234")
    for ch in phone.poll(): phone.answer(ch, "approve")

Command line (state is kept per user under $VPHONE_STATE, default ./state):
    vphone.py enroll  <user> [--realm lab]
    vphone.py poll    <user>
    vphone.py answer  <user> approve|decline|report|cancel|wrong|guess|right [--all] [--tries N]
    vphone.py forget  <user>
"""
import argparse
import base64
import json
import os
import random
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DECLINE_REASON = {"decline": None, "report": "unknown_trigger", "cancel": "cancelled"}


class ApiError(Exception):
    pass


class Api:
    """The few privacyIDEA REST calls the lab needs."""

    def __init__(self, base, timeout=25):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.token = None

    def call(self, method, path, data=None, auth=False, url=None):
        url = url or (self.base + path)
        body = None
        if data is not None and method == "GET":
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(data)
        elif data is not None:
            body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, data=body, method=method)
        if auth:
            req.add_header("Authorization", self.token)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf8", "replace")
            try:
                return json.loads(raw)          # privacyIDEA answers errors as JSON too
            except ValueError:
                raise ApiError(f"HTTP {e.code} from {path}: {raw[:200]}")

    def login(self, admin, password):
        r = self.call("POST", "/auth", {"username": admin, "password": password})
        try:
            self.token = r["result"]["value"]["token"]
        except (KeyError, TypeError):
            raise ApiError("admin login failed")
        return self

    def admin(self, method, path, data=None):
        r = self.call(method, path, data, auth=True)
        if not r.get("result", {}).get("status"):
            raise ApiError(f"{method} {path}: {json.dumps(r.get('result', r))[:300]}")
        return r

    # --- what a login client (or anyone holding a user's first factor) does ----------------
    def trigger(self, user, pin, realm=None):
        """First step of a login: user + PIN. Returns the server's reply (holds transaction_id)."""
        d = {"user": user, "pass": pin}
        if realm:
            d["realm"] = realm
        return self.call("POST", "/validate/check", d)

    def finalize(self, user, transaction_id, realm=None, code=""):
        """Last step of a login: ask whether the challenge was answered. True means logged in."""
        d = {"user": user, "pass": code, "transaction_id": transaction_id}
        if realm:
            d["realm"] = realm
        r = self.call("POST", "/validate/check", d)
        return bool(r.get("result", {}).get("value")), r


def _b32(sig):
    return base64.b32encode(sig).decode()


class Phone:
    def __init__(self, base, serial, private_pem, server_pub, user="", realm="", url=None):
        self.api = Api(base)
        self.serial = serial
        self.user, self.realm = user, realm
        self.url = url or (self.api.base + "/ttype/push")
        self._pem = private_pem
        self._key = serialization.load_pem_private_key(private_pem.encode(), None)
        self._server_pub_text = server_pub
        self._server = _load_server_key(server_pub)

    # --- enrolment -------------------------------------------------------------------------
    @classmethod
    def enroll(cls, api, user, realm, pin, bits=2048):
        """Both enrolment steps: the admin starts a token for the user, the phone finishes it."""
        r = api.admin("POST", "/token/init", {"type": "push", "user": user, "realm": realm,
                                              "genkey": 1, "pin": pin})
        detail = r["detail"]
        serial = detail["serial"]
        q = urllib.parse.parse_qs(urllib.parse.urlparse(detail["pushurl"]["value"]).query)
        if q.get("poll_only", ["False"])[0] != "True":
            raise ApiError("the enrolment policy is not poll-only; this phone has no push gateway")
        url = q["url"][0]
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        pub = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        r2 = api.call("POST", "", {"serial": serial, "fbtoken": "poll-only-" + secrets.token_hex(6),
                                   "pubkey": pub, "enrollment_credential": q["enrollment_credential"][0]},
                      url=url)
        if not r2.get("result", {}).get("value"):
            raise ApiError(f"enrolment step 2 refused: {json.dumps(r2.get('result', r2))[:300]}")
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
        return cls(api.base, serial, pem, r2["detail"]["public_key"], user, realm, url)

    # --- talking to the server ---------------------------------------------------------------
    def _sign(self, text):
        return _b32(self._key.sign(text.encode("utf8"), padding.PKCS1v15(), hashes.SHA256()))

    def poll(self, verify=True):
        """Ask for open challenges. Each is checked against the server's key before it is returned."""
        ts = datetime.now(timezone.utc).isoformat()
        r = self.api.call("GET", "", {"serial": self.serial, "timestamp": ts,
                                      "signature": self._sign(f"{self.serial}|{ts}")}, url=self.url)
        if not r.get("result", {}).get("status"):
            raise ApiError(f"poll refused: {json.dumps(r.get('result', r))[:300]}")
        out = r["result"]["value"] or []
        if verify:
            for ch in out:
                self.verify(ch)
        return out

    def verify(self, ch):
        """A real app refuses a challenge the server did not sign. So does this one."""
        text = "{nonce}|{url}|{serial}|{question}|{title}|{sslverify}".format(**ch)
        if "require_presence" in ch:
            text += "|" + ch["require_presence"]
        try:
            self._server.verify(base64.b32decode(ch["signature"]), text.encode("utf8"),
                                padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise ApiError("challenge was not signed by the server this phone enrolled with")
        return True

    @staticmethod
    def options(ch):
        """The number-matching choices on screen, or [] for an ordinary allow/deny push."""
        return ch["require_presence"].split(",") if ch.get("require_presence") else []

    def answer(self, ch, how="approve", presence=None):
        """Send one signed answer. Returns (accepted_by_server, raw reply).

        how: approve | decline | report | cancel.   presence: the option tapped (number matching).
        """
        data = {"serial": self.serial, "nonce": ch["nonce"]}
        text = f"{ch['nonce']}|{self.serial}"
        if how in DECLINE_REASON:
            data["decline"] = "1"
            text += "|decline"
            if DECLINE_REASON[how]:
                data["decline_reason"] = DECLINE_REASON[how]
                text += "|" + DECLINE_REASON[how]
        elif how != "approve":
            raise ValueError(how)
        if presence is not None:
            data["presence_answer"] = presence
            text += "|" + presence
        data["signature"] = self._sign(text)
        r = self.api.call("POST", "", data, url=self.url)
        return bool(r.get("result", {}).get("value")), r

    # --- persistence ---------------------------------------------------------------------------
    def dump(self):
        return {"base": self.api.base, "serial": self.serial, "user": self.user, "realm": self.realm,
                "url": self.url, "private_pem": self._pem, "server_pub": self._server_pub_text}

    def save(self, path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.dump(), f)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            d = json.load(f)
        return cls(d["base"], d["serial"], d["private_pem"], d["server_pub"], d["user"], d["realm"], d["url"])


def _load_server_key(text):
    """The server hands its key over as bare base64, PKCS#1. Accept SubjectPublicKeyInfo too."""
    body = "".join(text.split())
    for label in ("RSA PUBLIC KEY", "PUBLIC KEY"):
        pem = f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"
        try:
            return serialization.load_pem_public_key(pem.encode())
        except ValueError:
            continue
    raise ApiError("cannot read the server's public key")


# --- command line ----------------------------------------------------------------------------------
def _state(user):
    d = os.environ.get("VPHONE_STATE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "state")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, f"{user}.json")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll"); e.add_argument("user"); e.add_argument("--realm", default="lab")
    p = sub.add_parser("poll"); p.add_argument("user")
    a = sub.add_parser("answer"); a.add_argument("user")
    a.add_argument("how", choices=["approve", "decline", "report", "cancel", "wrong", "guess", "right"])
    a.add_argument("--all", action="store_true", help="answer every open challenge, not just the newest")
    a.add_argument("--tries", type=int, default=1, help="guess: how many different options to tap")
    a.add_argument("--correct", default=None, help="right: the option the login screen shows")
    f = sub.add_parser("forget"); f.add_argument("user")
    args = ap.parse_args(argv)

    if args.cmd == "enroll":
        base = os.environ["PI_URL"]
        api = Api(base).login(os.environ["PI_ADMIN"], os.environ["PI_ADMIN_PASSWORD"])
        phone = Phone.enroll(api, args.user, args.realm, os.environ["VPHONE_PIN"])
        phone.save(_state(args.user))
        print(f"ENROLLED user={args.user} realm={args.realm} serial={phone.serial}")
        return 0
    if args.cmd == "forget":
        try:
            os.unlink(_state(args.user))
        except FileNotFoundError:
            pass
        return 0

    phone = Phone.load(_state(args.user))
    open_ = phone.poll()
    if args.cmd == "poll":
        for ch in open_:
            print(f"OPEN serial={ch['serial']} options={','.join(phone.options(ch)) or '-'} title={ch['title']!r}")
        print(f"POLL open={len(open_)}")
        return 0

    if not open_:
        print("ANSWER none_open")
        return 1
    todo = open_ if args.all else open_[-1:]
    ok_any = False
    for ch in todo:
        opts = phone.options(ch)
        if args.how in ("approve", "decline", "report", "cancel"):
            presence = None
            if args.how == "approve" and opts:
                presence = args.correct or random.choice(opts)
            ok, _ = phone.answer(ch, args.how, presence)
            print(f"ANSWER how={args.how} accepted={str(ok).lower()}")
            ok_any |= ok
        elif args.how == "right":
            ok, _ = phone.answer(ch, "approve", args.correct)
            print(f"ANSWER how=right accepted={str(ok).lower()}")
            ok_any |= ok
        else:                                   # wrong | guess: number matching only
            if not opts:
                print("ANSWER no_number_matching_on_this_challenge")
                return 1
            order = random.sample(opts, len(opts))
            if args.how == "wrong":
                wrong = [o for o in order if o != args.correct] if args.correct else order
                taps = wrong[:max(1, args.tries)]
            else:
                taps = order[:max(1, args.tries)]
            n = 0
            for tap in taps:
                n += 1
                ok, _ = phone.answer(ch, "approve", tap)
                if ok:
                    break
            print(f"ANSWER how={args.how} taps={n} accepted={str(ok).lower()}")
            ok_any |= ok
    return 0 if ok_any or args.how in ("wrong",) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApiError as err:
        print(f"VPHONE_ERROR {err}", file=sys.stderr)
        sys.exit(2)
