#!/usr/bin/env python3
"""Read Okta's System Log with a credential that can do nothing else.

The client is an OAuth 2.0 *service app*: no user, no password, no long-lived API token.
It proves who it is with a signed JWT (private_key_jwt), asks for one scope
(okta.logs.read), and every token it gets is bound to a second key that only lives in
this process (DPoP, RFC 9449). A copied access token is useless without that key.

    feed = OktaLogs(org, client_id, private_key_pem, kid)
    for event in feed.poll():      # call again and again; it remembers where it stopped
        ...

Command line:
    okta_feed.py selftest     prove the credential reads logs and is refused everywhere else
    okta_feed.py tail         print push events as they arrive (one JSON object per line)
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

SCOPE = "okta.logs.read"
# What the push-fatigue correlator needs, and nothing more.
PUSH_FILTER = ('eventType eq "system.push.send_factor_verify_push" or '
               'eventType eq "user.authentication.auth_via_mfa" or '
               'eventType eq "user.mfa.okta_verify.deny_push" or '
               'eventType eq "user.account.report_suspicious_activity_by_enduser"')


class OktaError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {json.dumps(body)[:300]}")
        self.status, self.body = status, body


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _jwt(header, payload, sign):
    head = _b64u(json.dumps(header, separators=(",", ":")).encode())
    body = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    return f"{head}.{body}.{_b64u(sign(f'{head}.{body}'.encode()))}"


def public_jwk(private_pem, kid):
    """The public half of the client key, in the shape Okta wants in the app's JWKS."""
    key = serialization.load_pem_private_key(private_pem, None)
    n = key.public_key().public_numbers()
    size = (n.n.bit_length() + 7) // 8
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "e": _b64u(n.e.to_bytes(3, "big").lstrip(b"\0")), "n": _b64u(n.n.to_bytes(size, "big"))}


class OktaLogs:
    def __init__(self, org, client_id, private_key_pem, kid, timeout=25, opener=None, clock=time.time):
        self.org = org.rstrip("/")
        self.client_id, self.kid = client_id, kid
        self._key = serialization.load_pem_private_key(private_key_pem, None)
        self._dpop_key = ec.generate_private_key(ec.SECP256R1())      # never leaves this process
        pub = self._dpop_key.public_key().public_numbers()
        self._dpop_jwk = {"kty": "EC", "crv": "P-256",
                          "x": _b64u(pub.x.to_bytes(32, "big")), "y": _b64u(pub.y.to_bytes(32, "big"))}
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen
        self._clock = clock
        self._token, self._token_exp = None, 0
        self._nonce = None
        self.next_url = None

    # --- signing -------------------------------------------------------------------------
    def _assertion(self):
        now = int(self._clock())
        claims = {"iss": self.client_id, "sub": self.client_id, "aud": self.org + "/oauth2/v1/token",
                  "iat": now, "exp": now + 300, "jti": secrets.token_urlsafe(16)}
        return _jwt({"alg": "RS256", "kid": self.kid}, claims,
                    lambda m: self._key.sign(m, padding.PKCS1v15(), hashes.SHA256()))

    def _es256(self, msg):
        r, s = decode_dss_signature(self._dpop_key.sign(msg, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def _proof(self, method, url, token=None):
        claims = {"htm": method, "htu": url.split("?")[0], "iat": int(self._clock()),
                  "jti": secrets.token_urlsafe(16)}
        if self._nonce:
            claims["nonce"] = self._nonce
        if token:
            claims["ath"] = _b64u(hashlib.sha256(token.encode()).digest())
        return _jwt({"typ": "dpop+jwt", "alg": "ES256", "jwk": self._dpop_jwk}, claims, self._es256)

    # --- HTTP ------------------------------------------------------------------------------
    def _http(self, method, url, headers, data=None):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._open(req, timeout=self.timeout) as r:
                raw, status, hdrs = r.read(), r.status, r.headers
        except urllib.error.HTTPError as e:
            raw, status, hdrs = e.read(), e.code, e.headers
        if hdrs.get("DPoP-Nonce"):
            self._nonce = hdrs.get("DPoP-Nonce")
        try:
            body = json.loads(raw.decode() or "null")
        except ValueError:
            body = {"raw": raw[:200].decode("utf8", "replace")}
        return status, body, hdrs

    def token(self, force=False):
        if self._token and not force and self._clock() < self._token_exp - 60:
            return self._token
        url = self.org + "/oauth2/v1/token"
        for _ in range(3):                      # the first try is answered with a nonce to use
            form = urllib.parse.urlencode({
                "grant_type": "client_credentials", "scope": SCOPE,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": self._assertion()}).encode()
            status, body, _ = self._http("POST", url, {
                "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
                "DPoP": self._proof("POST", url)}, form)
            if status == 200:
                if body.get("token_type") != "DPoP":
                    raise OktaError(status, {"error": "token is not DPoP-bound", "token_type": body.get("token_type")})
                self._token = body["access_token"]
                self._token_exp = self._clock() + int(body.get("expires_in", 3600))
                self.granted_scope = body.get("scope", "")
                return self._token
            if not (status == 400 and isinstance(body, dict) and body.get("error") == "use_dpop_nonce"):
                raise OktaError(status, body)
        raise OktaError(400, {"error": "no usable DPoP nonce after three tries"})

    def get(self, url):
        """One API call with the bound token. Returns (status, body, headers); never raises on 4xx."""
        if not url.startswith("http"):
            url = self.org + url
        for attempt in range(3):
            tok = self.token(force=attempt == 2)
            status, body, hdrs = self._http("GET", url, {
                "Accept": "application/json", "Authorization": "DPoP " + tok,
                "DPoP": self._proof("GET", url, tok)})
            challenge = hdrs.get("WWW-Authenticate", "") or ""
            if status == 401 and "use_dpop_nonce" in challenge:
                continue                        # nonce was refreshed by _http; sign again
            if status == 401 and attempt < 2:
                self._token = None              # expired or revoked: one fresh token, then give up
                continue
            return status, body, hdrs
        return status, body, hdrs

    # --- the log feed ------------------------------------------------------------------------
    def poll(self, since=None, flt=PUSH_FILTER, limit=200, max_pages=10):
        """Events not returned before, oldest first. Keeps a cursor, so call it on a timer."""
        if self.next_url is None:
            since = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._clock() - 60))
            q = {"since": since, "sortOrder": "ASCENDING", "limit": str(limit)}
            if flt:
                q["filter"] = flt
            self.next_url = self.org + "/api/v1/logs?" + urllib.parse.urlencode(q)
        out, url = [], self.next_url
        for _ in range(max_pages):
            status, body, hdrs = self.get(url)
            if status != 200:
                raise OktaError(status, body)           # self.next_url untouched: nothing fetched so far is lost
            out.extend(body)
            nxt = _next_link(hdrs)
            if nxt:
                url = nxt
            if not body or not nxt:
                break
        self.next_url = url
        return out


def _next_link(hdrs):
    links = hdrs.get_all("Link") if hasattr(hdrs, "get_all") else [hdrs.get("Link")]
    for value in links or []:
        for part in (value or "").split(","):
            if 'rel="next"' in part:
                return part[part.index("<") + 1:part.index(">")]
    return None


def from_env(env=os.environ):
    with open(env["OKTA_KEY_FILE"], "rb") as f:
        pem = f.read()
    return OktaLogs(env["OKTA_ORG"], env["OKTA_CLIENT_ID"], pem, env.get("OKTA_KID", "pushwatch-1"))


def selftest(feed):
    """The credential must read the log and must be refused by everything else we try."""
    feed.token()
    status, body, _ = feed.get("/api/v1/logs?limit=1")
    reads = status == 200 and isinstance(body, list)
    refused = {}
    for name, path in (("users", "/api/v1/users?limit=1"), ("apps", "/api/v1/apps?limit=1"),
                       ("groups", "/api/v1/groups?limit=1"), ("api_tokens", "/api/v1/api-tokens"),
                       ("policies", "/api/v1/policies?type=OKTA_SIGN_ON")):
        refused[name] = feed.get(path)[0]
    # the same token without its proof-of-possession key must be worthless
    req = urllib.request.Request(feed.org + "/api/v1/logs?limit=1",
                                 headers={"Authorization": "Bearer " + feed.token(), "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=feed.timeout) as r:
            bearer = r.status
    except urllib.error.HTTPError as e:
        bearer = e.code
    ok = reads and all(s in (401, 403) for s in refused.values()) and bearer in (400, 401, 403)
    detail = " ".join(f"{k}={v}" for k, v in refused.items())
    print(f"{'OKTA_LEAST_PRIVILEGE_OK' if ok else 'OKTA_LEAST_PRIVILEGE_FAIL'} scope={feed.granted_scope} "
          f"logs={status} {detail} token_without_key={bearer}")
    return ok


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "selftest"
    try:
        f = from_env()
        if cmd == "selftest":
            sys.exit(0 if selftest(f) else 1)
        while True:
            for ev in f.poll():
                print(json.dumps({"published": ev.get("published"), "eventType": ev.get("eventType"),
                                  "result": (ev.get("outcome") or {}).get("result")}), flush=True)
            time.sleep(10)
    except (OktaError, KeyError, OSError) as err:
        print(f"OKTA_FEED_ERROR {err}", file=sys.stderr)
        sys.exit(2)
