#!/usr/bin/env python3
"""One-time bootstrap: create the logs-only Okta service app that okta_feed.py uses.

This is the only step that needs an administrator API token, and it needs it once.
What it leaves behind is an app that holds one scope (okta.logs.read), the lowest
standard admin role that may read the System Log, and a public key. The private key
never leaves this machine and the admin token is never written anywhere by this script.

    OKTA_ADMIN_ENV=/path/to/file-with-OKTA_ORG-and-OKTA_TOKEN  python3 okta_setup.py

Idempotent: run it again and it reuses the app and the key.
"""
import json
import os
import sys
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_feed import SCOPE, public_jwk

HERE = os.path.dirname(os.path.abspath(__file__))
LABEL = os.environ.get("OKTA_APP_LABEL", "pushwatch-logs-reader")
KID = os.environ.get("OKTA_KID", "pushwatch-1")
KEY_FILE = os.environ.get("OKTA_KEY_FILE", os.path.join(HERE, ".okta-key.pem"))
ROLES = ("REPORT_ADMIN", "READ_ONLY_ADMIN")     # try the narrower one first


def admin_env():
    path = os.environ.get("OKTA_ADMIN_ENV")
    if not path:
        sys.exit("set OKTA_ADMIN_ENV to a file holding OKTA_ORG=... and OKTA_TOKEN=...")
    env = {}
    with open(os.path.expanduser(path)) as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v.strip('"')
    return env["OKTA_ORG"].rstrip("/"), env["OKTA_TOKEN"]


def main():
    org, token = admin_env()
    hdr = {"Authorization": "SSWS " + token, "Accept": "application/json", "Content-Type": "application/json"}

    def call(method, path, body=None):
        req = urllib.request.Request(org + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers=hdr, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read().decode()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw or "{}")
            except ValueError:
                return e.code, {"raw": raw[:300]}

    if not os.path.exists(KEY_FILE):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        print("key: created", os.path.basename(KEY_FILE))
    with open(KEY_FILE, "rb") as f:
        jwk = public_jwk(f.read(), KID)

    oauth = {"response_types": ["token"], "grant_types": ["client_credentials"],
             "application_type": "service", "jwks": {"keys": [jwk]}, "dpop_bound_access_tokens": True}
    status, found = call("GET", "/api/v1/apps?q=" + LABEL)
    app = next((a for a in found if a.get("label") == LABEL), None) if status == 200 else None
    if app is None:
        status, app = call("POST", "/api/v1/apps", {
            "name": "oidc_client", "label": LABEL, "signOnMode": "OPENID_CONNECT",
            "credentials": {"oauthClient": {"token_endpoint_auth_method": "private_key_jwt"}},
            "settings": {"oauthClient": oauth}})
        if status not in (200, 201):
            sys.exit(f"could not create the service app: {status} {json.dumps(app)[:400]}")
        print("app: created", LABEL)
    else:
        app["settings"]["oauthClient"].update(oauth)
        status, app2 = call("PUT", "/api/v1/apps/" + app["id"], {
            "name": app["name"], "label": LABEL, "signOnMode": "OPENID_CONNECT",
            "credentials": app["credentials"], "settings": app["settings"]})
        if status != 200:
            sys.exit(f"could not update the service app: {status} {json.dumps(app2)[:400]}")
        app = app2
        print("app: reused", LABEL)
    app_id = app["id"]
    client_id = app["credentials"]["oauthClient"]["client_id"]

    status, grants = call("GET", f"/api/v1/apps/{app_id}/grants")
    have = {g.get("scopeId") for g in grants} if status == 200 else set()
    for extra in sorted(have - {SCOPE}):          # exactly one scope, whatever was there before
        gid = next(g["id"] for g in grants if g.get("scopeId") == extra)
        call("DELETE", f"/api/v1/apps/{app_id}/grants/{gid}")
        print("grant: removed", extra)
    if SCOPE not in have:
        status, g = call("POST", f"/api/v1/apps/{app_id}/grants", {"scopeId": SCOPE, "issuer": org})
        if status not in (200, 201):
            sys.exit(f"could not grant {SCOPE}: {status} {json.dumps(g)[:300]}")
    print("grant:", SCOPE)

    status, roles = call("GET", f"/oauth2/v1/clients/{client_id}/roles")
    held = [r.get("type") for r in roles] if status == 200 and isinstance(roles, list) else []
    role = next((r for r in ROLES if r in held), None)
    if role is None:
        for want in ROLES:
            status, r = call("POST", f"/oauth2/v1/clients/{client_id}/roles", {"type": want})
            if status in (200, 201):
                role = want
                break
        if role is None:
            sys.exit(f"could not assign a log-reading role: {status} {json.dumps(r)[:300]}")
    print("role:", role)

    env_path = os.path.join(HERE, ".env")
    keep = []
    if os.path.exists(env_path):
        with open(env_path) as f:
            keep = [ln for ln in f.read().splitlines() if not ln.startswith(("OKTA_ORG=", "OKTA_CLIENT_ID=",
                                                                              "OKTA_KID=", "OKTA_KEY_FILE="))]
    keep += [f"OKTA_ORG={org}", f"OKTA_CLIENT_ID={client_id}", f"OKTA_KID={KID}", f"OKTA_KEY_FILE={KEY_FILE}"]
    fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(keep) + "\n")
    print(f"OKTA_SETUP_OK app={LABEL} scope={SCOPE} role={role} dpop=required")


if __name__ == "__main__":
    main()
