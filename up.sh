#!/usr/bin/env bash
# Bring up the push-fatigue lab on top of an existing privacyIDEA. Idempotent: run it as often as you like.
#
#   1. make sure privacyIDEA and its database are running
#   2. policies: push tokens enrol in poll-only mode (no push gateway needed), and a second realm
#      ("number matching") where the phone must tap the number shown on the login screen
#   3. a read-only database role for the forwarder: the authentication log, and nothing secret,
#      reachable over the container network with its own password
#   4. the one permanent lab user the cross-provider check needs, with a software phone
#   5. (optional) the logs-only Okta service app, if an admin env file is configured
#   6. derived settings: the published-port address (spray rule skips it), cross-provider alias
#   7. the forwarder, in its own container, as a systemd user service
#
# Settings come from ./.env (created on first run; never commit it) and from the privacyIDEA
# deployment's own env file ($PI_ENV, default ../.env) which holds its admin login and port.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
say(){ printf '[up] %s\n' "$*"; }
die(){ printf '[up] FAILED: %s\n' "$*" >&2; exit 1; }
rnd(){ python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }

ENVF="$D/.env"
touch "$ENVF"; chmod 600 "$ENVF"
have(){ grep -q "^$1=" "$ENVF"; }
put(){ have "$1" || printf '%s=%s\n' "$1" "$2" >> "$ENVF"; }
setv(){ grep -v "^$1=" "$ENVF" > "$ENVF.tmp" || true; printf '%s=%s\n' "$1" "$2" >> "$ENVF.tmp"; chmod 600 "$ENVF.tmp"; mv "$ENVF.tmp" "$ENVF"; }
put LAB_PIN "$(python3 -c 'import secrets; print(secrets.randbelow(9000) + 1000)')"
put WAZUH_HOST 127.0.0.1
put WAZUH_PORT 514
put SYSLOG_HOST iam-lab
put PI_ENV "$D/../.env"
put PI_CTR iamlab-privacyidea
put PI_DB_CTR iamlab-pi-db
put PI_NET iamlab-pi_default
put CROSS_USER lab.twin
put PUSHWATCH_DB_PASSWORD "$(rnd)"
set -a; . "$ENVF"; . "$PI_ENV"; set +a
PI_URL="http://127.0.0.1:${PI_PORT:?PI_PORT missing from $PI_ENV}"
export PI_URL
IMG=localhost/iamlab-pushwatch:1
FWD=iamlab-pushwatch
CHANGED=

# --- 1. privacyIDEA itself ---------------------------------------------------------------------
for c in "$PI_DB_CTR" "$PI_CTR"; do
  podman container exists "$c" || die "container $c does not exist: deploy privacyIDEA first"
  [ "$(podman inspect -f '{{.State.Running}}' "$c")" = true ] || { podman start "$c" >/dev/null; say "started $c"; }
done
for i in $(seq 1 60); do
  curl -s -o /dev/null -m 3 "$PI_URL/" && break
  [ "$i" = 60 ] && die "privacyIDEA did not answer on $PI_URL"
  sleep 2
done

# --- 2 + 4. policies, realm, lab user, phone -----------------------------------------------------
if ! podman exec "$PI_CTR" grep -q "^${CROSS_USER}:" /var/lib/privacyidea/users; then
  podman exec "$PI_CTR" sh -c "printf '%s:x:1900:1900:Lab Twin,,,,%s@lab.invalid:/home/%s:/bin/sh\n' '$CROSS_USER' '$CROSS_USER' '$CROSS_USER' >> /var/lib/privacyidea/users"
  say "lab user $CROSS_USER added"
fi
# Phone keys can approve logins. They live apart from the forwarder's state, which the forwarder can read.
mkdir -p "$D/phones" "$D/state"; chmod 700 "$D/phones" "$D/state"
[ -f "$D/state/$CROSS_USER.json" ] && mv "$D/state/$CROSS_USER.json" "$D/phones/"
VPHONE_STATE="$D/phones" VPHONE_PIN="$LAB_PIN" python3 - "$D" <<'PY' || die "policy / phone setup"
import os, sys
sys.path.insert(0, sys.argv[1])
from vphone import Api, ApiError, Phone
url = os.environ["PI_URL"]
api = Api(url).login(os.environ["PI_ADMIN"], os.environ["PI_ADMIN_PASSWORD"])
api.admin("POST", "/policy/pf-push-enroll", {
    "scope": "enrollment", "active": "true", "realm": "",
    "action": f"push_registration_url={url}/ttype/push, push_firebase_configuration=poll only"})
api.admin("POST", "/realm/labnm", {"resolvers": "files"})
api.admin("POST", "/policy/pf-push-presence", {
    "scope": "authentication", "active": "true", "realm": "labnm",
    "action": "push_require_presence, push_presence_options=NUMERIC, push_presence_num_options=3"})
print("[up] policies: pf-push-enroll (poll only), pf-push-presence (realm labnm, 3 numbers)")
user = os.environ["CROSS_USER"]
state = os.path.join(os.environ["VPHONE_STATE"], user + ".json")
tokens = api.admin("GET", "/token/?" + f"user={user}&realm=lab&type=push")["result"]["value"]["tokens"]
live = {t["serial"] for t in tokens if t.get("rollout_state") == "enrolled" and t.get("active")}
keep = None
if os.path.exists(state):
    keep = Phone.load(state).serial
    if keep not in live:
        keep = None
for t in tokens:                                  # at most one phone for the permanent user
    if t["serial"] != keep:
        api.admin("DELETE", "/token/" + t["serial"])
if keep is None:
    phone = Phone.enroll(api, user, "lab", os.environ["VPHONE_PIN"])
    phone.save(state)
    print(f"[up] phone enrolled for {user}: {phone.serial}")
PY

# --- 3. the forwarder's read-only view --------------------------------------------------------
# The password goes in on standard input as a psql variable, so it is never on a command line.
{ printf '\\set pw %s\n' "$PUSHWATCH_DB_PASSWORD"; cat <<'SQL'; } | podman exec -i "$PI_DB_CTR" psql -U pi -d pi -X -q -v ON_ERROR_STOP=1 >/dev/null || die "read-only role"
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pushwatch_ro') THEN CREATE ROLE pushwatch_ro LOGIN; END IF;
END $$;
ALTER ROLE pushwatch_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD :'pw';
ALTER ROLE pushwatch_ro SET default_transaction_read_only = on;
ALTER ROLE pushwatch_ro SET statement_timeout = '15s';
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM pushwatch_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE pi FROM PUBLIC;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO pushwatch_ro;
GRANT SELECT ON authentication_log, authentication_log_reason TO pushwatch_ro;
GRANT SELECT (serial, tokentype) ON token TO pushwatch_ro;
SQL
say "database role pushwatch_ro: authentication log + (serial, tokentype) of tokens, read-only, own password"

# --- 5. Okta: the logs-only service app (only when asked for) ------------------------------------
if [ -n "${OKTA_ADMIN_ENV:-}" ] && ! have OKTA_CLIENT_ID; then
  ( cd "$D" && OKTA_ADMIN_ENV="$OKTA_ADMIN_ENV" python3 okta_setup.py ) || die "Okta service app"
  set -a; . "$ENVF"; set +a
fi
have OKTA_CLIENT_ID && say "Okta feed: configured (logs-only service app)" || say "Okta feed: not configured (privacyIDEA only)"

# --- 6. settings the forwarder derives from this deployment ------------------------------------
# Everything that reaches privacyIDEA through its published port shows up as ONE address (the
# container runtime's forwarder). That address is a front end, not a client: without this the
# spray rule would treat the whole workstation as one attacker. The up.sh login above is the probe.
FRONT=$(podman exec -i "$PI_DB_CTR" psql -U pi -d pi -X -q -tA -c \
  "select source_ip from authentication_log where endpoint = '/auth' and username = '$PI_ADMIN' order by id desc limit 1")
case "$FRONT" in *[!0-9a-fA-F.:]*|'') die "could not determine the published-port address" ;; esac
[ "$(sed -n 's/^SPRAY_IGNORE=//p' "$ENVF")" = "$FRONT" ] || { setv SPRAY_IGNORE "$FRONT"; say "published-port address $FRONT is excluded from the spray rule"; }
# One person, two account names: tell the correlator the Okta test login and the lab user are the same human.
ALIASES="$D/aliases.json"
WANT='{}'
[ -n "${OKTA_TEST_LOGIN:-}" ] && WANT=$(python3 -c 'import json, sys; print(json.dumps({"okta:" + sys.argv[1].lower(): sys.argv[2]}))' "$OKTA_TEST_LOGIN" "$CROSS_USER")
[ "$(cat "$ALIASES" 2>/dev/null)" = "$WANT" ] || ( umask 077; printf '%s\n' "$WANT" > "$ALIASES" )

# --- 7. the forwarder: its own container, its own short list of secrets -----------------------------
# The container gets the code (read-only), the Okta log key (read-only), a state directory, and the
# environment below. It does NOT get: a container runtime, this directory's .env (lab PIN, how to
# reach the SIEM host), the phone keys, the privacyIDEA admin login, or anything else from $HOME.
podman image exists "$IMG" || { podman build -q -t "$IMG" "$D" >/dev/null || die "image build"; say "image $IMG built"; }
FENV="$D/.forwarder.env"
{
  set -a; . "$ENVF"; set +a
  printf 'WAZUH_HOST=%s\nWAZUH_PORT=%s\nSYSLOG_HOST=%s\n' "$WAZUH_HOST" "$WAZUH_PORT" "$SYSLOG_HOST"
  printf 'PI_DB_HOST=%s\nPI_DB_ROLE=pushwatch_ro\nPI_DB=pi\nPGPASSWORD=%s\n' "$PI_DB_CTR" "$PUSHWATCH_DB_PASSWORD"
  printf 'SPRAY_IGNORE=%s\nALIASES_FILE=/app/aliases.json\nSTATE_DIR=/state\n' "$SPRAY_IGNORE"
  if have OKTA_CLIENT_ID; then
    printf 'OKTA_ORG=%s\nOKTA_CLIENT_ID=%s\nOKTA_KID=%s\nOKTA_KEY_FILE=/app/okta-key.pem\n' "$OKTA_ORG" "$OKTA_CLIENT_ID" "${OKTA_KID:-pushwatch-1}"
  fi
  for k in BURST_N BURST_WIN DRIP_N DRIP_WIN PRESSURE_N PRESSURE_WIN SPRAY_USERS SPRAY_WIN CROSS_N CROSS_WIN GUESS_N VALIDITY FEED_DOWN_SEC KEEP_DOMAIN OKTA_POLL OKTA_TO_SIEM; do
    [ -n "${!k:-}" ] && printf '%s=%s\n' "$k" "${!k}"
  done
} > "$FENV.new"
chmod 600 "$FENV.new"
cmp -s "$FENV.new" "$FENV" 2>/dev/null && rm -f "$FENV.new" || { mv "$FENV.new" "$FENV"; CHANGED=1; }

KEYMOUNT=
have OKTA_CLIENT_ID && KEYMOUNT="-v ${OKTA_KEY_FILE}:/app/okta-key.pem:ro,z "
UNITF="$HOME/.config/systemd/user/iam-pushwatch-forward.service"
mkdir -p "$(dirname "$UNITF")"
UNIT_WANT="[Unit]
Description=IAM lab: MFA push-fatigue forwarder (privacyIDEA + Okta -> Wazuh), in its own container

[Service]
ExecStartPre=-/usr/bin/podman rm -f -i $FWD
ExecStart=/usr/bin/podman run --rm --name $FWD --network $PI_NET --read-only --cap-drop=all --security-opt no-new-privileges --pids-limit 64 --memory 256m --env-file $FENV -v $D/pushwatch.py:/app/pushwatch.py:ro,z -v $D/okta_feed.py:/app/okta_feed.py:ro,z -v $ALIASES:/app/aliases.json:ro,z ${KEYMOUNT}-v $D/state:/state:z $IMG
ExecStop=/usr/bin/podman stop -t 5 $FWD
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target"
if [ "$(cat "$UNITF" 2>/dev/null)" != "$UNIT_WANT" ]; then
  printf '%s\n' "$UNIT_WANT" > "$UNITF"; systemctl --user daemon-reload; CHANGED=1; say "forwarder unit installed"
fi
systemctl --user enable -q iam-pushwatch-forward 2>/dev/null || true
if ! systemctl --user is-active -q iam-pushwatch-forward; then
  systemctl --user start iam-pushwatch-forward; say "forwarder started"
elif [ -n "$CHANGED" ] || [ "$(podman inspect -f '{{.State.Running}}' "$FWD" 2>/dev/null)" != true ]; then
  systemctl --user restart iam-pushwatch-forward; say "forwarder restarted (settings changed)"
fi
say "PUSHLAB_UP"
