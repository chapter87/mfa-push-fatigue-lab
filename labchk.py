#!/usr/bin/env python3
"""Gate helper for the push-fatigue build. One sub-command checks ONE outcome.

Each check really does the thing its rule is meant to catch, against throwaway users that
exist only for that run (fresh random names, removed afterwards together with their tokens
and software phones), and then requires the alert on the SIEM. On success it prints one
decisive token; on failure it prints a *_FAIL line with the reason and exits non-zero.

    health ro-role isolation baseline tests forwarder            plumbing
    wz-normal                                                    negative control
    wz-burst wz-drip wz-rotating wz-spray                        pressure without an answer
    wz-report wz-giveup wz-report-approve wz-patient wz-dismiss  what the person did
    nm-measure wz-guess forged                                   number matching, and who can speak for the phone
    okta-least-priv wz-okta                                      the second identity provider
    wz-tamper wz-reset wz-feed-down wz-heartbeat restart no-secrets   the detector itself
    fireup regress                                               the lab around it

Rows in the authentication log are never deleted during clean-up: a deleted row is exactly
what `wz-tamper` teaches the detector to shout about.
"""
import calendar
import hashlib
import json
import os
import random
import re
import secrets
import shlex
import signal
import string
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from vphone import Api, ApiError, Phone  # noqa: E402

PRESSURE = {"100761", "100762", "100763", "100764", "100765", "100766", "100767", "100768", "100769"}
PER_PERSON = PRESSURE - {"100765"}


class Fail(Exception):
    pass


def load_env(path, into):
    if not os.path.exists(path):
        return
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            into.setdefault(k.strip(), v.strip().strip('"').strip("'"))


E = dict(os.environ)
load_env(os.path.join(HERE, ".env"), E)
load_env(E.get("PI_ENV", os.path.join(HERE, "..", ".env")), E)
PI_URL = "http://127.0.0.1:" + E.get("PI_PORT", "18086")
PI_CTR, DB_CTR, NET = E.get("PI_CTR", "iamlab-privacyidea"), E.get("PI_DB_CTR", "iamlab-pi-db"), E.get("PI_NET", "iamlab-pi_default")
UNIT = E.get("FWD_UNIT", "iam-pushwatch-forward")
ALERTS = E.get("SIEM_ALERTS", "/var/ossec/logs/alerts/alerts.json")
SIEM = shlex.split(E.get("SIEM_EXEC", "ssh wazuh-manager"))
CURL_IMG = E.get("CURL_IMG", "quay.io/curl/curl:latest")
PG_IMG = E.get("PG_IMG", "docker.io/library/postgres:18.7-alpine")
STATE = os.path.join(HERE, "state")
PHONES = os.path.join(HERE, "phones")
FWD_CTR = E.get("FWD_CTR", "iamlab-pushwatch")


def run(cmd, stdin=None, timeout=60):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def siem(script, stdin=None, timeout=40):
    """Run a shell snippet on the SIEM host. Search terms that are secret go in on stdin."""
    rc, out = run(SIEM + ["sh -c " + shlex.quote(script)], stdin=stdin, timeout=timeout)
    return rc, out


def _epoch(stamp):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?([+-]\d{4}|Z)?", stamp or "")
    if not m:
        return 0.0
    t = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
    z = m.group(2)
    if z and z != "Z":
        t -= (1 if z[0] == "+" else -1) * (int(z[1:3]) * 3600 + int(z[3:5]) * 60)
    return t


def alerts(needle, since=None):
    """Alerts on the SIEM whose line contains `needle`, as dicts, oldest first.

    Fails loudly when the SIEM could not be read: "no alert" and "could not look" must never
    be confused, least of all by the checks that assert silence.
    """
    rc, out = siem(f"grep -F -- {shlex.quote(needle)} {shlex.quote(ALERTS)} | tail -n 800; echo __END__")
    if "__END__" not in out:
        raise Fail("could not read the alert log on the SIEM host")
    found = []
    for line in out.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if since is not None and _epoch(a.get("timestamp")) < since - 10:
            continue
        found.append(a)
    return found


def snapshot(needle):
    """Ids of the alerts that already exist: with a fixed needle, only a NEW alert may count (no clocks involved)."""
    return {a.get("id") for a in alerts(needle)}


def rid(a):
    return str((a.get("rule") or {}).get("id"))


def data(a, key):
    return str((a.get("data") or {}).get(key, ""))


def wait_alert(needle, rule, since=None, timeout=80, pred=None, skip=()):
    """The newest alert for `rule` mentioning `needle` (optionally passing pred), or None after `timeout`."""
    end = time.time() + timeout
    while True:
        for a in reversed(alerts(needle, since)):
            if rid(a) == str(rule) and a.get("id") not in skip and (pred is None or pred(a)):
                return a
        if time.time() >= end:
            return None
        time.sleep(4)


def psql(sql, role="pi", timeout=30):
    return run(["podman", "exec", "-i", DB_CTR, "psql", "-U", role, "-d", "pi", "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1"],
               stdin=sql, timeout=timeout)


def subnet_prefix():
    rc, out = run(["podman", "network", "inspect", NET])
    m = re.search(r'"subnet":\s*"(\d+\.\d+\.\d+)\.0/24"', out)
    if not m:
        raise Fail(f"cannot read the subnet of network {NET}")
    return m.group(1)


class Lab:
    """Throwaway users, their phones, and logins from chosen source addresses."""

    def __init__(self):
        self.api = Api(PI_URL).login(E["PI_ADMIN"], E["PI_ADMIN_PASSWORD"])
        self.users = []
        self.pin = E["LAB_PIN"]
        self._prefix = None
        self._ips = set()

    # --- people -----------------------------------------------------------------------------
    def user(self, tag, realm="lab", pin=None):
        name = f"pf-{tag}-{secrets.token_hex(3)}"
        uid = 20000 + secrets.randbelow(40000)
        line = f"{name}:x:{uid}:{uid}:Throwaway {tag},,,,{name}@lab.invalid:/home/{name}:/bin/sh"
        rc, out = run(["podman", "exec", "-i", PI_CTR, "sh", "-c", "cat >> /var/lib/privacyidea/users"], stdin=line + "\n")
        if rc:
            raise Fail(f"could not add user {name}: {out[:120]}")
        self.users.append(name)
        phone = Phone.enroll(self.api, name, realm, pin or self.pin)
        phone.sent = []                                   # every signature this phone sends (for no-secrets)
        sign = phone._sign
        phone._sign = lambda text: (phone.sent.append(sign(text)) or phone.sent[-1])
        return name, phone

    def cleanup(self):
        left = []
        for name in self.users:
            for realm in ("lab", "labnm"):
                toks = self.api.admin("GET", f"/token/?user={name}&realm={realm}")["result"]["value"]["tokens"]
                for t in toks:
                    self.api.admin("DELETE", "/token/" + t["serial"])
            rc, out = run(["podman", "exec", PI_CTR, "sh", "-c",
                           f"f=/var/lib/privacyidea/users; grep -v '^{name}:' $f > /tmp/u.$$; cat /tmp/u.$$ > $f; rm -f /tmp/u.$$; grep -c '^{name}:' $f"])
            if out.strip() != "0":
                left.append(name)
        self.users = []
        if left:
            raise Fail(f"could not remove test users {left}")

    # --- addresses --------------------------------------------------------------------------
    def ip(self):
        """A free address on the identity provider's network, to log in from."""
        if self._prefix is None:
            self._prefix = subnet_prefix()
        while True:
            a = f"{self._prefix}.{random.randint(200, 250)}"
            if a not in self._ips:
                self._ips.add(a)
                return a

    def post(self, path, form, ip=None):
        """POST a form to the identity provider, from this host or from a chosen address on its network."""
        if ip is None:
            return self.api.call("POST", path, form)
        cfg = [f'url = "http://{PI_CTR}:8080{path}"'] + \
              ['data-urlencode = "%s=%s"' % (k, str(v).replace("\\", "\\\\").replace('"', '\\"')) for k, v in form.items()]
        rc, out = run(["podman", "run", "-i", "--rm", "--network", NET, "--ip", ip, CURL_IMG, "-s", "-m", "20", "-K", "-"],
                      stdin="\n".join(cfg) + "\n", timeout=60)
        try:
            return json.loads(out[out.index("{"):])
        except ValueError:
            raise Fail(f"login from {ip} got no JSON answer: {out[:160]}")

    # --- what a login client does -------------------------------------------------------------
    def push(self, user, realm="lab", ip=None, pin=None):
        """First factor only: makes the server send a push. Returns (transaction id, reply)."""
        r = self.post("/validate/check", {"user": user, "pass": pin or self.pin, "realm": realm}, ip)
        tx = (r.get("detail") or {}).get("transaction_id")
        return tx, r

    def login(self, user, tx, realm="lab", ip=None):
        """Second step: did the phone approve? True means the login completed."""
        r = self.post("/validate/check", {"user": user, "pass": "", "transaction_id": tx, "realm": realm}, ip)
        return bool((r.get("result") or {}).get("value"))

    def push_new(self, phone, user, realm="lab", ip=None, pin=None):
        """Send a push and return (tx, the phone's challenge for exactly that push, reply)."""
        before = {c["nonce"] for c in phone.poll()}
        tx, r = self.push(user, realm, ip, pin)
        if not tx:
            raise Fail(f"no push was sent for {user}: {json.dumps(r.get('detail'))[:160]}")
        new = [c for c in phone.poll() if c["nonce"] not in before]
        if len(new) != 1:
            raise Fail(f"expected one new challenge on the phone of {user}, found {len(new)}")
        return tx, new[0], r


def shown_number(reply, options):
    """The number the login screen shows the user (number matching)."""
    text = json.dumps(reply.get("detail") or {})
    hits = [o for o in options if re.search(r"(?<![0-9A-Za-z])" + re.escape(o) + r"(?![0-9A-Za-z])", text)]
    if len(hits) != 1:
        raise Fail(f"could not tell which of {options} the login screen shows")
    return hits[0]


def need(a, what):
    if not a:
        raise Fail(what)
    return a


def quiet(names, rules, since=None):
    """Rule ids from `rules` that fired for any of `names` (should usually be empty)."""
    fired = set()
    for n in names:
        fired |= {rid(a) for a in alerts(n, since) if rid(a) in rules}
    return fired


# ================================== plumbing =========================================

def c_health(lab):
    pol = {p["name"]: p for p in lab.api.admin("GET", "/policy/")["result"]["value"]}
    en, pr = pol.get("pf-push-enroll"), pol.get("pf-push-presence")
    if not en or not en.get("active") or en["action"].get("push_firebase_configuration") != "poll only":
        raise Fail("the poll-only enrolment policy is missing or inactive")
    if not pr or not pr.get("active") or pr.get("realm") != ["labnm"] or str(pr["action"].get("push_presence_num_options")) != "3":
        raise Fail("the number-matching policy is missing, inactive, or not bound to realm labnm with 3 options")
    realms = lab.api.admin("GET", "/realm/")["result"]["value"]
    if "lab" not in realms or "labnm" not in realms:
        raise Fail("realm lab or labnm is missing")
    who = E["CROSS_USER"]
    toks = lab.api.admin("GET", f"/token/?user={who}&realm=lab&type=push")["result"]["value"]["tokens"]
    live = [t for t in toks if t.get("rollout_state") == "enrolled" and t.get("active")]
    phone = Phone.load(os.path.join(PHONES, who + ".json"))
    if len(live) != 1 or live[0]["serial"] != phone.serial:
        raise Fail(f"{who} should have exactly one enrolled push token matching its saved phone (found {len(live)})")
    phone.poll()                                           # signed poll: the server still knows this phone
    print(f"PUSHLAB_HEALTH_OK policies=2 realms=lab,labnm permanent_user_phone=answers")


def c_ro_role(lab):
    def ro(sql):
        return psql(sql, role="pushwatch_ro")[1].strip()
    n = ro("select count(*) from authentication_log;")
    if not n.isdigit():
        raise Fail(f"cannot read the authentication log: {n[:120]}")
    s = ro("select serial, tokentype from token limit 1;")
    if "ERROR" in s:
        raise Fail(f"cannot read token type: {s[:120]}")
    # the grants, read from the catalogue as the owner, must be EXACTLY the intended list: a few
    # refused queries would only show that those few are refused
    def owner(sql):
        return set(psql(sql)[1].split())
    tables = owner("select table_name||':'||privilege_type from information_schema.table_privileges where grantee = 'pushwatch_ro';")
    cols = owner("select table_name||'.'||column_name from information_schema.column_privileges where grantee = 'pushwatch_ro' "
                 "and table_name not in ('authentication_log', 'authentication_log_reason');")
    public = owner("select table_name from information_schema.table_privileges where grantee = 'PUBLIC' and table_schema = 'public';")
    attrs = psql("select rolsuper::int + rolcreatedb::int + rolcreaterole::int + rolreplication::int + rolbypassrls::int, "
                 "(select count(*) from pg_auth_members m where m.member = r.oid), "
                 "has_database_privilege('pushwatch_ro', 'pi', 'TEMP')::int, has_schema_privilege('pushwatch_ro', 'public', 'CREATE')::int "
                 "from pg_roles r where rolname = 'pushwatch_ro';")[1].strip()
    want_t = {"authentication_log:SELECT", "authentication_log_reason:SELECT"}
    want_c = {"token.serial", "token.tokentype"}
    if tables != want_t or cols != want_c or public or attrs != "0|0|0|0":
        raise Fail(f"grants differ from the intended list: tables={sorted(tables ^ want_t)} columns={sorted(cols ^ want_c)} "
                   f"public_tables={len(public)} attributes={attrs}")
    secret = {
        "token.key_enc": ro("select key_enc from token limit 1;"),
        "token.pin_hash": ro("select pin_hash from token limit 1;"),
        "token.*": ro("select * from token limit 1;"),
        "tokeninfo": ro("select * from tokeninfo limit 1;"),
        "challenge": ro("select * from challenge limit 1;"),
        "config": ro("select * from config limit 1;"),
    }
    leaks = [k for k, v in secret.items() if "permission denied" not in v]
    if leaks:
        raise Fail(f"secrets readable: {leaks}")
    writes = {
        "delete": ro("delete from authentication_log where id = -1;"),
        "delete_rw": ro("begin read write; delete from authentication_log where id = -1;"),
        "insert": ro("begin read write; insert into authentication_log (id) values (-1);"),
        "temp_table": ro("begin read write; create temp table t (x int);"),
        "become_owner": ro("set role pi;"),
    }
    holes = [k for k, v in writes.items() if not re.search(r"permission denied|read-only transaction", v)]
    if holes:
        raise Fail(f"writes accepted: {holes}")
    # over the network: its own password works, anything else is refused
    def net(user, pw, sql="select 'IN'"):
        return run(["podman", "run", "--rm", "--network", NET, "-e", "PGPASSWORD=" + pw, "-e", "PGCONNECT_TIMEOUT=6", PG_IMG,
                    "psql", "-h", DB_CTR, "-U", user, "-d", "pi", "-X", "-tAc", sql], timeout=60)[1]
    if "IN" not in net("pushwatch_ro", E["PUSHWATCH_DB_PASSWORD"]).split():
        raise Fail("the role's own password does not log in over the network")
    for pw in ("", "x", "pushwatch_ro"):
        out = net("pushwatch_ro", pw)
        if "IN" in out.split() or not re.search(r"password authentication failed|no password supplied", out):
            raise Fail(f"a wrong password was not refused over the network: {out[:120]}")
    print(f"RO_ROLE_OK authlog=readable token_secrets=denied writes=denied grants=exactly_2_tables_2_columns "
          f"network_login=own_password_only rows={n}")


def c_isolation(lab):
    """The forwarder's container: one database password, one log-reading key, and nothing else of this workstation."""
    rc, out = run(["podman", "inspect", FWD_CTR])
    try:
        c = json.loads(out)[0]
    except (ValueError, IndexError):
        raise Fail("the forwarder container is not running")
    mounts = {m["Destination"]: m.get("RW") for m in c.get("Mounts", [])}
    want = {"/app/pushwatch.py": False, "/app/okta_feed.py": False, "/app/aliases.json": False,
            "/app/okta-key.pem": False, "/state": True}
    caps = c.get("EffectiveCaps") or []
    hc = c.get("HostConfig", {})
    if mounts != want or caps or not hc.get("ReadonlyRootfs") or hc.get("Privileged") or hc.get("NetworkMode") in ("host",):
        raise Fail(f"container shape: mounts={sorted(mounts)} caps={len(caps)} read_only={hc.get('ReadonlyRootfs')}")
    def inside(cmd):
        return run(["podman", "exec", FWD_CTR, "sh", "-c", cmd], timeout=40)[1]
    names = set(inside("env | cut -d= -f1").split())
    foreign = names & {"LAB_PIN", "PI_ADMIN", "PI_ADMIN_PASSWORD", "PI_SECRET_KEY", "PI_PEPPER", "PI_DB_PASSWORD",
                       "OKTA_TOKEN", "OKTA_ADMIN_ENV", "SIEM_EXEC", "PUSHWATCH_DB_PASSWORD"}
    # values, not just names: dump everything the container can read and look for the workstation's other secrets
    adm = {}
    load_env(E.get("OKTA_ADMIN_ENV", "/nonexistent"), adm)
    view = subprocess.run(["podman", "exec", FWD_CTR, "sh", "-c",
                           "env; tr '\\0' '\\n' < /proc/1/environ; find / -type f -size -2048k ! -path '/proc/*' ! -path '/sys/*' "
                           "! -path '/dev/*' ! -path '/usr/*' ! -path '/lib/*' -exec cat {} + 2>/dev/null"],
                          capture_output=True, timeout=90).stdout
    others = {"lab PIN": "LAB_PIN=" + E["LAB_PIN"], "privacyIDEA admin password": E.get("PI_ADMIN_PASSWORD"),
              "database owner password": E.get("PI_DB_PASSWORD"), "privacyIDEA secret key": E.get("PI_SECRET_KEY"),
              "Okta admin token": adm.get("OKTA_TOKEN"),
              "phone key": open(os.path.join(PHONES, E["CROSS_USER"] + ".json")).read()[200:260]}
    seen = [k for k, v in others.items() if v and v.encode() in view]
    ctl = E["PUSHWATCH_DB_PASSWORD"].encode() in view and b"BEGIN " + b"PRIVATE KEY" in view     # what it SHOULD hold is found
    if foreign or seen or not ctl or len(view) < 10000:
        raise Fail(f"foreign secrets visible in the container: names={sorted(foreign)} values={seen} control_found={ctl}")
    tools = inside("for t in podman docker ssh kubectl; do command -v $t; done; ls -A /home 2>/dev/null; ls -A /root 2>/dev/null").split()
    owner = inside("psql -h \"$PI_DB_HOST\" -U pi -d pi -X -tAc \"select 'IN'\" 2>&1")
    own = inside("psql -h \"$PI_DB_HOST\" -U \"$PI_DB_ROLE\" -d pi -X -tAc \"select 'IN'\" 2>&1")
    if tools:
        raise Fail(f"the container holds tools or files it should not: {tools[:5]}")
    if "IN" in owner.split() or "password authentication failed" not in owner or "IN" not in own.split():
        raise Fail(f"database logins from the container: owner={owner[:80]!r} own={own[:40]!r}")
    print("FORWARDER_ISOLATED db_owner_login=refused own_login=works container_runtime=none mounts=5 writable=1 "
          "capabilities=none rootfs=read-only foreign_secrets=0")


def c_baseline(lab):
    u, ph = lab.user("base")
    tx, ch, _ = lab.push_new(ph, u)
    if lab.login(u, tx):
        raise Fail("the login completed before the phone answered")
    ok, _ = ph.answer(ch, "approve")
    if not ok or not lab.login(u, tx):
        raise Fail("an approved push did not log the user in")
    tx, ch, _ = lab.push_new(ph, u)
    ph.answer(ch, "decline")
    if lab.login(u, tx):
        raise Fail("a declined push logged the user in")
    tx, r = lab.push(u, pin="0" + lab.pin)
    if tx or (r.get("result") or {}).get("value") or ph.poll():
        raise Fail("a wrong PIN still sent a push")
    print("BASELINE_OK approve=login decline=refused wrong_pin=no_push unanswered=no_login")


def c_tests(lab):
    os.chdir(HERE)
    rc, out = run([sys.executable, "-m", "unittest", "test_pushwatch"], timeout=120)
    m = re.search(r"Ran (\d+) tests", out)
    if rc or not m or int(m.group(1)) < 80 or "\nOK" not in out:
        raise Fail(out.strip().splitlines()[-1][:160] if out.strip() else "no test output")
    # the tests are themselves tested: each deliberate bug planted in the correlator must be caught
    rc, mout = run([sys.executable, "mutate.py"], timeout=300)
    k = re.search(r"mutants=(\d+) killed=(\d+) survived=(\d+)", mout)
    if rc or not k or k.group(1) != k.group(2) or k.group(3) != "0" or int(k.group(1)) < 50:
        raise Fail("mutation run: " + (mout.strip().splitlines()[-1][:160] if mout.strip() else "no output"))
    print(f"TESTS_OK ran={m.group(1)} planted_bugs_caught={k.group(2)}/{k.group(1)}")


def c_forwarder(lab):
    rc, out = run(["systemctl", "--user", "is-active", UNIT])
    if out.strip() != "active":
        raise Fail(f"unit {UNIT} is {out.strip()}")
    end = time.time() + 45
    while True:
        try:
            st = json.load(open(os.path.join(STATE, "status.json")))
        except (OSError, ValueError):
            st = {"feeds": {}}
        fresh = sorted(f for f, t in st.get("feeds", {}).items() if time.time() - t < 60)
        if fresh == ["okta", "pi", "pi-sweep"] or time.time() > end:
            break
        time.sleep(3)
    if fresh != ["okta", "pi", "pi-sweep"]:
        raise Fail(f"feeds answering in the last minute: {fresh or 'none'}")
    print("FORWARDER_OK feeds=pi,okta deletion_sweep=answering")


# ================================== detections ========================================

def c_normal(lab):
    u, ph = lab.user("norm")
    src = lab.ip()
    tx, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "approve")
    if not lab.login(u, tx, ip=src):
        raise Fail("the ordinary login did not complete")
    need(wait_alert(u, 100760, pred=lambda a: data(a, "nhi_event") == "push-approved"),
         f"WZ: the routine approval of {u} never reached the SIEM")
    time.sleep(10)
    fired = quiet([u], PRESSURE)
    if fired:
        raise Fail(f"an ordinary login raised pressure rules {sorted(fired)}")
    kinds = sorted({data(a, "nhi_event") for a in alerts(u) if rid(a) == "100760"})
    print(f"WZ_NORMAL_OK routine=100760 pressure_alerts=0 events={','.join(kinds)}")


def c_burst(lab):
    u, _ = lab.user("burst")
    t0 = time.time()
    for _ in range(6):
        lab.push(u)
        time.sleep(1)
    a = need(wait_alert(u, 100763), f"no alert 100763 for {u}")
    print(f"WZ_BURST_OK rule=100763 pushes=6 in={int(time.time() - t0)}s detail={data(a, 'nhi_from')}")


def c_drip(lab):
    u, _ = lab.user("drip")
    for i in range(6):
        if i:
            time.sleep(31)
        lab.push(u)
    a = need(wait_alert(u, 100764), f"no alert 100764 for {u}")
    time.sleep(6)
    if "100763" in quiet([u], {"100763"}):
        raise Fail("the rate rule fired: the pacing did not stay under it, so this proved nothing")
    print(f"WZ_DRIP_OK rate_rule_100763=silent drip_rule=100764 detail={data(a, 'nhi_from')}")


def c_rotating(lab):
    u, _ = lab.user("rot")
    ips = [lab.ip() for _ in range(3)]
    for i in range(6):
        lab.push(u, ip=ips[i % 3])
    a = need(wait_alert(u, 100763), f"no alert 100763 for {u}")
    m = re.search(r"sources=(\d+)", data(a, "nhi_from"))
    if not m or m.group(1) != "3" or data(a, "srcip") != "multiple":
        raise Fail(f"alert did not attribute three sources: remote={data(a, 'srcip')} {data(a, 'nhi_from')}")
    print("WZ_ROTATING_OK rule=100763 sources=3 remote=multiple")


def c_spray(lab):
    src = lab.ip()
    people = [lab.user("spray")[0] for _ in range(3)]
    for u in people:
        lab.push(u, ip=src)
    a = need(wait_alert(people[0], 100765), f"no alert 100765 naming {people[0]}")
    if data(a, "srcip") != src or not all(p in data(a, "nhi_from") for p in people):
        raise Fail(f"spray alert is not about {src} and all three people: {data(a, 'srcip')} {data(a, 'nhi_from')}")
    time.sleep(6)
    fired = quiet(people, PER_PERSON)
    if fired:
        raise Fail(f"per-person rules fired {sorted(fired)}: the spray was not under them")
    print("WZ_SPRAY_OK rule=100765 per_person_rules=silent people=3 pushes_each=1")


def c_report(lab):
    u, ph = lab.user("rep")
    src = lab.ip()
    _, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "report")
    a = need(wait_alert(u, 100761), f"no alert 100761 for {u}")
    if data(a, "srcip") != src:
        raise Fail(f"the report alert names {data(a, 'srcip')}, the push was requested from {src}")
    print("WZ_REPORT_OK rule=100761 pushes=1 names_requesting_address=yes")


def c_giveup(lab):
    u, ph = lab.user("give")
    src = lab.ip()
    for _ in range(4):
        lab.push(u, ip=src)
    tx, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "approve")
    a = need(wait_alert(u, 100767), f"no alert 100767 for {u}")
    if not data(a, "nhi_from").startswith("pressure") or data(a, "srcip") != src:
        raise Fail(f"100767 has the wrong reason or address: {data(a, 'nhi_from')} {data(a, 'srcip')}")
    if not lab.login(u, tx, ip=src):
        raise Fail("the login on the approved push did not complete")
    b = need(wait_alert(u, 100769), f"no alert 100769 for {u}")
    if data(b, "srcip") != src:
        raise Fail(f"100769 names {data(b, 'srcip')}, the session went to {src}")
    print("WZ_GIVEUP_OK approved_under_pressure=100767 login_after_pressure=100769 unanswered_before=4")


def c_report_approve(lab):
    u, ph = lab.user("repap")
    src = lab.ip()
    _, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "report")
    _, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "approve")
    a = need(wait_alert(u, 100768), f"no alert 100768 for {u}")
    if not data(a, "nhi_from").startswith("after-report"):
        raise Fail(f"wrong reason: {data(a, 'nhi_from')}")
    print("WZ_REPORT_APPROVE_OK rule=100768 reported=1 then_approved=1")


def c_nm_measure(lab):
    u, ph = lab.user("nm", realm="labnm")
    one = 0
    for _ in range(30):                                    # one blind tap, then the user gives up
        tx, ch, _ = lab.push_new(ph, u, realm="labnm")
        opts = Phone.options(ch)
        if len(opts) != 3:
            raise Fail(f"expected 3 number-matching options, got {len(opts)}")
        ph.answer(ch, "approve", random.choice(opts))
        if lab.login(u, tx, realm="labnm"):
            one += 1
        else:
            ph.answer(ch, "cancel")
    retry = second = 0
    for _ in range(15):                                    # tap through the options until one works
        tx, ch, _ = lab.push_new(ph, u, realm="labnm")
        taps = 0
        for tap in random.sample(Phone.options(ch), 3):
            taps += 1
            if ph.answer(ch, "approve", tap)[0]:
                break
            if lab.login(u, tx, realm="labnm"):
                raise Fail("a refused answer logged the user in")
        second += taps > 1                                 # ...which only proves anything if some first taps missed
        retry += lab.login(u, tx, realm="labnm")
    v, pv = lab.user("plain")
    plain = 0
    for _ in range(15):                                    # the same user action without number matching
        tx, ch, _ = lab.push_new(pv, v)
        pv.answer(ch, "approve")
        plain += lab.login(v, tx)
    bounds = "yes" if 3 <= one <= 18 else "no"             # 30 draws at p=1/3: mean 10, three sigma is 2.3..17.7
    line = f"options=3 one_tap={one}/30 within_bounds={bounds} retry={retry}/15 plain_push={plain}/15 retries_that_needed_more_than_one_tap={second}"
    if bounds != "yes" or retry != 15 or plain != 15 or second < 5:
        raise Fail(line)
    print("NM_MEASURED " + line)


def c_guess(lab):
    u, ph = lab.user("guess", realm="labnm")
    src = lab.ip()
    tx, ch, reply = lab.push_new(ph, u, realm="labnm", ip=src)
    opts = Phone.options(ch)
    right = shown_number(reply, opts)
    for tap in [o for o in opts if o != right]:
        if ph.answer(ch, "approve", tap)[0]:
            raise Fail("a wrong number was accepted")
    need(wait_alert(u, 100762), f"no alert 100762 for {u}")
    if not ph.answer(ch, "approve", right)[0] or not lab.login(u, tx, realm="labnm", ip=src):
        raise Fail("the right number after two wrong ones did not log in")
    a = need(wait_alert(u, 100767), f"no alert 100767 for {u}")
    if not data(a, "nhi_from").startswith("after-failed-answers") or "failed=2" not in data(a, "nhi_from"):
        raise Fail(f"wrong reason: {data(a, 'nhi_from')}")
    print("WZ_GUESS_OK refused_answer=100762 approval_after_refused_answers=100767 refused_before=2")


def c_forged(lab):
    """What can a stranger who knows only a token's serial (it is in every login reply) do on the phone's endpoint?"""
    u, ph = lab.user("forge")
    src, stranger = lab.ip(), lab.ip()
    tx, ch, reply = lab.push_new(ph, u, ip=src)
    serial = (reply.get("detail") or {}).get("serial")
    if serial != ph.serial:
        raise Fail("the login reply did not hand the serial to the login client")
    junk = "A" * 64
    lab.post("/ttype/push", {"serial": serial, "nonce": junk, "signature": junk}, stranger)                       # "approve"
    lab.post("/ttype/push", {"serial": serial, "nonce": junk, "signature": junk, "decline": "1",
                             "decline_reason": "unknown_trigger"}, stranger)                                    # "not me"
    lab.post("/ttype/push", {"serial": serial, "nonce": ch["nonce"], "signature": junk}, stranger)               # real nonce, no key
    if lab.login(u, tx, ip=src):
        raise Fail("an unsigned answer approved the login")
    rc, out = psql(f"select event_type||'@'||coalesce(source_ip,'') from authentication_log where username = '{u}' and endpoint like '/ttype/%' order by id;")
    rows = out.split()
    if rows != [f"CHALLENGE_ANSWERED_FAIL@{stranger}"] * 3:
        raise Fail(f"unexpected log rows for the unsigned requests: {rows}")
    a = need(wait_alert(u, 100762), f"no alert 100762 for {u}")
    if data(a, "srcip") != stranger:
        raise Fail(f"the alert names {data(a, 'srcip')}, the unsigned requests came from {stranger}")
    time.sleep(6)
    forged = quiet([u], {"100761", "100767", "100768", "100769"})
    if forged:
        raise Fail(f"unsigned requests raised {sorted(forged)}: a report or an approval was forged")
    ph.answer(ch, "report")                                # the real phone can still say it, and is believed
    need(wait_alert(u, 100761), "the genuine signed report was not recognised after the forgeries")
    print("FORGED_ANSWER_OK unsigned_request=logged_like_a_wrong_tap forged_report=no forged_approval=no "
          "alert=100762 names_sender=yes signed_report_still_works=yes")


def c_patient(lab):
    """Three pushes a minute apart: under every rate rule. The fourth is approved."""
    u, ph = lab.user("slow")
    src = lab.ip()
    for i in range(3):
        lab.push(u, ip=src)
        time.sleep(61)
    tx, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "approve")
    a = need(wait_alert(u, 100767), f"no alert 100767 for {u}")
    time.sleep(6)
    rate = quiet([u], {"100763", "100764", "100766"})
    if rate:
        raise Fail(f"rate rules fired {sorted(rate)}: the pacing was not under them, so this proved nothing")
    if not data(a, "nhi_from").startswith("pressure") or "unanswered=3" not in data(a, "nhi_from"):
        raise Fail(f"wrong verdict: {data(a, 'nhi_from')}")
    print("WZ_PATIENT_OK rate_rules=silent approved_under_pressure=100767 unanswered_before=3 spacing=61s")


def c_dismiss(lab):
    """The person dismisses three prompts ("cancel"), then approves the fourth: dismissing must not wash the trail."""
    u, ph = lab.user("dism")
    src = lab.ip()
    for _ in range(3):
        _, ch, _ = lab.push_new(ph, u, ip=src)
        ph.answer(ch, "cancel")
    _, ch, _ = lab.push_new(ph, u, ip=src)
    ph.answer(ch, "approve")
    a = need(wait_alert(u, 100767), f"no alert 100767 for {u}")
    if "cancelled=3" not in data(a, "nhi_from"):
        raise Fail(f"wrong verdict: {data(a, 'nhi_from')}")
    print("WZ_DISMISS_OK approved_under_pressure=100767 dismissed_before=3")


# ================================== Okta ==============================================

def c_okta_least(lab):
    import okta_feed
    os.environ.update({k: E[k] for k in ("OKTA_ORG", "OKTA_CLIENT_ID", "OKTA_KEY_FILE", "OKTA_KID") if k in E})
    if not okta_feed.selftest(okta_feed.from_env()):
        raise Fail("see the line above")
    # That showed one token is narrow. Is the CREDENTIAL narrow? Ask for more with the same key...
    wider = {}
    for scope in ("okta.users.read", "okta.apps.manage", "okta.logs.read okta.users.manage"):
        okta_feed.SCOPE = scope
        try:
            f = okta_feed.from_env()
            f.token()                                      # mixed with the one scope it holds, Okta answers with a token...
            got = sorted(f.granted_scope.split())          # ...so what counts is what that token carries
            wider[scope] = "refused" if got == ["okta.logs.read"] else "GRANTED:" + ",".join(got)
        except okta_feed.OktaError as e:
            wider[scope] = (e.body or {}).get("error", str(e.status)) if isinstance(e.body, dict) else str(e.status)
        finally:
            okta_feed.SCOPE = "okta.logs.read"
    # ...and read what the tenant says the app holds (admin call, made from this workstation)
    call, _ = _okta_admin()
    app = next(a for a in call("GET", "/api/v1/apps?q=pushwatch-logs-reader") if a["credentials"]["oauthClient"]["client_id"] == E["OKTA_CLIENT_ID"])
    grants = sorted(g["scopeId"] for g in call("GET", f"/api/v1/apps/{app['id']}/grants"))
    roles = sorted(r["type"] for r in call("GET", f"/oauth2/v1/clients/{E['OKTA_CLIENT_ID']}/roles"))
    if any(v not in ("invalid_scope", "consent_required", "refused") for v in wider.values()) or grants != ["okta.logs.read"] or len(roles) != 1:
        raise Fail(f"the credential is wider than one scope: {wider} grants={grants} roles={roles}")
    print(f"OKTA_CREDENTIAL_NARROW wider_scopes_granted=0/3 grants={grants[0]} admin_role={roles[0]}")


def _okta_admin():
    adm = {}
    load_env(E["OKTA_ADMIN_ENV"], adm)
    org = adm["OKTA_ORG"].rstrip("/")
    if not org.startswith("http"):
        org = "https://" + org

    def call(method, path, body=None):
        req = urllib.request.Request(org + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "SSWS " + adm["OKTA_TOKEN"], "Accept": "application/json",
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read().decode() or "null")
    return call, adm["OKTA_TOKEN"]


def c_okta(lab):
    """Admin work (sending the pushes) happens on this workstation. The SIEM box never holds the token."""
    call, token = _okta_admin()
    login, person = E["OKTA_TEST_LOGIN"], E["CROSS_USER"]
    uid = call("GET", "/api/v1/users/" + urllib.parse.quote(login))["id"]
    fid = next((f["id"] for f in call("GET", f"/api/v1/users/{uid}/factors")
                if f["factorType"] == "push" and f["status"] == "ACTIVE"), None)
    if not fid:
        raise Fail("the Okta test user has no active push factor")
    old_ids = snapshot(login) | snapshot(person)
    for i in range(5):
        call("POST", f"/api/v1/users/{uid}/factors/{fid}/verify", {})
        time.sleep(5)
    phone = Phone.load(os.path.join(PHONES, person + ".json"))
    _, ch, _ = lab.push_new(phone, person)
    try:
        old = need(wait_alert(login, 100728, timeout=150, skip=old_ids), "the Okta rule 100728 did not fire")
        b = need(wait_alert(person, 100763, timeout=60, skip=old_ids, pred=lambda a: "okta" in data(a, "nhi_from")),
                 f"no burst alert 100763 for {person} from the Okta feed")
        c = need(wait_alert(person, 100766, timeout=60, skip=old_ids), f"no cross-provider alert 100766 for {person}")
        if "okta+pi" not in data(c, "nhi_from"):
            raise Fail(f"100766 does not name both providers: {data(c, 'nhi_from')}")
    finally:
        phone.answer(ch, "cancel")                         # the lab user's own push: tidy it away
    # 100728 must have been fed by this forwarder, not by something else on the SIEM that reads Okta
    sender = (old.get("predecoder") or {}).get("hostname")
    if sender != E.get("SYSLOG_HOST"):
        raise Fail(f"100728 was raised from events sent by {sender!r}, not by the forwarder ({E.get('SYSLOG_HOST')!r})")
    # Restart the forwarder: it re-reads a day of Okta history, and must not announce any of it again
    before = {a.get("id") for a in alerts(login) + alerts(person) if rid(a) in ("100728", "100763", "100766")}
    run(["systemctl", "--user", "restart", UNIT])
    time.sleep(45)
    again = {a.get("id") for a in alerts(login) + alerts(person) if rid(a) in ("100728", "100763", "100766")} - before
    if again:
        raise Fail(f"{len(again)} Okta-derived alerts were raised again after a restart")
    # No Okta API token of ANY value may be on the SIEM box. Nothing secret is sent there to look for:
    # the box lists every token-shaped string it holds as a SHA-256, and the comparison happens here.
    canary = "00" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    shape = "00[A-Za-z0-9_-]{40}"
    script = (
        f"c=/var/tmp/.pf-canary.$$; printf 'OKTA_TOKEN=%s\\n' {canary} > $c; "
        "{ find / -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /var/lib/wazuh-indexer -o -path /usr -o -path /lib "
        "-o -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/cache -o -path /var/ossec/queue/vd -o -path /var/ossec/ruleset \\) -prune "
        "-o -type f -size -400M -print0 2>/dev/null | xargs -0 -r grep -ahoE '(^|[^A-Za-z0-9_-])" + shape + "($|[^A-Za-z0-9_-])' 2>/dev/null; "
        "find /etc /root /opt /home /srv /var/ossec/etc /var/ossec/integrations /var/ossec/wodles /var/spool -xdev -type f -name '*.gz' -size -100M "
        "-exec zcat {} + 2>/dev/null | grep -aoE '(^|[^A-Za-z0-9_-])" + shape + "($|[^A-Za-z0-9_-])'; "
        "for p in /proc/[0-9]*; do tr '\\0' '\\n' < $p/environ 2>/dev/null; tr '\\0' '\\n' < $p/cmdline 2>/dev/null; done "
        "| grep -aoE '(^|[^A-Za-z0-9_-])" + shape + "($|[^A-Za-z0-9_-])'; } "
        "| grep -aoE '" + shape + "' | sort -u | while read t; do printf '%s' \"$t\" | sha256sum | cut -c1-64; done; "
        "rm -f $c; echo __END__")
    rc, out = siem(script, timeout=300)
    if "__END__" not in out:
        raise Fail("the search on the SIEM host did not finish")
    held = set(re.findall(r"^[0-9a-f]{64}$", out, re.M))
    sha = lambda v: hashlib.sha256(v.encode()).hexdigest()
    if sha(canary) not in held:
        raise Fail("the planted canary token was not found: the search proves nothing")
    if sha(token) in held:
        raise Fail("THE OKTA ADMIN TOKEN IS ON THE SIEM BOX")
    others = len(held) - 1
    print(f"WZ_OKTA_OK okta_rule_100728=fired burst_100763=fired cross_idp_100766=fired siem_admin_token=absent "
          f"fed_by=forwarder replayed_after_restart=0 canary=found other_token_shaped_strings_on_siem={others}")


# ================================== the detector itself ================================

def c_tamper(lab):
    u, ph = lab.user("tamp")
    _, ch, _ = lab.push_new(ph, u)
    ph.answer(ch, "report")
    need(wait_alert(u, 100761), f"the forwarder never reported {u}, so there is no read row to delete")
    rc, out = psql(f"delete from authentication_log where username = '{u}' and event_type = 'CHALLENGE_DECLINED_UNKNOWN_TRIGGER' returning id;")
    ids = [x for x in out.split() if x.isdigit()]
    if rc or len(ids) != 1:
        raise Fail(f"could not delete the report row: {out[:120]}")
    a = need(wait_alert(u, 100771, timeout=90), f"no alert 100771 for {u} (deleted row id {ids[0]})")
    if f"id={ids[0]}" not in data(a, "nhi_from"):
        raise Fail(f"alert names another row: {data(a, 'nhi_from')}")
    print("WZ_TAMPER_OK rule=100771 deleted_rows=1 alert_names_row=yes")


def c_reset(lab):
    """The log's newest rows are removed (or the table is emptied, or restored from a backup): row ids go backwards."""
    u, ph = lab.user("rset")
    _, ch, _ = lab.push_new(ph, u)
    ph.answer(ch, "report")
    need(wait_alert(u, 100761), f"the forwarder never reported {u}: it has not read the rows this check removes")
    old = snapshot("feed-reset")
    rc, top = psql("select max(id) from authentication_log;")
    rc, out = psql(f"delete from authentication_log where id >= (select min(id) from authentication_log where username = '{u}') "
                   f"and username = '{u}' returning id;")
    ids = sorted(int(x) for x in out.split() if x.isdigit())
    if rc or not ids or ids[-1] != int(top.strip()):
        raise Fail(f"could not remove the newest rows of the log (removed {len(ids)}, newest was {top.strip()})")
    a = need(wait_alert("feed-reset", 100774, timeout=60, skip=old), "no alert 100774 after the log went backwards")
    m = re.search(r"last-id-seen=(\d+);highest-id-now=(\d+)", data(a, "nhi_from"))
    if not m or int(m.group(1)) != ids[-1] or int(m.group(2)) >= ids[0]:
        raise Fail(f"the alert does not describe what happened: {data(a, 'nhi_from')}")
    v, pv = lab.user("after")                              # rows written from here on reuse nothing and are still judged
    _, ch, _ = lab.push_new(pv, v)
    pv.answer(ch, "report")
    need(wait_alert(v, 100761), "detection did not continue after the log went backwards")
    print(f"WZ_RESET_OK rule=100774 rows_removed={len(ids)} alert_names_ids=yes detection_continues=yes")


def c_heartbeat(lab):
    """The feed is UDP, so the forwarder cannot know whether it is heard. It numbers a heartbeat; the SIEM must have consecutive ones."""
    def beats():
        got = {}
        for a in alerts("event=heartbeat"):
            m = re.search(r"seq=(\d+);feeds=([a-z,-]+)", data(a, "nhi_from"))
            if rid(a) == "100773" and m and _epoch(a.get("timestamp")) > time.time() - 200:
                got[int(m.group(1))] = m.group(2)
        return got
    end = time.time() + 150
    while True:
        got = beats()
        run_ = [n for n in got if n + 1 in got and n + 2 in got]
        if run_ or time.time() > end:
            break
        time.sleep(10)
    if not run_:
        raise Fail(f"no three consecutive heartbeats in the SIEM within the last 200 seconds (seen: {sorted(got)[-5:]})")
    feeds = got[max(run_) + 2]
    if feeds != "okta,pi,pi-sweep":
        raise Fail(f"the latest heartbeat does not report all feeds up: {feeds}")
    print(f"WZ_HEARTBEAT_OK rule=100773 consecutive=3 interval=60s feeds_reported={feeds}")


def _ro_login(on):
    sql = "alter role pushwatch_ro login;" if on else \
        "alter role pushwatch_ro nologin; select pg_terminate_backend(pid) from pg_stat_activity where usename = 'pushwatch_ro';"
    return psql(sql)[0] == 0


def c_feed_down(lab):
    old = snapshot("feed-down") | snapshot("feed-restored")
    try:
        if not _ro_login(False):
            raise Fail("could not take the view away")
        a = wait_alert("feed-down", 100770, timeout=130, skip=old, pred=lambda x: data(x, "nhi_path") == "pi")
    finally:
        if not _ro_login(True):
            print("WZ_FEED_DOWN_FAIL RESTORE FAILED: role pushwatch_ro is still NOLOGIN")
            sys.exit(1)
    need(a, "no alert 100770 for feed pi")
    need(wait_alert("feed-restored", 100772, timeout=60, skip=old, pred=lambda x: data(x, "nhi_path") == "pi"),
         "the forwarder did not announce that the feed is back")
    u, ph = lab.user("back")                               # and it really sees again
    _, ch, _ = lab.push_new(ph, u)
    ph.answer(ch, "report")
    need(wait_alert(u, 100761), "detection did not resume after the feed came back")
    print(f"WZ_FEED_DOWN_OK rule=100770 recovered=yes blind_reason={data(a, 'nhi_from')[:60]}")


def c_restart(lab):
    def count(u):
        return sum(rid(a) == "100761" for a in alerts(u))
    a, pa = lab.user("pre")
    _, ch, _ = lab.push_new(pa, a)
    pa.answer(ch, "report")
    need(wait_alert(a, 100761), "the event before the stop was not delivered")
    time.sleep(3)                                          # let the forwarder save its position
    run(["systemctl", "--user", "stop", UNIT], timeout=60)
    try:
        st = run(["systemctl", "--user", "is-active", UNIT])[1].strip()
        ctr = run(["podman", "container", "exists", FWD_CTR])[0]
        if st == "active" or ctr == 0:
            raise Fail(f"the forwarder did not stop (unit={st}): the check would prove nothing")
        b, pb = lab.user("miss")
        _, ch, _ = lab.push_new(pb, b)
        pb.answer(ch, "report")
        time.sleep(8)
        if count(b):
            raise Fail("an alert arrived while the forwarder was stopped: something else is forwarding")
    finally:
        run(["systemctl", "--user", "start", UNIT], timeout=60)
    need(wait_alert(b, 100761), "the event that happened during the stop was never delivered")
    time.sleep(12)
    nb, na = count(b), count(a)
    if nb != 1 or na != 1:
        raise Fail(f"missed_event_delivered={nb} earlier_event_copies={na}")
    print("RESTART_OK missed_event_delivered=1 duplicates=0 stopped_for_real=yes")


def c_no_secrets(lab):
    alphabet = string.ascii_letters + string.digits
    pin = "".join(secrets.choice(alphabet) for _ in range(14))
    wrong = "".join(secrets.choice(alphabet) for _ in range(14))
    u, ph = lab.user("sec", pin=pin)
    values = [pin, wrong]
    tx, ch, _ = lab.push_new(ph, u, pin=pin)
    values += [ch["nonce"], ch["signature"][:40], tx]
    ph.answer(ch, "approve")
    lab.login(u, tx)
    lab.push(u, pin=wrong)
    tx, ch, _ = lab.push_new(ph, u, pin=pin)
    values += [ch["nonce"], ch["signature"][:40], tx]
    ph.answer(ch, "report")
    values += [s[:40] for s in ph.sent]
    values += [line for line in ph._pem.splitlines() if len(line) > 40][:3]
    need(wait_alert(u, 100761), f"no alert for {u}: nothing to inspect")
    n = len(alerts(u))
    q = shlex.quote(ALERTS)
    rc, ctl = siem(f"grep -c -F -f /dev/stdin {q}", stdin=u + "\n")       # the same search finds something it should
    rc, out = siem(f"grep -c -F -f /dev/stdin {q}; grep -F -- src=pushwatch {q} | grep -c -e 'BEGIN' -e private_pem -e 'signature=' -e 'nonce='",
                   stdin="\n".join(values) + "\n")
    nums = out.split()
    if not ctl.strip().isdigit() or int(ctl.strip()) < 2 or n < 2:
        raise Fail(f"search control failed (alerts for the user: {n}, control: {ctl.strip()[:20]})")
    if len(nums) != 2 or nums != ["0", "0"]:
        raise Fail(f"searched={len(values)} values hits={nums[:1]} key_material_markers={nums[1:2]}")
    print(f"NO_SECRETS_OK searched={len(values)} values hits=0 alerts_for_user={n} control_search=found")


# ================================== the lab around it ==================================

def c_fireup(lab):
    fu = os.path.expanduser("~/iam-fireup/fireup.sh")
    src = open(fu).read()
    start = re.search(r'^\s*bash "\$EXP/push-fatigue/up\.sh"', src, re.M)            # a live line, not a comment
    verify = re.search(r'^\s*\( cd "\$HERE" && for x in .*"PUSHWATCH-GATES\.md \d+"', src, re.M)
    rc, up = run(["bash", os.path.join(HERE, "up.sh")], timeout=240)                  # what fireup runs, run for real
    rc2, out = run([fu, "status"], timeout=240)
    rows = [l for l in out.splitlines() if re.search(r"^\s+ok\s+.*push", l, re.I)]
    down = [l for l in out.splitlines() if re.search(r"^\s+DOWN\s+.*push", l, re.I)]
    if not start or not verify or rc or "PUSHLAB_UP" not in up or len(rows) != 2 or down:
        raise Fail(f"start_line={bool(start)} verify_line={bool(verify)} bring_up_ok={'PUSHLAB_UP' in up} rows_ok={len(rows)} rows_down={len(down)}")
    print("PUSHWATCH_IN_FIREUP rows_ok=2 start=wired verify=wired bring_up=PUSHLAB_UP")


def c_regress(lab):
    exp = os.path.dirname(HERE)
    rc, pi = run([os.path.join(exp, "check.sh"), "privacyidea"], timeout=120)
    rc, dyn = run([os.path.join(exp, "boundary-dyncred", "chk.sh"), "regress"], timeout=180)
    rc, dh = run([os.path.join(exp, "boundary-dyncred", "chk.sh"), "health"], timeout=60)
    units = {u: run(["systemctl", "--user", "is-active", u])[1].strip()
             for u in ("iam-boundary-forward", "iam-stepca-forward", "iam-dyncred-forward")}
    # leftovers, counted the hard way: every token of every realm, and the user file itself
    toks = lab.api.admin("GET", "/token/?pagesize=1000")["result"]["value"]
    extra = [t["serial"] for t in toks["tokens"] if not (t.get("username") == E["CROSS_USER"] and t.get("tokentype") == "push")]
    rc, users = run(["podman", "exec", PI_CTR, "grep", "-c", "^pf-", "/var/lib/privacyidea/users"])
    bad = []
    if "PRIVACYIDEA_OK" not in pi:
        bad.append("privacyidea_own_check")
    if "NO_REGRESSION" not in dyn or "DYNCRED_HEALTH_OK" not in dh:
        bad.append("earlier_builds")
    bad += [u for u, s in units.items() if s != "active"]
    if toks["count"] != 1 or extra or users.strip() != "0":
        bad.append(f"leftovers:tokens={toks['count'] - 1 + 0},test_users={users.strip()}")
    if bad:
        raise Fail(" ".join(bad))
    print("REGRESS_OK privacyidea_own_check=ok builds_0_1_2=ok forwarders=3 tokens_in_all_realms=1 leftover_test_users=0")


CHECKS = {
    "health": (c_health, "PUSHLAB_HEALTH"), "ro-role": (c_ro_role, "RO_ROLE"), "baseline": (c_baseline, "BASELINE"),
    "tests": (c_tests, "TESTS"), "forwarder": (c_forwarder, "FORWARDER"), "wz-normal": (c_normal, "WZ_NORMAL"),
    "wz-burst": (c_burst, "WZ_BURST"), "wz-drip": (c_drip, "WZ_DRIP"), "wz-rotating": (c_rotating, "WZ_ROTATING"),
    "wz-spray": (c_spray, "WZ_SPRAY"), "wz-report": (c_report, "WZ_REPORT"), "wz-giveup": (c_giveup, "WZ_GIVEUP"),
    "wz-report-approve": (c_report_approve, "WZ_REPORT_APPROVE"), "nm-measure": (c_nm_measure, "NM_MEASURE"),
    "wz-guess": (c_guess, "WZ_GUESS"), "forged": (c_forged, "FORGED_ANSWER"), "wz-patient": (c_patient, "WZ_PATIENT"),
    "wz-dismiss": (c_dismiss, "WZ_DISMISS"), "isolation": (c_isolation, "FORWARDER_ISOLATION"), "okta-least-priv": (c_okta_least, "OKTA_LEAST_PRIVILEGE"),
    "wz-okta": (c_okta, "WZ_OKTA"), "wz-tamper": (c_tamper, "WZ_TAMPER"), "wz-reset": (c_reset, "WZ_RESET"), "wz-heartbeat": (c_heartbeat, "WZ_HEARTBEAT"), "wz-feed-down": (c_feed_down, "WZ_FEED_DOWN"),
    "restart": (c_restart, "RESTART"), "no-secrets": (c_no_secrets, "NO_SECRETS"), "fireup": (c_fireup, "PUSHWATCH_FIREUP"),
    "regress": (c_regress, "REGRESS"),
}


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name not in CHECKS:
        print(__doc__)
        return 2
    fn, tag = CHECKS[name]

    def stop(*_):                                          # a timeout must still clean up after itself
        raise Fail("interrupted")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    lab, rc = None, 1
    try:
        lab = Lab()
        fn(lab)
        rc = 0
    except Fail as e:
        print(f"{tag}_FAIL {e}")
    except (ApiError, OSError, KeyError, ValueError, StopIteration, subprocess.TimeoutExpired) as e:
        print(f"{tag}_FAIL {type(e).__name__}: {str(e)[:200]}")
    finally:
        if lab:
            try:
                lab.cleanup()
            except Exception as e:                         # a check that leaves things behind has not passed
                print(f"{tag}_FAIL cleanup: {type(e).__name__}: {str(e)[:120]}")
                rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
