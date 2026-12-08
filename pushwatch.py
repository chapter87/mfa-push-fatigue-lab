#!/usr/bin/env python3
"""Detect MFA push fatigue by what happens to a person, not by how fast it happens.

The usual detection for push bombing (MITRE T1621) is a rate rule: N push challenges for
one account inside a short window. It is easy to stay under: send them slowly, send them
from several addresses, or send one each to many people. This forwarder keeps a short
history per *person* across two identity providers and reports the patterns a rate rule
does not see, plus the one that matters most: somebody finally tapping "approve".

Feeds
  pi    privacyIDEA's authentication log, read through a read-only database role
  okta  Okta's System Log, read with a credential that holds one scope (see okta_feed.py)

Events (field `event=`), all keyed on the person (`path=`):

  push-sent / push-approved / push-declined / push-cancelled    routine, for the timeline
  push-reported            the user answered "this was not me" - somebody else holds a
                           working first factor
  push-answer-failed       an answer on the phone channel that the server refused. The log
                           cannot tell a wrong number-matching tap from a bad signature, and
                           the endpoint is unauthenticated: anyone who knows a token's serial
                           can cause one. Treat it as a hint, never as proof of a tap.
  push-burst               N unanswered pushes inside a short window (the classic rule,
                           but per person: rotating source addresses do not reset it)
  push-drip                unanswered pushes paced to stay under the burst rule
  push-spray               one address pushing to several people, one or two each
  cross-idp-pressure       unanswered pushes for one person on both identity providers
  approved-under-pressure  an approval that follows pushes nobody approved, follows the same
                           person's "not me" report, or came after failed answers on the
                           same challenge. Judged again if the pressure is only learned
                           afterwards (one provider's log arriving later than the other's).
  login-after-pressure     the login that completed on such an approval, and from where
  authlog-row-deleted      a log row this forwarder had already read is gone
  feed-down / feed-restored  the forwarder lost (regained) one of its feeds; "pi-sweep" is the
                           deletion sweep, watched separately from the row reader
  feed-reset               the log's row ids went backwards: it was emptied or restored
  feed-gap                 rows were written while the forwarder was away for longer than
                           its memory, and were never judged
  heartbeat                once a minute, numbered. This is UDP: the forwarder cannot know
                           whether anybody is listening, so something on the receiving
                           side has to notice when the numbers stop.

"Unanswered" means not approved: still open, declined, or reported. A push the user
cancelled themselves ("I started this and changed my mind") is their own and does not
count towards a burst, drip, spray or cross-provider alert. It does count when an approval
is judged: a tired person dismissing prompts must not wash the trail clean. An alert uses
up the pushes it reported, so the same five are not announced twice and the next alert
needs new ones.

What this cannot see: pressure slower than its windows (by default, fewer than three
unapproved pushes in a day before the approval), and anything on a provider it has no feed
for. Every threshold has an edge; these are where they are.

Only event names, user names, addresses, serials and counts leave the box: no PIN, no
signature, no challenge nonce. User names are attacker-controlled input (anyone can type
one into a login form), so every field is reduced to a safe character set before sending.

Env (all optional; a sibling .env file is read for anything not already set):
  WAZUH_HOST (127.0.0.1)  WAZUH_PORT (514)  SYSLOG_HOST (iam-lab)
  PI_DB_HOST ()  PGPASSWORD   reach the database over the network as PI_DB_ROLE (preferred:
                              the forwarder then needs no access to the container runtime)
  PI_DB_CTR (iamlab-pi-db)    ...or, with PI_DB_HOST unset, through `podman exec` (socket)
  PI_DB (pi)  PI_DB_ROLE (pushwatch_ro)                               the read-only view
  PI_POLL (1)  PI_SWEEP (20)      seconds between reads / between deletion sweeps
  OKTA_ORG, OKTA_CLIENT_ID, OKTA_KEY_FILE, OKTA_KID                  unset = no Okta feed
  OKTA_POLL (15)  OKTA_TO_SIEM (1) also hand raw push-send events to the SIEM's Okta rules
  ALIASES_FILE ()         JSON map for people whose names differ between providers
  KEEP_DOMAIN (0)         1 = alice@a.example and alice@b.example are different people
                          (default: the part before @ is the person, so an e-mail style
                          login on one provider matches a bare user name on the other)
  SPRAY_IGNORE ()         comma list of front-end addresses the spray rule should skip
  BURST_N (5) BURST_WIN (120)  DRIP_N (6) DRIP_WIN (1800)  PRESSURE_N (3) PRESSURE_WIN (86400)
  SPRAY_USERS (3) SPRAY_WIN (600)  CROSS_N (3) CROSS_WIN (600)  GUESS_N (2)  VALIDITY (300)
  FEED_DOWN_SEC (60)  HEARTBEAT_SEC (60)  PERSON_MAX (2000)  STATE_DIR (./state)
"""
import bisect
import calendar
import json
import os
import queue
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import OrderedDict, namedtuple

Event = namedtuple("Event", "event path remote detail")

PUSH_PREFIX = "PIPU"
_PHONE = {"CHALLENGE_ANSWERED_OUT_OF_BAND": "approved", "CHALLENGE_DECLINED": "declined",
          "CHALLENGE_DECLINED_UNKNOWN_TRIGGER": "reported", "CHALLENGE_CANCELLED": "cancelled",
          "CHALLENGE_ANSWERED_FAIL": "wrong"}
_SPLIT = re.compile(r"[,\s]+")


# =============================== parsing (pure) ======================================

def split_row(line):
    """One feed line is one JSON array, so nothing a user typed can end a row early."""
    try:
        row = json.loads(line)
    except ValueError:
        return None
    return row if isinstance(row, list) else None


def parse_pi_row(f):
    """[id, epoch, username, realm, event_type, source_ip, endpoint, serial, transaction, push_serials]"""
    try:
        rid, ts = int(f[0]), float(f[1])
        user, _realm, etype, src, endpoint, serial, tx, push_serials = (str(x or "") for x in f[2:10])
    except (ValueError, IndexError, TypeError):
        return None
    serials = [s for s in _SPLIT.split(serial) if s]
    known = [s for s in _SPLIT.split(push_serials) if s]
    push = (known or [s for s in serials if s.startswith(PUSH_PREFIX)] or [None])[0]
    if endpoint.startswith("/ttype/"):                  # the phone speaking
        kind = _PHONE.get(etype)
        push = push or (serials[0] if serials else "")
    elif etype == "CHALLENGE_TRIGGERED":
        kind = "sent" if push else None
    elif etype == "LOGIN_SUCCESS" and tx and endpoint.startswith("/validate/"):
        kind = "login"
    else:
        kind = None                                     # incl. the login client's echo of a decline
    if not kind:
        return None
    return {"idp": "pi", "kind": kind, "user": user, "src": src or None, "serial": push or "",
            "tx": tx or None, "ts": ts, "id": rid, "etype": etype}


def _iso(text):
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?Z$", text or "")
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    return calendar.timegm((y, mo, d, h, mi, s)) + float(m.group(7) or 0)


def parse_okta_event(e):
    try:
        etype, uuid, ts = e["eventType"], e["uuid"], _iso(e["published"])
        result = (e.get("outcome") or {}).get("result")
    except (KeyError, TypeError):
        return None
    if ts is None:
        return None
    if etype == "system.push.send_factor_verify_push":
        kind = "sent" if result == "SUCCESS" else None
    elif etype == "user.authentication.auth_via_mfa":
        factor = ((e.get("debugContext") or {}).get("debugData") or {}).get("factor")
        kind = "approved" if result == "SUCCESS" and factor == "OKTA_VERIFY_PUSH" else None
    elif etype == "user.mfa.okta_verify.deny_push":
        kind = "declined"
    elif etype == "user.account.report_suspicious_activity_by_enduser":
        kind = "reported"
    else:
        kind = None
    if not kind:
        return None
    person = next((t.get("alternateId") for t in (e.get("target") or [])
                   if isinstance(t, dict) and t.get("type") == "User" and t.get("alternateId")), None)
    person = person or (e.get("actor") or {}).get("alternateId") or ""
    return {"idp": "okta", "kind": kind, "user": person, "src": (e.get("client") or {}).get("ipAddress"),
            "serial": "", "tx": None, "ts": ts, "id": uuid, "etype": etype}


# =============================== correlation (pure) ==================================

class _Push:
    __slots__ = ("idp", "ident", "src", "serial", "tx", "ts", "state", "wrong", "used", "pressured", "told", "login")

    def __init__(self, idp, ident, src, serial, tx, ts):
        self.idp, self.ident, self.src, self.serial, self.tx, self.ts = idp, ident, src, serial, tx, ts
        self.state, self.wrong, self.used, self.pressured, self.told, self.login = "open", 0, set(), None, False, None

    def pressure(self):
        return self.state in ("open", "declined", "reported")

    def __lt__(self, other):
        return self.ts < other.ts


class _Approval:
    """One approval, kept for a while so it can be judged again when earlier pushes turn up late."""
    __slots__ = ("ident", "idp", "t", "push", "src", "flagged")

    def __init__(self, ident, idp, t, push, src):
        self.ident, self.idp, self.t, self.push, self.src, self.flagged = ident, idp, t, push, src, False


def _best_window(cands, p, win, ok):
    """The largest run of candidates, no longer than `win`, that contains p and satisfies ok().

    `cands` is sorted by time. Only runs that start within `win` before p can contain it, and
    each run is a slice, so a flood of pushes costs a few bisections each, not a rescan.
    """
    ts = [q.ts for q in cands]
    best = []
    for i in range(bisect.bisect_left(ts, p.ts - win), bisect.bisect_right(ts, p.ts)):
        j = bisect.bisect_right(ts, ts[i] + win)
        if j - i > len(best):
            members = cands[i:j]
            if ok(members):
                best = members
    return best


def _sources(hit):
    srcs = sorted({q.src for q in hit if q.src})
    return (srcs[0] if len(srcs) == 1 else "multiple" if srcs else "-"), len(srcs)


def _idps(hit):
    return "+".join(sorted({q.idp for q in hit}))


class Correlator:
    def __init__(self, burst_n=5, burst_win=120, drip_n=6, drip_win=1800, pressure_n=3, pressure_win=86400,
                 spray_users=3, spray_win=600, cross_n=3, cross_win=600, guess_n=2, validity=300,
                 aliases=None, spray_ignore=(), seen_max=20000, keep_domain=False, person_max=2000):
        self.burst_n, self.burst_win = burst_n, burst_win
        self.drip_n, self.drip_win = drip_n, drip_win
        self.pressure_n, self.pressure_win = pressure_n, pressure_win
        self.spray_users, self.spray_win = spray_users, spray_win
        self.cross_n, self.cross_win = cross_n, cross_win
        self.guess_n, self.validity = guess_n, validity
        self.aliases = {k.lower(): v for k, v in (aliases or {}).items()}
        self.spray_ignore = set(spray_ignore)
        self.keep_domain = keep_domain
        self.person_max = person_max
        self.parked = OrderedDict()  # (idp, transaction) -> answers read before the push they belong to
        self.approvals = {}         # person -> recent approvals, oldest first
        self.horizon = max(burst_win, drip_win, pressure_win, spray_win, cross_win) + validity + 60
        self.people = {}            # person -> pushes, oldest first
        self.by_tx = {}             # (idp, transaction) -> push
        self.by_src = {}            # source address -> pushes, oldest first
        self.seen = OrderedDict()   # (idp, row id) already processed
        self.seen_max = seen_max

    def ident(self, idp, user):
        """The person behind an account name: an alias if one is configured, else the local part."""
        u = (user or "").strip().lower()
        return self.aliases.get(f"{idp}:{u}") or self.aliases.get(u) or (u if self.keep_domain else u.split("@")[0]) or "-"

    def size(self):
        return sum(len(v) for v in self.people.values())

    # --- entry points ----------------------------------------------------------------------
    def on_event(self, ev, emit=True):
        """Feed one normalised event. With emit=False the state is rebuilt and nothing is returned."""
        if ev.get("id") is not None:
            key = (ev["idp"], ev["id"], ev.get("ts"))       # a row id used again after the log was emptied is a new row
            if key in self.seen:
                return []
            self.seen[key] = None
            while len(self.seen) > self.seen_max:
                self.seen.popitem(last=False)
        out = getattr(self, "_" + ev["kind"])(ev)
        return out if emit else []

    def tick(self, now):
        """Forget pushes that can no longer be part of any window."""
        cutoff = now - self.horizon
        for ident in [k for k, v in self.people.items() if v and v[0].ts < cutoff]:
            keep = [p for p in self.people[ident] if p.ts >= cutoff]
            for p in self.people[ident]:
                if p.ts < cutoff and p.tx and self.by_tx.get((p.idp, p.tx)) is p:
                    del self.by_tx[(p.idp, p.tx)]
            if keep:
                self.people[ident] = keep
            else:
                del self.people[ident]
        for ident in [k for k, v in self.approvals.items() if v and v[0].t < cutoff]:
            keep = [a for a in self.approvals[ident] if a.t >= cutoff]
            if keep:
                self.approvals[ident] = keep
            else:
                del self.approvals[ident]
        for src in [k for k, v in self.by_src.items() if v and v[0].ts < cutoff]:
            keep = [p for p in self.by_src[src] if p.ts >= cutoff]
            if keep:
                self.by_src[src] = keep
            else:
                del self.by_src[src]
        return []

    # --- one handler per kind --------------------------------------------------------------
    def _sent(self, ev):
        ident = self.ident(ev["idp"], ev["user"])
        p = _Push(ev["idp"], ident, ev.get("src"), ev.get("serial") or "", ev.get("tx"), ev["ts"])
        bisect.insort(self.people.setdefault(ident, []), p)
        if p.tx:
            self.by_tx[(p.idp, p.tx)] = p
        if p.src:
            bisect.insort(self.by_src.setdefault(p.src, []), p)
            if len(self.by_src[p.src]) > self.person_max:
                del self.by_src[p.src][0]
        mine = self.people[ident]
        if len(mine) > self.person_max:                    # a flood is announced long before this; keep the newest
            old = mine.pop(0)
            if old.tx and self.by_tx.get((old.idp, old.tx)) is old:
                del self.by_tx[(old.idp, old.tx)]
        out = [Event("push-sent", ident, p.src, f"{p.idp}/{p.serial or '-'}")]
        for late in self.parked.pop((p.idp, p.tx), []) if p.tx else []:
            out += getattr(self, "_" + late["kind"])(late)  # the answer was read first; it belongs here
        out += self._burst(p) + self._drip(p) + self._spray(p) + self._cross(p)
        for a in self.approvals.get(ident, []):            # this push is older than an approval already judged
            if not a.flagged and a.t >= p.ts:
                out += self._judge(a, late=True)
        return out

    def _burst(self, p):
        cands = [q for q in self.people[p.ident] if q.pressure() and "burst" not in q.used]
        hit = _best_window(cands, p, self.burst_win, lambda m: len(m) >= self.burst_n)
        if not hit:
            return []
        for q in hit:
            q.used.add("burst")
        remote, n_src = _sources(hit)
        return [Event("push-burst", p.ident, remote,
                      f"n={len(hit)};win={self.burst_win:g}s;idps={_idps(hit)};sources={n_src}")]

    def _drip(self, p):
        cands = [q for q in self.people[p.ident] if q.pressure() and not (q.used & {"burst", "drip"})]
        hit = _best_window(cands, p, self.drip_win, lambda m: len(m) >= self.drip_n)
        if not hit:
            return []
        for q in hit:
            q.used.add("drip")
        remote, n_src = _sources(hit)
        return [Event("push-drip", p.ident, remote,
                      f"n={len(hit)};span={int(hit[-1].ts - hit[0].ts)}s;win={self.drip_win:g}s;"
                      f"idps={_idps(hit)};sources={n_src}")]

    def _spray(self, p):
        if not p.src or p.src in self.spray_ignore:
            return []
        cands = [q for q in self.by_src[p.src] if q.pressure() and "spray" not in q.used]
        hit = _best_window(cands, p, self.spray_win, lambda m: len({q.ident for q in m}) >= self.spray_users)
        if not hit:
            return []
        for q in hit:
            q.used.add("spray")
        who = list(OrderedDict.fromkeys(q.ident for q in hit))
        return [Event("push-spray", "*", p.src,
                      f"users={len(who)};pushes={len(hit)};win={self.spray_win:g}s;who={','.join(who[:6])}")]

    def _cross(self, p):
        cands = [q for q in self.people[p.ident] if q.pressure() and "cross" not in q.used]
        hit = _best_window(cands, p, self.cross_win,
                           lambda m: len(m) >= self.cross_n and len({q.idp for q in m}) >= 2)
        if not hit:
            return []
        for q in hit:
            q.used.add("cross")
        remote, n_src = _sources(hit)
        return [Event("cross-idp-pressure", p.ident, remote,
                      f"n={len(hit)};idps={_idps(hit)};win={self.cross_win:g}s;sources={n_src}")]

    def _park(self, ev):
        """An answer whose push has not been read yet (two rows, read in the wrong order): keep it for _sent."""
        key = (ev["idp"], ev["tx"])
        self.parked.setdefault(key, []).append(ev)
        self.parked.move_to_end(key)
        while len(self.parked) > 500:
            self.parked.popitem(last=False)
        return []

    def _find(self, ev):
        """The push an answer belongs to: by transaction, else the newest open one in time."""
        if ev.get("tx"):
            return self.by_tx.get((ev["idp"], ev["tx"]))
        ident = self.ident(ev["idp"], ev["user"])
        for q in reversed(self.people.get(ident, [])):
            if q.idp == ev["idp"] and q.state == "open" and 0 <= ev["ts"] - q.ts <= self.validity:
                return q
        return None

    def _approved(self, ev):
        p = self._find(ev)
        if p is None and ev.get("tx"):
            return self._park(ev)
        ident = p.ident if p else self.ident(ev["idp"], ev["user"])
        if p:
            p.state = "approved"
        out = [Event("push-approved", ident, ev.get("src"), f"{ev['idp']}/{(p.serial if p else ev.get('serial')) or '-'}")]
        a = _Approval(ident, ev["idp"], ev["ts"], p, (p.src if p else None) or ev.get("src"))
        self.approvals.setdefault(ident, []).append(a)
        return out + self._judge(a)

    def _judge(self, a, late=False):
        """Was this approval given under pressure? Pushes it counts are used up, so one campaign is one alert."""
        prior = [q for q in self.people.get(a.ident, [])
                 if q is not a.push and q.state != "approved" and "verdict" not in q.used
                 and a.t - self.pressure_win <= q.ts <= a.t]
        n = {s: sum(q.state == s for q in prior) for s in ("open", "declined", "reported", "cancelled")}
        wrong = a.push.wrong if a.push else 0
        reason = ("after-report" if n["reported"] else "pressure" if len(prior) >= self.pressure_n
                  else "after-failed-answers" if wrong >= self.guess_n else None)
        if not reason:
            return []
        a.flagged = True
        for q in prior:
            q.used.add("verdict")
        out = [Event("approved-under-pressure", a.ident, a.src,
                     f"{reason};unanswered={n['open']};declined={n['declined']};reported={n['reported']};"
                     f"cancelled={n['cancelled']};failed={wrong};idp={a.idp}" + (";late" if late else ""))]
        if a.push:
            a.push.pressured = reason
            if a.push.login and not a.push.told:           # the login was seen before the pressure was
                a.push.told = True
                out.append(Event("login-after-pressure", a.ident, a.push.login, f"{reason};idp={a.idp};late"))
        return out

    def _answer(self, ev, state, name):
        p = self._find(ev)
        if p is None and ev.get("tx"):
            return self._park(ev)
        ident = p.ident if p else self.ident(ev["idp"], ev["user"])
        if p:
            p.state = state
        return [Event(name, ident, (p.src if p else None) or ev.get("src"),
                      f"{ev['idp']}/{(p.serial if p else ev.get('serial')) or '-'}")]

    def _declined(self, ev):
        return self._answer(ev, "declined", "push-declined")

    def _reported(self, ev):
        return self._answer(ev, "reported", "push-reported")

    def _cancelled(self, ev):
        return self._answer(ev, "cancelled", "push-cancelled")

    def _wrong(self, ev):
        p = self.by_tx.get((ev["idp"], ev["tx"])) if ev.get("tx") else None
        ident = p.ident if p else self.ident(ev["idp"], ev["user"])
        if p:
            p.wrong += 1
        tail = f"failed={p.wrong}" if p else "unmatched"
        return [Event("push-answer-failed", ident, ev.get("src"),
                      f"{ev['idp']}/{(p.serial if p else ev.get('serial')) or '-'};{tail}")]

    def _login(self, ev):
        p = self.by_tx.get((ev["idp"], ev["tx"])) if ev.get("tx") else None
        if p is None and ev.get("tx"):
            return self._park(ev)
        if not p or p.told:
            return []
        if not p.pressured:
            p.login = ev.get("src") or "-"                 # remembered in case the pressure is learned later
            return []
        p.told = True
        return [Event("login-after-pressure", p.ident, ev.get("src"), f"{p.pressured};idp={ev['idp']}")]


class FeedWatch:
    """Says when a feed has been unusable for too long, reminds while it stays that way, and says when it is back.

    A feed is judged by its last GOOD answer, not by its last error: a reader that hangs, or
    one that succeeds and fails in turns, has not answered either.
    """

    def __init__(self, after=60, remind=900):
        self.after, self.remind = after, remind
        self.good = {}              # feed -> when it last answered (or when we started waiting for it)
        self.why = {}               # feed -> the last error it gave
        self.down = {}              # feed -> when we last said so

    def expect(self, feed, now):
        self.good.setdefault(feed, now)

    def ok(self, feed, now):
        self.good[feed] = now
        self.why.pop(feed, None)
        if feed in self.down:
            del self.down[feed]
            return [Event("feed-restored", feed, "-", "ok")]
        return []

    def fail(self, feed, now, why):
        self.good.setdefault(feed, now)
        self.why[feed] = why
        return self._judge(feed, now)

    def _judge(self, feed, now):
        quiet = now - self.good[feed]
        if quiet < self.after:
            return []
        if feed in self.down and now - self.down[feed] < self.remind:
            return []
        again = ";still" if feed in self.down else ""
        self.down[feed] = now
        return [Event("feed-down", feed, "-", f"for={int(quiet)}s;{self.why.get(feed, 'no-answer')}{again}")]

    def stale(self, now):
        out = []
        for feed in list(self.good):
            out += self._judge(feed, now)
        return out


class RowWatch:
    """Remembers which log rows were read, and notices when one of them disappears."""

    def __init__(self, keep=3600, burst=5):
        self.keep, self.burst = keep, burst
        self.rows = {}              # id -> (when seen, person, event type)

    def saw(self, rid, now, ident, etype):
        self.rows.setdefault(rid, (now, ident, etype))

    def lowest(self):
        return min(self.rows) if self.rows else None

    def sweep(self, present, now):
        for rid in [r for r, v in self.rows.items() if now - v[0] > self.keep]:
            del self.rows[rid]                          # old rows may be cleaned up legitimately
        missing = sorted(r for r in self.rows if r not in present)
        out = []
        for rid in missing[:self.burst]:
            _, ident, etype = self.rows.pop(rid)
            out.append(Event("authlog-row-deleted", ident or "-", "-", f"id={rid};type={etype}"))
        rest = missing[self.burst:]
        if rest:
            for rid in rest:
                del self.rows[rid]
            out.append(Event("authlog-row-deleted", "*", "-", f"more={len(rest)};ids={rest[0]}-{rest[-1]}"))
        return out


# =============================== output (pure) ========================================

def sani(value, limit, extra=""):
    """Reduce a field to a safe token: no whitespace, bounded length, a small alphabet."""
    return re.sub(r"[^A-Za-z0-9_.:@\[\]/+*-" + re.escape(extra) + "]", "_", str(value or ""))[:limit] or "-"


def _stamp():
    return time.strftime("%b %e %H:%M:%S")


def format_event(e, host):
    return (f"<14>{_stamp()} {sani(host, 48)} nhilab: src=pushwatch event={sani(e.event, 32)} "
            f"path={sani(e.path, 80)} remote={sani(e.remote, 64)} from={sani(e.detail, 180, '=;,')}")


_OKTA_KEEP = {"eventType": None, "published": None, "uuid": None, "displayMessage": None, "severity": None,
              "outcome": ("result", "reason"), "actor": ("alternateId", "displayName", "type"),
              "client": ("ipAddress",)}


def okta_siem_line(raw, host):
    """A trimmed copy of one Okta event, in the shape the SIEM's existing Okta rules decode.

    Only listed keys are copied and empty ones are left out: the indexer behind the SIEM
    rejects a document whose field is null in one event and an object in the next.
    """
    def cut(v):
        return v[:256] if isinstance(v, str) else v        # one oversized display name must not eat the datagram

    doc = {"_source": "okta"}
    for key, sub in _OKTA_KEEP.items():
        val = raw.get(key)
        if val is None:
            continue
        doc[key] = {k: cut(val[k]) for k in sub if isinstance(val, dict) and val.get(k) is not None} if sub else cut(val)
    targets = [{k: cut(t[k]) for k in ("type", "alternateId", "displayName") if t.get(k) is not None}
               for t in (raw.get("target") or [])[:8] if isinstance(t, dict)]
    if targets:
        doc["target"] = targets
    return f"<14>{_stamp()} {sani(host, 48)} " + json.dumps(doc, separators=(",", ":"))


# =============================== I/O shell ============================================

HERE = os.path.dirname(os.path.abspath(__file__))

ROWS_SQL = (
    "select json_build_array(l.id, extract(epoch from l.timestamp), coalesce(l.username,''), coalesce(l.realm,''), "
    "l.event_type, coalesce(l.source_ip,''), coalesce(l.endpoint,''), coalesce(l.serial,''), "
    "coalesce(l.transaction_id,''), coalesce((select string_agg(t.serial, ',') from token t "
    "where t.tokentype = 'push' and t.serial = any(string_to_array(replace(coalesce(l.serial,''), ' ', ''), ','))), ''))"
    "::text from authentication_log l where {where} order by l.timestamp, l.id;")
IDS_SQL = "select coalesce(string_agg(id::text, ','), '-') from authentication_log where id >= {lo};"
MAX_SQL = "select coalesce(max(id), 0) from authentication_log;"


# The sibling .env also holds things the lab's checks need (a PIN, how to reach the SIEM host).
# None of that is this process's business, and whatever sits in os.environ is inherited by
# every child it starts: only these names are ever taken from the file.
_ENV_KEYS = {"WAZUH_HOST", "WAZUH_PORT", "SYSLOG_HOST", "PI_DB_HOST", "PI_DB_PORT", "PI_DB_CTR", "PI_DB", "PI_DB_ROLE",
             "PI_POLL", "PI_SWEEP", "OKTA_ORG", "OKTA_CLIENT_ID", "OKTA_KEY_FILE", "OKTA_KID", "OKTA_POLL", "OKTA_TO_SIEM",
             "ALIASES_FILE", "KEEP_DOMAIN", "SPRAY_IGNORE", "BURST_N", "BURST_WIN", "DRIP_N", "DRIP_WIN", "PRESSURE_N",
             "PRESSURE_WIN", "SPRAY_USERS", "SPRAY_WIN", "CROSS_N", "CROSS_WIN", "GUESS_N", "VALIDITY", "FEED_DOWN_SEC",
             "STATE_DIR"}


def _load_env():
    envf = os.path.join(HERE, ".env")
    if os.path.exists(envf):
        for line in open(envf):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                if k.strip() in _ENV_KEYS:
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class _Psql:
    """One long-lived psql session; queries are framed by a marker line.

    With a host it is a network login (the password comes from PGPASSWORD, never from argv)
    and this process needs nothing but that password. Without one it goes through
    `podman exec` on the database container, which works out of the box but means the
    forwarder runs as an account that could just as well ask for any other role.
    """

    def __init__(self, ctr, role, db, host=None, port="5432"):
        tail = ["-U", role, "-d", db, "-X", "-q", "-tA"]
        self.cmd = ["psql", "-h", host, "-p", str(port)] + tail if host else ["podman", "exec", "-i", ctr, "psql"] + tail
        self.p = None

    def ask(self, sql, timeout=20):
        if self.p is None or self.p.poll() is not None:
            self.p = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, errors="replace")
        mark = "__END__" + secrets.token_hex(8)
        try:
            self.p.stdin.write(sql + "\n\\echo " + mark + "\n")
            self.p.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            self.close()
            raise RuntimeError(f"database session lost: {e}")
        lines, timer = [], threading.Timer(timeout, self.close)
        timer.start()
        try:
            for line in self.p.stdout:
                line = line.rstrip("\r\n")
                if line == mark:
                    break
                lines.append(line)
            else:
                self.close()
                raise RuntimeError("database session ended: " + " ".join(lines)[-160:])
        finally:
            timer.cancel()
        bad = [x for x in lines if x.startswith(("ERROR:", "FATAL:", "psql:"))]
        if bad:
            raise RuntimeError(bad[0][:160])
        return lines

    def close(self):
        if self.p is not None:
            try:
                self.p.kill()
            except OSError:
                pass
            self.p = None


GAP_SQL = ("select count(*) from authentication_log where id > {last} "
           "and timestamp <= (now() at time zone 'utc') - interval '{horizon} seconds';")


def _pi_reader(q, sess, every, sweep_every, horizon, saved_last, lowest):
    """Reads new rows (with a small overlap for late commits) and, now and then, which ids still exist."""
    last, live_after, first, next_sweep = None, None, True, 0.0
    while True:
        try:
            top = int(sess.ask(MAX_SQL)[0])
            if first:
                live_after = top if saved_last is None else min(saved_last, top)
                if saved_last is not None and top < saved_last:
                    q.put(("pi-reset", time.time(), (saved_last, top)))
                elif saved_last is not None:           # away for longer than we remember? say so
                    missed = int(sess.ask(GAP_SQL.format(last=int(saved_last), horizon=int(horizon)))[0])
                    if missed:
                        q.put(("pi-gap", time.time(), missed))
                where = f"l.timestamp > (now() at time zone 'utc') - interval '{int(horizon)} seconds'"
            else:
                if top < last:                          # ids went backwards: emptied, restored, or its newest rows removed
                    q.put(("pi-reset", time.time(), (last, top)))
                    last = top
                where = f"l.id > {max(0, last - 64)}"
            rows = [r for r in (split_row(x) for x in sess.ask(ROWS_SQL.format(where=where)) if x) if r]
            ids = [int(r[0]) for r in rows if isinstance(r[0], (int, float))]
            if first:
                q.put(("pi-start", time.time(), live_after))
                last = max(ids + [live_after])
                first = False
            elif ids:
                last = max(last, max(ids))
            for i in range(0, len(rows), 500):          # a long replay must not starve everything else
                q.put(("pi-rows", time.time(), rows[i:i + 500]))
            q.put(("pi-ok", time.time(), None))
        except Exception as e:                          # keep the thread alive whatever happens
            q.put(("pi-fail", time.time(), f"{type(e).__name__}:{e}"))
            sess.close()
            time.sleep(3)
        if time.time() >= next_sweep and not first:     # the deletion sweep is its own feed: it can fail alone
            try:
                lo = lowest()
                if lo is not None:
                    text = sess.ask(IDS_SQL.format(lo=int(lo)))[0]
                    q.put(("pi-sweep", time.time(), {int(x) for x in text.split(",") if x.isdigit()}))
                q.put(("pi-sweep-ok", time.time(), None))
            except Exception as e:
                q.put(("pi-sweep-fail", time.time(), f"{type(e).__name__}:{e}"))
                sess.close()
            next_sweep = time.time() + sweep_every
        time.sleep(every)


def _okta_reader(q, every, horizon):
    import okta_feed
    feed, first = None, True
    while True:
        try:
            if feed is None:
                feed = okta_feed.from_env()
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - horizon)) if first else None
            events = feed.poll(since=since)
            first = False
            for i in range(0, len(events), 500):
                q.put(("okta-events", time.time(), events[i:i + 500]))
            q.put(("okta-ok", time.time(), None))
        except Exception as e:
            q.put(("okta-fail", time.time(), f"{type(e).__name__}:{str(e)[:120]}"))
            if getattr(e, "status", None) in (400, 401, 403):
                feed, first = None, True                # start over with a new token and cursor
        time.sleep(every)


def _write_json(path, doc):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    os.replace(tmp, path)


def main():
    _load_env()
    env = os.environ.get
    num = lambda k, d: float(env(k, str(d)))
    wazuh = (env("WAZUH_HOST", "127.0.0.1"), int(env("WAZUH_PORT", "514")))
    host = env("SYSLOG_HOST", "iam-lab")
    state_dir = env("STATE_DIR", os.path.join(HERE, "state"))
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    state_file, status_file = os.path.join(state_dir, "forwarder.json"), os.path.join(state_dir, "status.json")
    aliases = {}
    if env("ALIASES_FILE") and os.path.exists(env("ALIASES_FILE")):
        with open(env("ALIASES_FILE")) as f:
            aliases = json.load(f)
    c = Correlator(burst_n=int(num("BURST_N", 5)), burst_win=num("BURST_WIN", 120),
                   drip_n=int(num("DRIP_N", 6)), drip_win=num("DRIP_WIN", 1800),
                   pressure_n=int(num("PRESSURE_N", 3)), pressure_win=num("PRESSURE_WIN", 86400),
                   spray_users=int(num("SPRAY_USERS", 3)), spray_win=num("SPRAY_WIN", 600),
                   cross_n=int(num("CROSS_N", 3)), cross_win=num("CROSS_WIN", 600),
                   guess_n=int(num("GUESS_N", 2)), validity=num("VALIDITY", 300), aliases=aliases,
                   keep_domain=env("KEEP_DOMAIN", "0") == "1", person_max=int(num("PERSON_MAX", 2000)),
                   spray_ignore={x.strip() for x in env("SPRAY_IGNORE", "").split(",") if x.strip()})
    feeds, rows = FeedWatch(after=num("FEED_DOWN_SEC", 60)), RowWatch()
    try:
        with open(state_file) as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    started = time.time()
    okta_on = bool(env("OKTA_ORG") and env("OKTA_CLIENT_ID") and env("OKTA_KEY_FILE"))
    okta_after = saved.get("okta_last_ts") or started
    okta_seen = OrderedDict((u, None) for u in saved.get("okta_seen", []))
    st = {"pi_last_id": saved.get("pi_last_id"), "okta_last_ts": okta_after, "dirty": False, "saved_at": 0.0}
    status = {"started": started, "feeds": {}}
    beat = {"seq": int(saved.get("beat", 0)), "every": num("HEARTBEAT_SEC", 60), "next": started + 5}
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())    # as PID 1 in a container nothing else would end us cleanly
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    q = queue.Queue(maxsize=2000)
    feeds.expect("pi", started)
    feeds.expect("pi-sweep", started)
    os.environ.setdefault("PGCONNECT_TIMEOUT", "8")
    sess = _Psql(env("PI_DB_CTR", "iamlab-pi-db"), env("PI_DB_ROLE", "pushwatch_ro"), env("PI_DB", "pi"),
                 env("PI_DB_HOST"), env("PI_DB_PORT", "5432"))
    threading.Thread(target=_pi_reader, daemon=True, args=(
        q, sess, num("PI_POLL", 1), num("PI_SWEEP", 20), c.horizon, saved.get("pi_last_id"), rows.lowest)).start()
    if okta_on:
        feeds.expect("okta", started)
        threading.Thread(target=_okta_reader, daemon=True, args=(q, num("OKTA_POLL", 15), c.horizon)).start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    to_siem = env("OKTA_TO_SIEM", "1") == "1"
    print(f"pushwatch up: pi={'network login' if env('PI_DB_HOST') else 'podman exec'} okta={'on' if okta_on else 'off'} "
          f"resume_after_id={saved.get('pi_last_id')}", flush=True)

    def send(msg):
        try:
            sock.sendto(msg.encode(), wazuh)
        except OSError as err:
            print(f"send: {err}", flush=True)

    def save():
        try:
            if st["dirty"]:
                _write_json(state_file, {"pi_last_id": st["pi_last_id"], "okta_last_ts": st["okta_last_ts"],
                                         "okta_seen": list(okta_seen), "beat": beat["seq"]})
                st["dirty"] = False
            _write_json(status_file, status)
        except OSError as err:
            print(f"state: {err}", flush=True)
        st["saved_at"] = time.time()

    live_after = None
    while not stop.is_set():
        try:
            tag, ts, payload = q.get(timeout=0.5)
        except queue.Empty:
            tag = None
        now = time.time()
        evs = []
        if tag == "pi-start":
            live_after = payload
            print(f"feed pi attached: rows after id {live_after} are live", flush=True)
        elif tag == "pi-reset":
            was, top = payload                          # rows above `top` are new from here on, whatever their ids
            live_after, st["pi_last_id"], st["dirty"] = top, top, True
            evs.append(Event("feed-reset", "pi", "-", f"last-id-seen={was};highest-id-now={top}"))
        elif tag == "pi-gap":
            evs.append(Event("feed-gap", "pi", "-", f"rows-never-judged={payload};older-than={int(c.horizon)}s"))
        elif tag == "pi-rows":
            for r in payload:
                try:                                    # one malformed row must not cost the rest of the batch
                    rid = int(r[0])
                    e = parse_pi_row(r)
                    # a name is only repeated to the SIEM for rows about a push: people type passwords into
                    # the user-name box, and those rows (unknown user, no push) are in this log too
                    who = c.ident("pi", e["user"]) if e else "-"
                    # remembered by the row's own time: a row replayed after a restart is not a fresh one
                    rows.saw(rid, min(now, float(r[1])), who, str(r[4]) if len(r) > 4 else "?")
                    if e:
                        evs += c.on_event(e, emit=live_after is not None and rid > live_after)
                    if st["pi_last_id"] is None or rid > st["pi_last_id"]:
                        st["pi_last_id"], st["dirty"] = rid, True
                except Exception as err:
                    print(f"correlate: row skipped: {type(err).__name__}: {err}", flush=True)
        elif tag == "pi-sweep":
            evs += rows.sweep(payload, now)
        elif tag == "okta-events":
            for raw in payload:
                try:
                    e = parse_okta_event(raw)
                    uuid = raw.get("uuid")
                    if not e or uuid in okta_seen:
                        continue
                    live = e["ts"] > okta_after
                    evs += c.on_event(e, emit=live)
                    if live and to_siem and e["kind"] == "sent":
                        line = okta_siem_line(raw, host)
                        send(line)
                        print(line[:160], flush=True)
                    okta_seen[uuid] = None
                    while len(okta_seen) > 2000:
                        okta_seen.popitem(last=False)
                    if e["ts"] > st["okta_last_ts"]:
                        st["okta_last_ts"] = e["ts"]
                    st["dirty"] = True
                except Exception as err:
                    print(f"correlate: event skipped: {type(err).__name__}: {err}", flush=True)
        if tag in ("pi-ok", "okta-ok", "pi-sweep-ok"):
            feed = tag[:-3]
            if feed not in status["feeds"]:
                print(f"feed {feed} answering", flush=True)
            status["feeds"][feed] = now
            evs += feeds.ok(feed, now)
        elif tag in ("pi-fail", "okta-fail", "pi-sweep-fail"):
            print(f"{tag}: {payload}", flush=True)
            evs += feeds.fail(tag[:-5], now, sani(payload, 100))
        evs += feeds.stale(now) + c.tick(now)
        if now >= beat["next"]:
            beat["seq"] += 1
            beat["next"] = now + beat["every"]
            up = ",".join(sorted(f for f in feeds.good if f not in feeds.down)) or "none"
            evs.append(Event("heartbeat", "pushwatch", "-", f"seq={beat['seq']};feeds={up};people={len(c.people)}"))
            st["dirty"] = True
        for e in evs:
            msg = format_event(e, host)
            send(msg)
            if e.event != "heartbeat":
                print(msg, flush=True)
        if evs or now - st["saved_at"] >= 1.0:           # what was announced is recorded at once, not a second later
            save()
    st["dirty"] = True
    save()
    print("pushwatch stopped: position saved", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
