import pathlib, subprocess, sys, tempfile, shutil
src = pathlib.Path("pushwatch.py").read_text()
tests = pathlib.Path("test_pushwatch.py").read_text()
M = [
 ("burst counts approved", 'return self.state in ("open", "declined", "reported")', 'return self.state in ("open", "declined", "reported", "approved")'),
 ("burst counts cancelled", 'return self.state in ("open", "declined", "reported")', 'return self.state in ("open", "declined", "reported", "cancelled")'),
 ("declined not pressure", 'return self.state in ("open", "declined", "reported")', 'return self.state in ("open", "reported")'),
 ("burst never consumes", '            q.used.add("burst")', '            pass'),
 ("drip recounts burst", 'not (q.used & {"burst", "drip"})', 'not (q.used & {"drip"})'),
 ("drip never consumes", '            q.used.add("drip")', '            pass'),
 ("spray counts pushes not people", "len({q.ident for q in m}) >= self.spray_users", "len(m) >= self.spray_users"),
 ("spray ignores allow-list", "if not p.src or p.src in self.spray_ignore:", "if not p.src:"),
 ("spray never consumes", '            q.used.add("spray")', '            pass'),
 ("cross needs one idp only", "len({q.idp for q in m}) >= 2", "len({q.idp for q in m}) >= 1"),
 ("cross never consumes", '            q.used.add("cross")', '            pass'),
 ("pressure threshold off by one", "len(prior) >= self.pressure_n", "len(prior) > self.pressure_n"),
 ("pressure threshold too low", "len(prior) >= self.pressure_n", "len(prior) >= self.pressure_n - 1"),
 ("pressure window ignored", "a.t - self.pressure_win <= q.ts <= a.t", "q.ts <= a.t"),
 ("report ignored", '"after-report" if n["reported"] else ', ''),
 ("guess threshold", "wrong >= self.guess_n", "wrong >= 1"),
 ("failed answers ignored", 'else "after-failed-answers" if wrong >= self.guess_n else None', 'else None'),
 ("cancel washes the trail", 'q is not a.push and q.state != "approved" and "verdict" not in q.used', 'q is not a.push and q.state in ("open", "declined", "reported") and "verdict" not in q.used'),
 ("campaign announced again", '        for q in prior:\n            q.used.add("verdict")\n', ''),
 ("verdict never revisited", "            if not a.flagged and a.t >= p.ts:\n                out += self._judge(a, late=True)\n", ""),
 ("flagged approvals judged again", "if not a.flagged and a.t >= p.ts:", "if a.t >= p.ts:"),
 ("late login forgotten", "            p.login = ev.get(\"src\") or \"-\"                 # remembered in case the pressure is learned later\n", ""),
 ("late login repeated", "            if a.push.login and not a.push.told:           # the login was seen before the pressure was\n                a.push.told = True\n", "            if a.push.login:\n"),
 ("approvals never pruned", "            keep = [a for a in self.approvals[ident] if a.t >= cutoff]", "            keep = list(self.approvals[ident])"),
 ("domain always kept", '(u if self.keep_domain else u.split("@")[0])', 'u'),
 ("okta strings unbounded", "        return v[:256] if isinstance(v, str) else v", "        return v"),
 ("okta targets unbounded", '(raw.get("target") or [])[:8]', '(raw.get("target") or [])'),
 ("approved stays open", '        if p:\n            p.state = "approved"\n', ''),
 ("okta time match takes any state", 'q.idp == ev["idp"] and q.state == "open" and', 'q.idp == ev["idp"] and'),
 ("okta time match ignores validity", "0 <= ev[\"ts\"] - q.ts <= self.validity", "0 <= ev[\"ts\"] - q.ts"),
 ("login always reported", "        if not p.pressured:\n            p.login", "        if False:\n            p.login"),
 ("login reported repeatedly", "        p.told = True\n", ""),
 ("remote of approval is the phone", 'a = _Approval(ident, ev["idp"], ev["ts"], p, (p.src if p else None) or ev.get("src"))', 'a = _Approval(ident, ev["idp"], ev["ts"], p, ev.get("src"))'),
 ("reused id swallowed", 'key = (ev["idp"], ev["id"], ev.get("ts"))', 'key = (ev["idp"], ev["id"])'),
 ("dedupe off", "            if key in self.seen:\n                return []\n", ""),
 ("silent replay leaks", "        return out if emit else []", "        return out"),
 ("alias ignored", 'self.aliases.get(f"{idp}:{u}") or self.aliases.get(u) or ', ''),
 ("identity keeps the domain", '(u if self.keep_domain else u.split("@")[0])', '(u if self.keep_domain else u)'),
 ("echo of decline counted", '    if endpoint.startswith("/ttype/"):                  # the phone speaking', '    if True:'),
 ("non-push trigger counted", 'kind = "sent" if push else None', 'kind = "sent"'),
 ("login without tx kept", 'elif etype == "LOGIN_SUCCESS" and tx and endpoint.startswith("/validate/"):', 'elif etype == "LOGIN_SUCCESS" and endpoint.startswith("/validate/"):'),
 ("okta any factor approves", 'result == "SUCCESS" and factor == "OKTA_VERIFY_PUSH"', 'result == "SUCCESS"'),
 ("okta failure approves", 'result == "SUCCESS" and factor == "OKTA_VERIFY_PUSH"', 'factor == "OKTA_VERIFY_PUSH"'),
 ("okta actor instead of target", "    person = person or (e.get(\"actor\") or {}).get(\"alternateId\") or \"\"", "    person = (e.get(\"actor\") or {}).get(\"alternateId\") or \"\""),
 ("feed-down immediately", "        if quiet < self.after:\n            return []\n", ""),
 ("feed-down repeats at once", "if feed in self.down and now - self.down[feed] < self.remind:", "if False:"),
 ("feed-down never reminds", "if feed in self.down and now - self.down[feed] < self.remind:", "if feed in self.down:"),
 ("feed-restored never", '            del self.down[feed]\n            return [Event("feed-restored", feed, "-", "ok")]', '            del self.down[feed]'),
 ("hung feed unnoticed", "        self.good[feed] = now\n        self.why.pop(feed, None)", "        self.good.pop(feed, None)\n        self.why.pop(feed, None)"),
 ("error text dropped", "{self.why.get(feed, 'no-answer')}", "no-answer"),
 ("parked answers dropped", "            out += getattr(self, \"_\" + late[\"kind\"])(late)  # the answer was read first; it belongs here", "            pass"),
 ("parked answers unbounded", "        while len(self.parked) > 500:\n            self.parked.popitem(last=False)\n", ""),
 ("early approval not parked", "        if p is None and ev.get(\"tx\"):\n            return self._park(ev)\n        ident = p.ident if p else self.ident(ev[\"idp\"], ev[\"user\"])\n        if p:\n            p.state = \"approved\"", "        ident = p.ident if p else self.ident(ev[\"idp\"], ev[\"user\"])\n        if p:\n            p.state = \"approved\""),
 ("person history unbounded", "        if len(mine) > self.person_max:", "        if False:"),
 ("source history unbounded", "            if len(self.by_src[p.src]) > self.person_max:", "            if False:"),
 ("window search starts too late", "bisect.bisect_left(ts, p.ts - win)", "bisect.bisect_right(ts, p.ts - win)"),
 ("window search too wide", "j = bisect.bisect_right(ts, ts[i] + win)", "j = bisect.bisect_right(ts, ts[i] + win * 2)"),
 ("row watch flags old rows", "        for rid in [r for r, v in self.rows.items() if now - v[0] > self.keep]:\n            del self.rows[rid]                          # old rows may be cleaned up legitimately\n", ""),
 ("row watch repeats", "            _, ident, etype = self.rows.pop(rid)", "            _, ident, etype = self.rows[rid]"),
 ("row watch no summary", "        rest = missing[self.burst:]", "        rest = []"),
 ("sani allows spaces", 'r"[^A-Za-z0-9_.:@\\[\\]/+*-"', 'r"[^ A-Za-z0-9_.:@\\[\\]/+*-"'),
 ("path may carry =", "path={sani(e.path, 80)}", "path={sani(e.path, 80, '=')}"),
 ("no length bound", '[:limit] or "-"', ' or "-"'),
 ("okta line keeps debug", '    targets = [', '    doc["debugContext"] = raw.get("debugContext")\n    targets = ['),
 ("okta line keeps null scalars", "        if val is None:\n            continue\n", ""),
 ("okta line keeps null subfields", "for k in sub if isinstance(val, dict) and val.get(k) is not None}", "for k in sub if isinstance(val, dict)}"),
 ("okta line keeps null target fields", 'for k in ("type", "alternateId", "displayName") if t.get(k) is not None}', 'for k in ("type", "alternateId", "displayName")}'),
 ("okta answer may precede its push", "0 <= ev[\"ts\"] - q.ts <= self.validity", "ev[\"ts\"] - q.ts <= self.validity"),
 ("old pushes never pruned", "        cutoff = now - self.horizon", "        cutoff = now - self.horizon * 1000"),
 ("seen unbounded", "            while len(self.seen) > self.seen_max:\n                self.seen.popitem(last=False)\n", ""),
 ("burst threshold lower", "lambda m: len(m) >= self.burst_n)", "lambda m: len(m) >= self.burst_n - 1)"),
 ("drip threshold lower", "lambda m: len(m) >= self.drip_n)", "lambda m: len(m) >= self.drip_n - 1)"),
 ("wrong not counted", "            p.wrong += 1\n", ""),
 ("sources miscounted", 'srcs = sorted({q.src for q in hit if q.src})', 'srcs = sorted({q.src for q in hit if q.src})[:1]'),
]
killed = survived = bad = 0
for name, a, b in M:
    if src.count(a) < 1:
        print("  NOT APPLICABLE:", name); bad += 1; continue
    d = tempfile.mkdtemp()
    pathlib.Path(d, "pushwatch.py").write_text(src.replace(a, b, 1))
    pathlib.Path(d, "test_pushwatch.py").write_text(tests)
    r = subprocess.run([sys.executable, "-m", "unittest", "test_pushwatch"], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d)
    if r.returncode == 0:
        survived += 1; print("  SURVIVED:", name)
    else:
        killed += 1
print(f"mutants={len(M)} killed={killed} survived={survived} not_applicable={bad}")
