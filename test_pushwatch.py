#!/usr/bin/env python3
"""Offline tests for the push-fatigue correlator. No network, no database, no clock."""
import json
import random
import unittest

import pushwatch as pw

T0 = 1_800_000_000.0


def ev(kind, user="alice", ts=0.0, idp="pi", src="10.0.0.9", tx=None, serial="PIPU0001", id=None):
    ev.n += 1
    return {"idp": idp, "kind": kind, "user": user, "src": src, "serial": serial,
            "tx": tx, "ts": T0 + ts, "id": id if id is not None else ev.n}


ev.n = 0


def names(events):
    return [e.event for e in events]


def run(c, seq):
    out = []
    for e in seq:
        out += c.on_event(e)
    return out


def pushes(n, user="alice", start=0.0, step=1.0, src="10.0.0.9", idp="pi", prefix="t"):
    return [ev("sent", user, start + i * step, idp=idp, src=src, tx=f"{prefix}{user}{i}") for i in range(n)]


def only(events, name):
    return [e for e in events if e.event == name]


# ------------------------------------------------------------------------------------------
class PiRows(unittest.TestCase):
    def row(self, event_type, endpoint="/validate/check", serial="PIPU0000589F", tx="115", push=None,
            user="alice", id=40, src="10.0.5.7"):
        """push: the serials the token table says are push tokens (None = same as serial)."""
        return [id, 1800000000.5, user, "lab", event_type, src, endpoint, serial, tx, serial if push is None else push]

    def test_trigger_on_a_push_token_is_a_push(self):
        e = pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED"))
        self.assertEqual((e["kind"], e["user"], e["src"], e["serial"], e["tx"], e["idp"]),
                         ("sent", "alice", "10.0.5.7", "PIPU0000589F", "115", "pi"))
        self.assertAlmostEqual(e["ts"], 1800000000.5)
        self.assertEqual(e["id"], 40)

    def test_trigger_on_another_token_type_is_not(self):
        self.assertIsNone(pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED", serial="TOTP000046CE", push="")))

    def test_token_type_wins_over_the_serial_prefix(self):
        e = pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED", serial="MYPHONE01", push="MYPHONE01"))
        self.assertEqual(e["kind"], "sent")

    def test_serial_prefix_is_enough_when_the_token_is_already_gone(self):
        e = pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED", push=""))
        self.assertEqual(e["kind"], "sent")

    def test_one_request_that_triggers_several_tokens(self):
        e = pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED", serial="TOTP0001,PIPU0002", push="PIPU0002"))
        self.assertEqual((e["kind"], e["serial"]), ("sent", "PIPU0002"))

    def test_the_phones_answers(self):
        want = {"CHALLENGE_ANSWERED_OUT_OF_BAND": "approved", "CHALLENGE_DECLINED": "declined",
                "CHALLENGE_DECLINED_UNKNOWN_TRIGGER": "reported", "CHALLENGE_CANCELLED": "cancelled",
                "CHALLENGE_ANSWERED_FAIL": "wrong"}
        for event_type, kind in want.items():
            e = pw.parse_pi_row(self.row(event_type, endpoint="/ttype/push"))
            self.assertEqual(e["kind"], kind, event_type)

    def test_the_login_clients_echo_of_a_decline_is_not_a_second_decline(self):
        for event_type in ("CHALLENGE_DECLINED", "CHALLENGE_CANCELLED", "CHALLENGE_ANSWERED_FAIL"):
            self.assertIsNone(pw.parse_pi_row(self.row(event_type, endpoint="/validate/check")), event_type)

    def test_completed_login_is_kept_only_with_a_transaction(self):
        self.assertEqual(pw.parse_pi_row(self.row("LOGIN_SUCCESS"))["kind"], "login")
        self.assertIsNone(pw.parse_pi_row(self.row("LOGIN_SUCCESS", tx="")))

    def test_admin_and_other_rows_are_ignored(self):
        self.assertIsNone(pw.parse_pi_row(self.row("LOGIN_SUCCESS", endpoint="/auth", serial="", tx="", push="")))
        self.assertIsNone(pw.parse_pi_row(self.row("PIN_FAIL", serial="", tx="", push="")))

    def test_malformed_rows_do_not_raise(self):
        self.assertIsNone(pw.parse_pi_row(["x"]))
        self.assertIsNone(pw.parse_pi_row(self.row("CHALLENGE_TRIGGERED", id="not-a-number")))

    def test_a_feed_line_is_one_json_array(self):
        line = json.dumps(self.row("CHALLENGE_TRIGGERED"))
        self.assertEqual(pw.parse_pi_row(pw.split_row(line))["kind"], "sent")
        self.assertIsNone(pw.split_row("not json"))
        self.assertIsNone(pw.split_row('{"a": 1}'))

    def test_a_user_name_cannot_forge_a_second_row(self):
        hostile = 'x\n[41, 1800000001, "victim", "lab", "CHALLENGE_ANSWERED_OUT_OF_BAND", "", "/ttype/push", "PIPU1", "9", "PIPU1"]'
        line = json.dumps(self.row("CHALLENGE_TRIGGERED", user=hostile))
        self.assertEqual(len(line.splitlines()), 1)                 # the database escapes it; so does this
        e = pw.parse_pi_row(pw.split_row(line))
        self.assertEqual((e["kind"], e["user"]), ("sent", hostile))


class OktaEvents(unittest.TestCase):
    def event(self, event_type, result="SUCCESS", factor=None, login="Phone.Victim@corp.example"):
        e = {"uuid": "u-" + event_type + result, "published": "2026-12-07T14:45:43.937Z", "eventType": event_type,
             "outcome": {"result": result}, "actor": {"type": "User", "alternateId": login},
             "client": {"ipAddress": "198.51.100.7"}, "target": [{"type": "User", "alternateId": login}]}
        if factor:
            e["debugContext"] = {"debugData": {"factor": factor}}
        return e

    def test_push_sent(self):
        e = pw.parse_okta_event(self.event("system.push.send_factor_verify_push"))
        self.assertEqual((e["idp"], e["kind"], e["user"], e["src"]),
                         ("okta", "sent", "Phone.Victim@corp.example", "198.51.100.7"))
        self.assertAlmostEqual(e["ts"], 1796654743.937, places=2)
        self.assertEqual(e["id"], "u-system.push.send_factor_verify_pushSUCCESS")

    def test_the_target_user_is_the_person_not_the_caller(self):
        raw = self.event("system.push.send_factor_verify_push")
        raw["actor"]["alternateId"] = "admin@corp.example"
        self.assertEqual(pw.parse_okta_event(raw)["user"], "Phone.Victim@corp.example")

    def test_only_a_push_approval_counts_as_an_approval(self):
        mfa = "user.authentication.auth_via_mfa"
        self.assertEqual(pw.parse_okta_event(self.event(mfa, factor="OKTA_VERIFY_PUSH"))["kind"], "approved")
        self.assertIsNone(pw.parse_okta_event(self.event(mfa, factor="FIDO_WEBAUTHN")))
        self.assertIsNone(pw.parse_okta_event(self.event(mfa, result="FAILURE", factor="OKTA_VERIFY_PUSH")))

    def test_deny_and_report(self):
        self.assertEqual(pw.parse_okta_event(self.event("user.mfa.okta_verify.deny_push"))["kind"], "declined")
        self.assertEqual(pw.parse_okta_event(
            self.event("user.account.report_suspicious_activity_by_enduser"))["kind"], "reported")

    def test_everything_else_is_ignored(self):
        self.assertIsNone(pw.parse_okta_event(self.event("user.session.start")))
        self.assertIsNone(pw.parse_okta_event({"eventType": "system.push.send_factor_verify_push"}))

    def test_line_for_the_siems_own_okta_rules(self):
        raw = self.event("system.push.send_factor_verify_push")
        raw["debugContext"] = {"debugData": {"requestUri": "/api/v1/users/x/factors/y/verify", "dtHash": "abc"}}
        raw["securityContext"] = {"asNumber": None, "isp": None}
        raw["displayMessage"] = None
        raw["outcome"]["reason"] = None
        raw["actor"]["displayName"] = None
        raw["target"][0]["displayName"] = None
        line = pw.okta_siem_line(raw, "lab host")
        head, _, body = line.partition(" {")
        self.assertRegex(head, r"^<14>\w{3} [ \d]\d \d\d:\d\d:\d\d lab_host$")
        doc = json.loads("{" + body)
        self.assertEqual(doc["_source"], "okta")
        self.assertEqual(doc["eventType"], "system.push.send_factor_verify_push")
        self.assertEqual(doc["actor"]["alternateId"], "Phone.Victim@corp.example")
        self.assertNotIn("debugContext", doc)
        self.assertNotIn("null", body)
        self.assertLess(len(line), 1400)


class Identity(unittest.TestCase):
    def test_same_person_on_both_providers(self):
        c = pw.Correlator()
        self.assertEqual(c.ident("okta", "First.Last@corp.example"), c.ident("pi", "first.last"))

    def test_alias_map_wins(self):
        c = pw.Correlator(aliases={"okta:phone.victim@corp.example": "alice"})
        self.assertEqual(c.ident("okta", "Phone.Victim@corp.example"), "alice")
        self.assertEqual(c.ident("pi", "alice"), "alice")


    def test_two_domains_can_be_two_people(self):
        self.assertEqual(pw.Correlator().ident("okta", "alice@a.example"), pw.Correlator().ident("okta", "alice@b.example"))
        c = pw.Correlator(keep_domain=True)
        self.assertNotEqual(c.ident("okta", "alice@a.example"), c.ident("okta", "alice@b.example"))
        self.assertEqual(c.ident("pi", "Alice"), "alice")


class Routine(unittest.TestCase):
    def test_one_push_one_approval(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", ts=0, tx="a"), ev("approved", ts=4, tx="a", src="10.0.0.1")])
        self.assertEqual(names(out), ["push-sent", "push-approved"])
        self.assertEqual(out[0].path, "alice")
        self.assertEqual(out[0].remote, "10.0.0.9")

    def test_a_row_read_twice_counts_once(self):
        c = pw.Correlator()
        first = ev("sent", ts=0, tx="a", id=77)
        self.assertEqual(len(c.on_event(first)), 1)
        self.assertEqual(c.on_event(dict(first)), [])

    def test_decline_and_cancel_are_reported_as_such(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", ts=0, tx="a"), ev("declined", ts=3, tx="a"),
                      ev("sent", ts=10, tx="b"), ev("cancelled", ts=12, tx="b")])
        self.assertEqual(names(out), ["push-sent", "push-declined", "push-sent", "push-cancelled"])


class Burst(unittest.TestCase):
    def test_fifth_unanswered_push_in_two_minutes(self):
        c = pw.Correlator()
        out = run(c, pushes(5, step=10))
        self.assertEqual(names(out), ["push-sent"] * 5 + ["push-burst"])
        self.assertEqual(out[-1].path, "alice")
        self.assertIn("n=5", out[-1].detail)

    def test_four_is_not_a_burst(self):
        self.assertEqual(only(run(pw.Correlator(), pushes(4, step=10)), "push-burst"), [])

    def test_five_spread_over_more_than_the_window_is_not_a_burst(self):
        self.assertEqual(only(run(pw.Correlator(), pushes(5, step=31)), "push-burst"), [])

    def test_approved_pushes_are_not_pressure(self):
        c = pw.Correlator()
        seq = []
        for i in range(8):
            seq += [ev("sent", ts=i * 5, tx=f"n{i}"), ev("approved", ts=i * 5 + 2, tx=f"n{i}")]
        self.assertEqual(only(run(c, seq), "push-burst"), [])

    def test_a_cancelled_push_is_the_users_own_and_is_not_pressure(self):
        c = pw.Correlator()
        seq = []
        for i in range(6):
            seq += [ev("sent", ts=i * 5, tx=f"c{i}"), ev("cancelled", ts=i * 5 + 1, tx=f"c{i}")]
        self.assertEqual(only(run(c, seq), "push-burst"), [])

    def test_declined_pushes_are_pressure(self):
        c = pw.Correlator()
        seq = []
        for i in range(5):
            seq += [ev("sent", ts=i * 5, tx=f"d{i}"), ev("declined", ts=i * 5 + 1, tx=f"d{i}")]
        self.assertEqual(len(only(run(c, seq), "push-burst")), 1)

    def test_an_alert_uses_up_the_pushes_it_reported(self):
        c = pw.Correlator()
        out = run(c, pushes(9, step=5))
        self.assertEqual(len(only(out, "push-burst")), 1)          # 5 reported, 4 new: not yet
        out = run(c, [ev("sent", ts=46, tx="tenth")])
        self.assertEqual(len(only(out, "push-burst")), 1)          # the tenth makes five new ones

    def test_rotating_source_addresses_do_not_hide_it(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=i * 5, tx=f"r{i}", src=f"10.0.0.{1 + i % 3}") for i in range(6)]
        hit = only(run(c, seq), "push-burst")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].remote, "multiple")
        self.assertIn("sources=3", hit[0].detail)

    def test_single_source_is_named(self):
        hit = only(run(pw.Correlator(), pushes(5, step=5, src="10.0.0.66")), "push-burst")
        self.assertEqual(hit[0].remote, "10.0.0.66")
        self.assertIn("sources=1", hit[0].detail)

    def test_order_of_arrival_does_not_matter(self):
        for seed in range(12):
            seq = pushes(5, step=20)
            random.Random(seed).shuffle(seq)
            self.assertEqual(len(only(run(pw.Correlator(), seq), "push-burst")), 1, seed)

    def test_late_arrival_completes_an_older_burst(self):
        c = pw.Correlator()
        seq = pushes(5, step=20)                                    # 0,20,40,60,80
        late = seq.pop(1)
        out = run(c, seq + [ev("sent", ts=900, tx="much-later")])  # the window has moved on
        self.assertEqual(only(out, "push-burst"), [])
        self.assertEqual(len(only(c.on_event(late), "push-burst")), 1)

    def test_people_are_counted_separately(self):
        c = pw.Correlator()
        out = run(c, pushes(3, "alice", step=5) + pushes(3, "bob", step=5))
        self.assertEqual(only(out, "push-burst"), [])


class Drip(unittest.TestCase):
    def test_six_slow_pushes_never_trip_the_rate_rule_but_are_caught(self):
        out = run(pw.Correlator(), pushes(6, step=31))
        self.assertEqual(only(out, "push-burst"), [])
        hit = only(out, "push-drip")
        self.assertEqual(len(hit), 1)
        self.assertEqual(names(out)[-1], "push-drip")
        self.assertIn("n=6", hit[0].detail)
        self.assertIn("span=155s", hit[0].detail)

    def test_five_slow_pushes_are_not_enough(self):
        self.assertEqual(only(run(pw.Correlator(), pushes(5, step=31)), "push-drip"), [])

    def test_a_burst_is_not_reported_again_as_a_drip(self):
        out = run(pw.Correlator(), pushes(6, step=5))
        self.assertEqual(len(only(out, "push-burst")), 1)
        self.assertEqual(only(out, "push-drip"), [])

    def test_too_slow_even_for_the_drip_window(self):
        self.assertEqual(only(run(pw.Correlator(), pushes(8, step=400)), "push-drip"), [])

    def test_drip_then_more_drip_alerts_again_only_after_six_new_ones(self):
        c = pw.Correlator()
        out = run(c, pushes(11, step=31))
        self.assertEqual(len(only(out, "push-drip")), 1)
        self.assertEqual(len(only(run(c, [ev("sent", ts=11 * 31, tx="twelfth")]), "push-drip")), 1)

    def test_approved_pushes_do_not_drip(self):
        c = pw.Correlator()
        seq = []
        for i in range(10):
            seq += [ev("sent", ts=i * 60, tx=f"q{i}"), ev("approved", ts=i * 60 + 3, tx=f"q{i}")]
        self.assertEqual(only(run(c, seq), "push-drip"), [])


class Spray(unittest.TestCase):
    def test_one_address_three_people_one_push_each(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", u, ts=i * 20, tx=f"s{u}", src="10.0.0.50") for i, u in enumerate(["ann", "ben", "cy"])])
        hit = only(out, "push-spray")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].remote, "10.0.0.50")
        self.assertIn("users=3", hit[0].detail)
        for u in ("ann", "ben", "cy"):
            self.assertIn(u, hit[0].detail)
        self.assertEqual(only(out, "push-burst") + only(out, "push-drip"), [])

    def test_two_people_is_not_a_spray(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", u, ts=i, tx=f"s{u}", src="10.0.0.50") for i, u in enumerate(["ann", "ben"])])
        self.assertEqual(only(out, "push-spray"), [])

    def test_a_front_end_whose_users_approve_is_not_a_spray(self):
        c = pw.Correlator()
        seq = []
        for i, u in enumerate(["ann", "ben", "cy", "di", "ed"]):
            seq += [ev("sent", u, ts=i * 9, tx=f"f{u}", src="10.0.0.2"), ev("approved", u, ts=i * 9 + 3, tx=f"f{u}")]
        self.assertEqual(only(run(c, seq), "push-spray"), [])

    def test_three_people_from_three_addresses_is_not_one_spray(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", u, ts=i, tx=f"s{u}", src=f"10.0.0.{i}") for i, u in enumerate(["ann", "ben", "cy"])])
        self.assertEqual(only(out, "push-spray"), [])

    def test_known_front_end_can_be_exempted(self):
        c = pw.Correlator(spray_ignore={"10.0.0.50"})
        out = run(c, [ev("sent", u, ts=i, tx=f"s{u}", src="10.0.0.50") for i, u in enumerate(["ann", "ben", "cy"])])
        self.assertEqual(only(out, "push-spray"), [])

    def test_outside_the_window(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", u, ts=i * 400, tx=f"s{u}", src="10.0.0.50") for i, u in enumerate(["ann", "ben", "cy"])])
        self.assertEqual(only(out, "push-spray"), [])

    def test_alert_uses_up_what_it_reported(self):
        c = pw.Correlator()
        seq = [ev("sent", u, ts=i, tx=f"s{u}", src="10.0.0.50") for i, u in enumerate(["ann", "ben", "cy", "di", "ed"])]
        self.assertEqual(len(only(run(c, seq), "push-spray")), 1)
        self.assertEqual(len(only(run(c, [ev("sent", "flo", ts=9, tx="sflo", src="10.0.0.50")]), "push-spray")), 1)


class Reported(unittest.TestCase):
    def test_not_me_is_reported_with_the_address_that_asked(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", ts=0, tx="a", src="10.0.0.66"), ev("reported", ts=5, tx="a", src="10.0.0.1")])
        self.assertEqual(names(out), ["push-sent", "push-reported"])
        self.assertEqual((out[1].path, out[1].remote), ("alice", "10.0.0.66"))


class GaveIn(unittest.TestCase):
    def test_approval_after_three_unanswered(self):
        c = pw.Correlator()
        seq = pushes(4, step=40, src="10.0.0.66") + [ev("approved", ts=125, tx="talice3", src="10.0.0.1")]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].remote, "10.0.0.66")               # who asked, not where the phone is
        self.assertTrue(hit[0].detail.startswith("pressure"))
        self.assertIn("unanswered=3", hit[0].detail)

    def test_two_missed_pushes_then_an_approval_is_a_normal_evening(self):
        c = pw.Correlator()
        seq = pushes(3, step=40) + [ev("approved", ts=85, tx="talice2")]
        self.assertEqual(only(run(c, seq), "approved-under-pressure"), [])

    def test_declines_count_as_pressure(self):
        c = pw.Correlator()
        seq = []
        for i in range(3):
            seq += [ev("sent", ts=i * 40, tx=f"d{i}"), ev("declined", ts=i * 40 + 2, tx=f"d{i}")]
        seq += [ev("sent", ts=130, tx="last"), ev("approved", ts=133, tx="last")]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertIn("declined=3", hit[0].detail)

    def test_approval_after_the_same_person_said_not_me(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="a"), ev("reported", ts=4, tx="a"),
               ev("sent", ts=60, tx="b"), ev("approved", ts=64, tx="b")]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertTrue(hit[0].detail.startswith("after-report"))

    def test_old_pressure_has_expired(self):
        c = pw.Correlator()
        seq = pushes(4, step=10) + [ev("sent", ts=90_000, tx="later"), ev("approved", ts=90_003, tx="later")]
        self.assertEqual(only(run(c, seq), "approved-under-pressure"), [])

    def test_earlier_approved_logins_are_not_pressure(self):
        c = pw.Correlator()
        seq = []
        for i in range(5):
            seq += [ev("sent", ts=i * 50, tx=f"k{i}"), ev("approved", ts=i * 50 + 3, tx=f"k{i}")]
        self.assertEqual(only(run(c, seq), "approved-under-pressure"), [])

    def test_approval_that_needed_two_wrong_number_taps(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="a"), ev("wrong", ts=2, tx="a"), ev("wrong", ts=3, tx="a"), ev("approved", ts=4, tx="a")]
        out = run(c, seq)
        self.assertEqual(names(out).count("push-answer-failed"), 2)
        hit = only(out, "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertTrue(hit[0].detail.startswith("after-failed-answers"))
        self.assertIn("failed=2", hit[0].detail)

    def test_one_slip_of_the_finger_is_forgiven(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="a"), ev("wrong", ts=2, tx="a"), ev("approved", ts=4, tx="a")]
        self.assertEqual(only(run(c, seq), "approved-under-pressure"), [])

    def test_okta_approval_carries_no_transaction_and_is_matched_by_time(self):
        c = pw.Correlator()
        seq = pushes(4, "v@corp.example", step=20, idp="okta", src="198.51.100.7")
        for e in seq:
            e["tx"] = None
        seq += [{"idp": "okta", "kind": "approved", "user": "v@corp.example", "src": "203.0.113.5",
                 "serial": None, "tx": None, "ts": T0 + 70, "id": "u-approve"}]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertIn("unanswered=3", hit[0].detail)               # the fourth is the one that was approved
        self.assertEqual(hit[0].remote, "198.51.100.7")

    def test_pressure_on_one_provider_counts_for_an_approval_on_the_other(self):
        c = pw.Correlator()
        seq = pushes(3, "alice@corp.example", step=20, idp="okta") + \
            [ev("sent", "alice", ts=100, tx="p"), ev("approved", "alice", ts=104, tx="p")]
        self.assertEqual(len(only(run(c, seq), "approved-under-pressure")), 1)


class SlowAndPatient(unittest.TestCase):
    """What a careful attacker does about a window: stay outside it, or get the trail wiped."""

    def test_a_push_every_quarter_of_an_hour_ending_in_approval(self):
        # no burst, no drip (never six in half an hour) - but the approval is still judged against the day
        c = pw.Correlator()
        seq = [ev("sent", ts=i * 950.0, tx=f"s{i}", src="10.0.0.66") for i in range(8)]
        seq += [ev("approved", ts=6651, tx="s7", src="10.0.0.1")]
        out = run(c, seq)
        self.assertEqual(only(out, "push-burst") + only(out, "push-drip"), [])
        hit = only(out, "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertIn("unanswered=7", hit[0].detail)

    def test_dismissed_prompts_do_not_wash_the_trail(self):
        c = pw.Correlator()
        seq = pushes(4, step=1)
        seq += [ev("cancelled", ts=5 + i, tx=f"talice{i}") for i in range(3)] + [ev("approved", ts=9, tx="talice3")]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertIn("cancelled=3", hit[0].detail)

    def test_one_cancelled_login_then_an_approval_is_ordinary(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="a"), ev("cancelled", ts=2, tx="a"), ev("sent", ts=10, tx="b"), ev("approved", ts=12, tx="b")]
        self.assertEqual(only(run(c, seq), "approved-under-pressure"), [])

    def test_a_real_login_in_between_does_not_reset_the_count(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="x0", src="10.0.0.66"), ev("sent", ts=100, tx="x1", src="10.0.0.66"),
               ev("sent", ts=200, tx="own", src="10.0.0.5"), ev("approved", ts=203, tx="own"),     # the user's own login
               ev("sent", ts=300, tx="x2", src="10.0.0.66"), ev("sent", ts=400, tx="x3", src="10.0.0.66"),
               ev("approved", ts=405, tx="x3")]
        hit = only(run(c, seq), "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].remote, "10.0.0.66")
        self.assertIn("unanswered=3", hit[0].detail)

    def test_one_campaign_is_one_alert(self):
        c = pw.Correlator()
        seq = pushes(4, step=10) + [ev("approved", ts=35, tx="talice3")]
        seq += [ev("sent", ts=500, tx="next"), ev("approved", ts=503, tx="next")]              # an ordinary login later
        self.assertEqual(len(only(run(c, seq), "approved-under-pressure")), 1)

    def test_only_the_first_approval_after_a_report_is_flagged(self):
        c = pw.Correlator()
        seq = [ev("sent", ts=0, tx="a"), ev("reported", ts=4, tx="a"), ev("sent", ts=60, tx="b"), ev("approved", ts=64, tx="b"),
               ev("sent", ts=900, tx="c"), ev("approved", ts=903, tx="c")]
        self.assertEqual(len(only(run(c, seq), "approved-under-pressure")), 1)


class LearnedLate(unittest.TestCase):
    """Two providers, two logs, two delays: the approval can be read before the pushes that explain it."""

    def test_pressure_that_arrives_after_the_approval_still_condemns_it(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", "alice", ts=100, tx="p", src="10.0.0.66"), ev("approved", "alice", ts=104, tx="p")])
        self.assertEqual(only(out, "approved-under-pressure"), [])
        late = run(c, pushes(3, "alice@corp.example", start=10, step=20, idp="okta", src="198.51.100.7"))
        hit = only(late, "approved-under-pressure")
        self.assertEqual(len(hit), 1)
        self.assertTrue(hit[0].detail.endswith(";late"))
        self.assertEqual(hit[0].remote, "10.0.0.66")
        more = run(c, pushes(4, "alice@corp.example", start=70, step=5, idp="okta", prefix="z"))
        self.assertEqual(only(more, "approved-under-pressure"), [])     # one approval, one verdict

    def test_a_push_sent_after_the_approval_is_not_held_against_it(self):
        c = pw.Correlator()
        run(c, [ev("sent", ts=100, tx="p"), ev("approved", ts=104, tx="p")])
        self.assertEqual(only(run(c, pushes(3, start=200, step=20)), "approved-under-pressure"), [])

    def test_the_login_is_named_too_when_the_pressure_is_learned_late(self):
        c = pw.Correlator()
        run(c, [ev("sent", ts=100, tx="p", src="10.0.0.66"), ev("approved", ts=104, tx="p"), ev("login", ts=105, tx="p", src="10.0.0.66")])
        hit = only(run(c, pushes(3, start=10, step=20, prefix="e")), "login-after-pressure")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].remote, "10.0.0.66")
        self.assertEqual(only(c.on_event(ev("login", ts=106, tx="p")), "login-after-pressure"), [])


class Matching(unittest.TestCase):
    """Okta answers carry no transaction id, so they are matched to a push by time."""

    def okta(self, kind, ts, n):
        return {"idp": "okta", "kind": kind, "user": "v@corp.example", "src": "198.51.100.7",
                "serial": "", "tx": None, "ts": T0 + ts, "id": f"m{n}"}

    def test_an_answer_goes_to_the_newest_push_that_is_still_open(self):
        c = pw.Correlator()
        run(c, [self.okta("sent", 0, 1), self.okta("sent", 10, 2), self.okta("declined", 12, 3)])
        first, second = c.people["v"]
        self.assertEqual((first.state, second.state), ("open", "declined"))
        run(c, [self.okta("approved", 20, 4)])
        self.assertEqual((first.state, second.state), ("approved", "declined"))

    def test_an_answer_long_after_the_push_expired_matches_nothing(self):
        c = pw.Correlator(validity=300)
        run(c, [self.okta("sent", 0, 1), self.okta("approved", 2000, 2)])
        self.assertEqual(c.people["v"][0].state, "open")

    def test_an_answer_before_any_push_matches_nothing(self):
        c = pw.Correlator()
        run(c, [self.okta("sent", 50, 1), self.okta("approved", 10, 2)])
        self.assertEqual(c.people["v"][0].state, "open")


class Windows(unittest.TestCase):
    def cluster(self, start, n=5, step=10):
        return [pw._Push("pi", "alice", "10.0.0.9", "S", f"w{start}-{i}", T0 + start + i * step) for i in range(n)]

    def enough(self, members):
        return len(members) >= 5

    def test_a_window_must_contain_the_push_being_judged(self):
        late_cluster = self.cluster(1000)
        p = pw._Push("pi", "alice", "10.0.0.9", "S", "p", T0)
        self.assertEqual(pw._best_window(sorted(late_cluster + [p]), p, 120, self.enough), [])
        early_cluster = self.cluster(0)
        p = pw._Push("pi", "alice", "10.0.0.9", "S", "p", T0 + 1000)
        self.assertEqual(pw._best_window(sorted(early_cluster + [p]), p, 120, self.enough), [])

    def test_the_largest_qualifying_window_is_taken(self):
        cands = self.cluster(0, n=7, step=10)                       # 0..60
        got = pw._best_window(cands, cands[3], 120, self.enough)
        self.assertEqual(len(got), 7)

    def test_a_window_is_never_longer_than_asked(self):
        cands = self.cluster(0, n=6, step=30)                       # 0..150
        got = pw._best_window(cands, cands[5], 120, self.enough)
        self.assertEqual([int(q.ts - T0) for q in got], [30, 60, 90, 120, 150])


class LoginAfter(unittest.TestCase):
    def test_login_that_completes_on_a_pressured_approval(self):
        c = pw.Correlator()
        seq = pushes(4, step=30, src="10.0.0.66") + [ev("approved", ts=95, tx="talice3", src="10.0.0.1"),
                                                     ev("login", ts=97, tx="talice3", src="10.0.0.66")]
        out = run(c, seq)
        hit = only(out, "login-after-pressure")
        self.assertEqual(len(hit), 1)
        self.assertEqual((hit[0].path, hit[0].remote), ("alice", "10.0.0.66"))
        self.assertEqual(only(c.on_event(ev("login", ts=98, tx="talice3", src="10.0.0.66")), "login-after-pressure"), [])

    def test_ordinary_login_is_silent(self):
        c = pw.Correlator()
        out = run(c, [ev("sent", ts=0, tx="a"), ev("approved", ts=3, tx="a"), ev("login", ts=4, tx="a")])
        self.assertEqual(names(out), ["push-sent", "push-approved"])


class CrossProvider(unittest.TestCase):
    def test_pushes_for_one_person_on_two_providers(self):
        c = pw.Correlator()
        seq = pushes(2, "alice", step=30) + pushes(1, "Alice@corp.example", start=90, idp="okta", src="198.51.100.7")
        hit = only(run(c, seq), "cross-idp-pressure")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].path, "alice")
        self.assertIn("idps=okta+pi", hit[0].detail)

    def test_one_provider_alone_is_not_cross_provider(self):
        self.assertEqual(only(run(pw.Correlator(), pushes(4, step=30)), "cross-idp-pressure"), [])

    def test_two_pushes_are_too_few(self):
        c = pw.Correlator()
        seq = pushes(1, "alice") + pushes(1, "alice@corp.example", start=30, idp="okta")
        self.assertEqual(only(run(c, seq), "cross-idp-pressure"), [])

    def test_outside_ten_minutes(self):
        c = pw.Correlator()
        seq = pushes(2, "alice", step=30) + pushes(1, "alice@corp.example", start=700, idp="okta")
        self.assertEqual(only(run(c, seq), "cross-idp-pressure"), [])

    def test_alerts_once(self):
        c = pw.Correlator()
        seq = pushes(2, "alice", step=30) + pushes(2, "alice@corp.example", start=90, step=5, idp="okta")
        self.assertEqual(len(only(run(c, seq), "cross-idp-pressure")), 1)


class Relearn(unittest.TestCase):
    def test_silent_replay_rebuilds_the_window(self):
        c = pw.Correlator()
        for e in pushes(4, step=10):
            self.assertEqual(c.on_event(e, emit=False), [])
        self.assertEqual(names(c.on_event(ev("sent", ts=45, tx="live"))), ["push-sent", "push-burst"])

    def test_silent_replay_does_not_repeat_an_alert_already_sent(self):
        c = pw.Correlator()
        for e in pushes(5, step=10):
            c.on_event(e, emit=False)
        self.assertEqual(names(c.on_event(ev("sent", ts=55, tx="live"))), ["push-sent"])


class Housekeeping(unittest.TestCase):
    def test_old_pushes_are_forgotten(self):
        c = pw.Correlator()
        run(c, pushes(50, step=1) + [ev("sent", "bob", ts=3, tx="b", src="10.0.0.3")])
        c.tick(T0 + 50_000)
        self.assertEqual(c.size(), 51)                              # an approval is judged against a whole day
        c.tick(T0 + 90_000)
        self.assertEqual(c.size(), 0)

    def test_old_approvals_are_forgotten(self):
        c = pw.Correlator()
        run(c, [ev("sent", ts=0, tx="a"), ev("approved", ts=2, tx="a")])
        self.assertEqual(len(c.approvals["alice"]), 1)
        c.tick(T0 + 90_000)
        self.assertEqual(c.approvals, {})

    def test_recent_pushes_are_kept(self):
        c = pw.Correlator()
        run(c, pushes(3, step=1))
        c.tick(T0 + 60)
        self.assertEqual(c.size(), 3)

    def test_duplicate_memory_is_bounded(self):
        c = pw.Correlator(seen_max=100)
        run(c, [ev("sent", f"u{i}", ts=i, tx=f"x{i}") for i in range(500)])
        self.assertLessEqual(len(c.seen), 100)


class FeedWatchTest(unittest.TestCase):
    def test_short_outage_is_silent(self):
        w = pw.FeedWatch(after=60)
        self.assertEqual(w.fail("pi", T0, "db gone"), [])
        self.assertEqual(w.fail("pi", T0 + 30, "db gone"), [])
        self.assertEqual(w.ok("pi", T0 + 40), [])

    def test_long_outage_is_reported_once_then_recovery(self):
        w = pw.FeedWatch(after=60)
        w.fail("pi", T0, "db gone")
        out = w.fail("pi", T0 + 61, "db gone")
        self.assertEqual(names(out), ["feed-down"])
        self.assertEqual(out[0].path, "pi")
        self.assertEqual(w.fail("pi", T0 + 120, "db gone"), [])
        back = w.ok("pi", T0 + 130)
        self.assertEqual(names(back), ["feed-restored"])
        self.assertEqual(w.ok("pi", T0 + 131), [])

    def test_feeds_are_independent(self):
        w = pw.FeedWatch(after=60)
        w.fail("okta", T0, "x")
        w.ok("pi", T0 + 10)
        self.assertEqual(names(w.fail("okta", T0 + 70, "x")), ["feed-down"])

    def test_a_feed_that_never_came_up_is_reported_too(self):
        w = pw.FeedWatch(after=60)
        w.expect("okta", T0)
        self.assertEqual(w.stale(T0 + 30), [])
        self.assertEqual(names(w.stale(T0 + 61)), ["feed-down"])
        self.assertEqual(w.stale(T0 + 90), [])


    def test_a_feed_that_answered_once_and_then_hangs_is_reported(self):
        w = pw.FeedWatch(after=60)
        w.ok("pi", T0)
        self.assertEqual(w.stale(T0 + 59), [])
        out = w.stale(T0 + 61)
        self.assertEqual(names(out), ["feed-down"])
        self.assertIn("no-answer", out[0].detail)

    def test_an_error_after_every_success_still_counts_as_answering(self):
        # the row reader answers, the deletion sweep fails: they are separate feeds, and only one is down
        w = pw.FeedWatch(after=60)
        out = []
        for i in range(0, 200, 5):
            out += w.ok("pi", T0 + i) + w.fail("pi-sweep", T0 + i + 1, "permission denied")
        self.assertEqual([(e.event, e.path) for e in out], [("feed-down", "pi-sweep")])
        self.assertIn("permission_denied", pw.format_event(out[0], "h"))

    def test_the_real_error_is_reported_not_just_silence(self):
        w = pw.FeedWatch(after=60)
        w.fail("pi", T0, "FATAL:role_is_not_permitted_to_log_in")
        out = w.stale(T0 + 61)
        self.assertIn("FATAL:role_is_not_permitted_to_log_in", out[0].detail)

    def test_a_feed_that_stays_down_is_mentioned_again(self):
        w = pw.FeedWatch(after=60, remind=900)
        w.expect("okta", T0)
        self.assertEqual(len(w.stale(T0 + 61)), 1)
        self.assertEqual(w.stale(T0 + 900), [])
        again = w.stale(T0 + 962)
        self.assertEqual(names(again), ["feed-down"])
        self.assertTrue(again[0].detail.endswith(";still"))
        self.assertEqual(names(w.ok("okta", T0 + 1000)), ["feed-restored"])


class OutOfOrder(unittest.TestCase):
    """Two rows written in one moment can be read in either order."""

    def test_an_answer_read_before_its_push_is_applied_when_the_push_arrives(self):
        c = pw.Correlator()
        self.assertEqual(c.on_event(ev("reported", ts=5, tx="a", src="10.0.0.1")), [])
        out = c.on_event(ev("sent", ts=4, tx="a", src="10.0.0.66"))
        self.assertEqual(names(out), ["push-sent", "push-reported"])
        self.assertEqual(out[1].remote, "10.0.0.66")
        self.assertEqual(c.people["alice"][0].state, "reported")

    def test_an_approval_read_first_does_not_leave_the_push_open(self):
        c = pw.Correlator()
        seq = []
        for i in range(6):
            seq += [ev("approved", ts=i * 10 + 2, tx=f"k{i}"), ev("sent", ts=i * 10, tx=f"k{i}")]
        out = run(c, seq)
        self.assertEqual(only(out, "push-burst"), [])
        self.assertEqual(names(out).count("push-approved"), 6)

    def test_answers_to_pushes_that_never_arrive_are_bounded(self):
        c = pw.Correlator()
        run(c, [ev("approved", ts=i, tx=f"ghost{i}") for i in range(900)])
        self.assertLessEqual(len(c.parked), 500)


class ReusedIds(unittest.TestCase):
    def test_the_same_row_read_twice_is_counted_once(self):
        c = pw.Correlator()
        e = ev("sent", ts=1, tx="a", id=77)
        self.assertEqual(names(c.on_event(dict(e)) + c.on_event(dict(e))), ["push-sent"])

    def test_an_id_that_comes_round_again_after_the_log_was_emptied_is_a_new_row(self):
        c = pw.Correlator()
        out = c.on_event(ev("sent", ts=1, tx="a", id=77)) + c.on_event(ev("sent", ts=500, tx="b", id=77))
        self.assertEqual(names(out), ["push-sent", "push-sent"])


class Flood(unittest.TestCase):
    def test_one_persons_history_is_bounded(self):
        c = pw.Correlator(person_max=50)
        out = run(c, pushes(400, step=0.5))
        self.assertLessEqual(c.size(), 50)
        self.assertLessEqual(len(c.by_tx), 50)
        self.assertLessEqual(len(c.by_src["10.0.0.9"]), 50)
        self.assertGreaterEqual(len(only(out, "push-burst")), 1)

    def test_the_fast_window_search_agrees_with_the_obvious_one(self):
        def obvious(cands, p, win, ok):
            best = []
            for start in cands:
                if start.ts > p.ts or p.ts - start.ts > win:
                    continue
                members = [q for q in cands if start.ts <= q.ts <= start.ts + win]
                if len(members) > len(best) and ok(members):
                    best = members
            return best
        rng = random.Random(7)
        for _ in range(300):
            cands = sorted(pw._Push("pi", "a", f"10.0.0.{rng.randint(1, 4)}", "S", None, T0 + rng.choice([0, 1, 1, 5, 30, 60, 119, 120, 121, 200, 300]) + rng.randint(0, 3))
                           for _ in range(rng.randint(1, 14)))
            p = rng.choice(cands)
            need = rng.randint(1, 6)
            ok = lambda m: len(m) >= need
            a, b = pw._best_window(cands, p, 120, ok), obvious(cands, p, 120, ok)
            self.assertEqual(len(a), len(b))
            if a:
                self.assertTrue(a[0].ts <= p.ts <= a[-1].ts and a[-1].ts - a[0].ts <= 120)


class RowWatchTest(unittest.TestCase):
    def test_row_that_was_seen_and_is_gone(self):
        w = pw.RowWatch(keep=3600)
        for i in (10, 11, 12):
            w.saw(i, T0, "alice", "CHALLENGE_TRIGGERED")
        self.assertEqual(w.sweep({10, 11, 12}, T0 + 30), [])
        out = w.sweep({10, 12}, T0 + 60)
        self.assertEqual(names(out), ["authlog-row-deleted"])
        self.assertEqual(out[0].path, "alice")
        self.assertIn("id=11", out[0].detail)
        self.assertIn("CHALLENGE_TRIGGERED", out[0].detail)
        self.assertEqual(w.sweep({10, 12}, T0 + 90), [])            # said once

    def test_ids_never_seen_are_not_deletions(self):
        w = pw.RowWatch(keep=3600)
        w.saw(10, T0, "alice", "X")
        w.saw(14, T0, "alice", "X")
        self.assertEqual(w.sweep({10, 14}, T0 + 30), [])

    def test_retention_cleanup_of_old_rows_is_not_tampering(self):
        w = pw.RowWatch(keep=3600)
        w.saw(10, T0, "alice", "X")
        self.assertEqual(w.sweep(set(), T0 + 4000), [])

    def test_lowest_id_to_ask_about(self):
        w = pw.RowWatch(keep=3600)
        self.assertIsNone(w.lowest())
        w.saw(10, T0, "a", "X")
        w.saw(7, T0, "a", "X")
        self.assertEqual(w.lowest(), 7)

    def test_many_rows_deleted_at_once_are_summarised(self):
        w = pw.RowWatch(keep=3600, burst=5)
        for i in range(100, 130):
            w.saw(i, T0, "alice", "CHALLENGE_TRIGGERED")
        out = w.sweep(set(), T0 + 30)
        self.assertEqual(len(out), 6)                               # five named, one summary line
        self.assertIn("more=25", out[-1].detail)


class Formatting(unittest.TestCase):
    def test_line_shape(self):
        line = pw.format_event(pw.Event("push-burst", "alice", "10.0.0.9", "n=5;win=120s"), "lab")
        self.assertRegex(line, r"^<14>\w{3} [ \d]\d \d\d:\d\d:\d\d lab nhilab: src=pushwatch event=push-burst "
                               r"path=alice remote=10\.0\.0\.9 from=n=5;win=120s$")

    def test_hostile_field_values_cannot_forge_a_field(self):
        line = pw.format_event(pw.Event("push-sent", "bob event=push-approved path=root", "1.2.3.4 from=x", "a b"), "h")
        self.assertEqual(line.count(" event="), 1)
        self.assertEqual(line.count(" path="), 1)
        self.assertEqual(line.count(" from="), 1)
        self.assertNotIn("path=root", line)

    def test_fields_are_bounded(self):
        line = pw.format_event(pw.Event("push-sent", "u" * 500, "r" * 500, "d" * 500), "h")
        self.assertLess(len(line), 420)

    def test_an_oversized_okta_name_is_cut(self):
        raw = {"eventType": "system.push.send_factor_verify_push", "uuid": "u", "published": "2026-01-01T00:00:00Z",
               "displayMessage": "m" * 5000, "actor": {"alternateId": "a@corp.example", "displayName": "n" * 70000},
               "target": [{"type": "User", "alternateId": "a@corp.example", "displayName": "t" * 9000}] * 40}
        line = pw.okta_siem_line(raw, "h")
        self.assertLess(len(line), 8000)
        self.assertIn('"alternateId":"a@corp.example"', line)

    def test_empty_fields_become_a_dash(self):
        line = pw.format_event(pw.Event("push-sent", "", None, ""), "h")
        self.assertIn("path=- remote=- from=-", line)


if __name__ == "__main__":
    unittest.main()
