# Acceptance gates: MFA push fatigue, detected per person

Ledger for [mfa-push-fatigue-lab](README.md). Gates marked (review) exist because of what the five-seat review found. Write-up: https://chapter87.net/blog/mfa-push-fatigue-is-not-a-rate-problem/

Every gate is a command whose output has to contain a success token that only a passing run
prints (exit 0 **and** the expected text). No hand-ticked boxes. **33/33 met** in the lab's own
ledger, each with a signed receipt; the table below is that ledger with the lab paths taken out.

The detection gates are positive controls: they do the thing the rule is meant to catch, against
throwaway users, and then require the alert in the SIEM.

| # | Outcome | Check | Success token | Met |
|---|---------|-------|---------------|-----|
| G0 | this ledger states outcomes that can fail | `gate-lint GATES.md` | `LINT OK` | yes |
| G1 | privacyIDEA is up with the poll-only enrolment policy, the number-matching realm, and the lab users the checks need | `./chk.sh health` | `PUSHLAB_HEALTH_OK` | yes |
| G2 | the feed's database role holds exactly two tables and two columns, is refused token secrets and every write, and logs in over the network with its own password only (review) | `./chk.sh ro-role` | `RO_ROLE_OK authlog=readable token_secrets=denied writes=denied grants=exactly_2_tables_2_columns network_login=own_password_only` | yes |
| G3 | a software phone enrols, an approved push logs the user in, a declined one does not, and a wrong PIN sends no push at all | `./chk.sh baseline` | `BASELINE_OK approve=login decline=refused wrong_pin=no_push` | yes |
| G4 | the correlator's decision logic passes its offline test suite, and every bug planted in it is caught by a test | `./chk.sh tests` | `/TESTS_OK ran=\d+ planted_bugs_caught=(\d+)\/\1/` | yes |
| G5 | the forwarder is running with both feeds and its deletion sweep answering | `./chk.sh forwarder` | `FORWARDER_OK feeds=pi,okta deletion_sweep=answering` | yes |
| G6 | the forwarder's container cannot log in as the database owner, holds no container runtime and none of the workstation's other secrets (review) | `./chk.sh isolation` | `FORWARDER_ISOLATED db_owner_login=refused own_login=works container_runtime=none mounts=5 writable=1 capabilities=none rootfs=read-only foreign_secrets=0` | yes |
| G7 | an ordinary approved login reaches the SIEM as routine events and raises none of the pressure rules (negative control) | `./chk.sh wz-normal` | `WZ_NORMAL_OK routine=100760 pressure_alerts=0` | yes |
| G8 | six unanswered pushes inside a minute raise Wazuh rule 100763 for that person | `./chk.sh wz-burst` | `WZ_BURST_OK rule=100763` | yes |
| G9 | six pushes paced 31 seconds apart never trip the rate rule, and still raise Wazuh rule 100764 | `./chk.sh wz-drip` | `WZ_DRIP_OK rate_rule_100763=silent drip_rule=100764` | yes |
| G10 | three pushes a minute apart stay under every rate rule, and the approval of the fourth still raises 100767 (review) | `./chk.sh wz-patient` | `WZ_PATIENT_OK rate_rules=silent approved_under_pressure=100767 unanswered_before=3` | yes |
| G11 | the same pressure spread over three source addresses is still counted against the one person (rule 100763) | `./chk.sh wz-rotating` | `WZ_ROTATING_OK rule=100763 sources=3` | yes |
| G12 | one address sending a single push to each of three people raises Wazuh rule 100765, although no person saw more than one | `./chk.sh wz-spray` | `WZ_SPRAY_OK rule=100765 per_person_rules=silent` | yes |
| G13 | a user who answers "this was not me" raises Wazuh rule 100761 on the first push | `./chk.sh wz-report` | `WZ_REPORT_OK rule=100761` | yes |
| G14 | a user who gives in after four unanswered pushes raises Wazuh rule 100767, and the login that then completes from the pressing address raises 100769 | `./chk.sh wz-giveup` | `WZ_GIVEUP_OK approved_under_pressure=100767 login_after_pressure=100769` | yes |
| G15 | dismissing three prompts and approving the fourth still raises 100767: dismissing does not wash the trail (review) | `./chk.sh wz-dismiss` | `WZ_DISMISS_OK approved_under_pressure=100767 dismissed_before=3` | yes |
| G16 | an approval that follows the same person's "not me" report raises Wazuh rule 100768 | `./chk.sh wz-report-approve` | `WZ_REPORT_APPROVE_OK rule=100768` | yes |
| G17 | number matching measured: one blind tap out of three gets in about one time in three, a refused tap never logs in, and tapping through the options gets in every time | `./chk.sh nm-measure` | `/NM_MEASURED options=3 one_tap=\d+\/30 within_bounds=yes retry=15\/15 plain_push=15\/15 retries_that_needed_more_than_one_tap=([5-9]\|1[0-5])\b/` | yes |
| G18 | an answer the server refused raises Wazuh rule 100762, and an approval that needed two refused answers first raises 100767 | `./chk.sh wz-guess` | `WZ_GUESS_OK refused_answer=100762 approval_after_refused_answers=100767 refused_before=2` | yes |
| G19 | an unsigned request from a stranger who knows a token's serial is logged like a wrong tap and alerts with the stranger's address, but cannot forge a report or an approval (review) | `./chk.sh forged` | `FORGED_ANSWER_OK unsigned_request=logged_like_a_wrong_tap forged_report=no forged_approval=no alert=100762 names_sender=yes signed_report_still_works=yes` | yes |
| G20 | the Okta credential reads the System Log, is refused by every other API tried, and its token is useless without the proof-of-possession key | `./chk.sh okta-least-priv` | `/OKTA_LEAST_PRIVILEGE_OK scope=okta\.logs\.read logs=200 users=403 apps=403 groups=403 api_tokens=403 policies=403 token_without_key=40[013]/` | yes |
| G21 | asked for wider scopes with the same key, the tenant grants none, and the app holds one grant and one admin role (review) | `./chk.sh okta-least-priv` | `/OKTA_CREDENTIAL_NARROW wider_scopes_granted=0\/3 grants=okta\.logs\.read admin_role=\w+/` | yes |
| G22 | a burst of Okta pushes makes the dormant Okta rule 100728 fire again, fed by this forwarder, with no Okta token of any kind on the SIEM box (searched with a planted canary), nothing replayed after a restart, plus 100763 and the cross-provider rule 100766 for the same person | `./chk.sh wz-okta` | `WZ_OKTA_OK okta_rule_100728=fired burst_100763=fired cross_idp_100766=fired siem_admin_token=absent fed_by=forwarder replayed_after_restart=0 canary=found` | yes |
| G23 | a row deleted from the authentication log after the forwarder saw it raises Wazuh rule 100771 | `./chk.sh wz-tamper` | `WZ_TAMPER_OK rule=100771` | yes |
| G24 | the log's newest rows removed, so that row ids go backwards, raises Wazuh rule 100774 and detection continues (review) | `./chk.sh wz-reset` | `WZ_RESET_OK rule=100774` | yes |
| G25 | when the forwarder loses its view of the authentication log it says so (rule 100770), and it recovers by itself once the view is back | `./chk.sh wz-feed-down` | `WZ_FEED_DOWN_OK rule=100770 recovered=yes` | yes |
| G26 | the SIEM holds three consecutive numbered heartbeats from the forwarder, so a silent feed is noticeable from the receiving side (review) | `./chk.sh wz-heartbeat` | `WZ_HEARTBEAT_OK rule=100773 consecutive=3` | yes |
| G27 | an event that happens while the forwarder is really stopped is delivered exactly once after it starts again, and nothing already delivered is sent twice | `./chk.sh restart` | `RESTART_OK missed_event_delivered=1 duplicates=0 stopped_for_real=yes` | yes |
| G28 | no PIN, signature, challenge nonce or key material reaches the SIEM (searched for values really used in this run) | `./chk.sh no-secrets` | `/NO_SECRETS_OK searched=\d+ values hits=0 alerts_for_user=\d+ control_search=found/` | yes |
| G29 | fireup.sh starts the build and re-runs this ledger, the bring-up really runs, and its status shows both rows healthy | `./chk.sh fireup` | `PUSHWATCH_IN_FIREUP rows_ok=2 start=wired verify=wired bring_up=PUSHLAB_UP` | yes |
| G30 | the earlier builds and privacyIDEA's own checks are untouched, and no test user or token is left behind | `./chk.sh regress` | `REGRESS_OK privacyidea_own_check=ok builds_0_1_2=ok forwarders=3 tokens_in_all_realms=1 leftover_test_users=0` | yes |
| G31 | the public repository is PUBLIC and a fresh anonymous clone carries none of the lab's private markers, in files or history | `publish-check.sh repo chapter87/mfa-push-fatigue-lab` | `/REPO_OPSEC_CLEAN chapter87\/mfa-push-fatigue-lab files=\d+ marker_classes_checked=14 history_hits=0 secret_files_tracked=0 commits_searched=\d+ binary_files=0/` | yes |
| G32 | the blog post is live and its source carries none of the lab's private markers | `publish-check.sh blog mfa-push-fatigue-is-not-a-rate-problem mfa-push-fatigue-is-not-a-rate-problem.md` | `/BLOG_LIVE_CLEAN \/blog\/mfa-push-fatigue-is-not-a-rate-problem\/ http=200 marker_classes_checked=14/` | yes |
