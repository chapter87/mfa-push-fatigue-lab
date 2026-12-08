# mfa-push-fatigue-lab

Push bombing ([MITRE T1621](https://attack.mitre.org/techniques/T1621/)) is usually
detected with a rate rule: N push challenges for one account in a short window. That rule
is easy to stay under. Send the pushes slowly. Send them from several addresses. Send one
each to a lot of people. And it says nothing about the moment that matters, which is when
somebody finally taps "approve".

This lab does the attack against [privacyIDEA](https://www.privacyidea.org/) push tokens
(and against Okta Verify on a developer tenant) in every way I could think of, and detects
it by what happens to a **person**, not by how fast it happens. A small forwarder keeps a
short history per person across both identity providers and tells Wazuh what it sees.
A check script proves each alert by really doing the thing the alert is for.

It is the third build in a series: [boundary-ztna-lab](https://github.com/chapter87/boundary-ztna-lab),
[stepca-workload-pki](https://github.com/chapter87/stepca-workload-pki),
[boundary-dynamic-creds](https://github.com/chapter87/boundary-dynamic-creds). Single node,
rootless Podman, one idempotent bring-up script, 33 acceptance gates.

## Shape

```
 login client ── PIN ok ──▶ privacyIDEA ── push challenge ──▶ phone (vphone.py: a software one)
                                │                                 │ approve / decline / "not me" /
                                │ authentication_log              │ dismiss / wrong number / nothing
                                ▼                                 ▼
                    read-only DB role (2 tables, 2 columns)   signed answer
                                │
 Okta System Log ── logs-only service app (1 scope, key-bound token) ──┐
                                │                                      │
                                ▼                                      ▼
                          pushwatch.py  (own container: read-only, no capabilities)
                                │  syslog/UDP, key=value: names, addresses, serials, counts
                                ▼
                          Wazuh rules 100760 … 100775
```

No push gateway is needed: the tokens enrol in privacyIDEA's poll-only mode and
`vphone.py` plays the phone, including the RSA signatures the server checks. A second
realm has number matching switched on (three numeric options).

## What it reports

| event | rule | level | meaning | proven by |
|-------|------|-------|---------|-----------|
| `push-sent`, `-approved`, `-declined`, `-cancelled` | 100760 | 3 | routine, kept for the timeline | `chk.sh wz-normal` |
| `push-reported` | 100761 | 10 | the user answered "this was not me": somebody else holds a working first factor | `wz-report` |
| `push-answer-failed` | 100762 | 5 | an answer on the phone channel that the server refused (see "What the log cannot tell you") | `wz-guess`, `forged` |
| `push-burst` | 100763 | 10 | five or more unapproved pushes for one person in two minutes, whatever addresses they came from | `wz-burst`, `wz-rotating` |
| `push-drip` | 100764 | 10 | unapproved pushes paced to stay under the burst rule | `wz-drip` |
| `push-spray` | 100765 | 10 | one address pushing to several people, one each | `wz-spray` |
| `cross-idp-pressure` | 100766 | 12 | unapproved pushes for the same person on both identity providers | `wz-okta` |
| `approved-under-pressure` | 100767 | 12 | an approval that follows pushes nobody approved, or refused answers | `wz-giveup`, `wz-patient`, `wz-dismiss`, `wz-guess` |
| `approved-under-pressure` (after a report) | 100768 | 13 | the same person said "not me" and then approved | `wz-report-approve` |
| `login-after-pressure` | 100769 | 13 | the login that completed on such an approval, and from where | `wz-giveup` |
| `feed-down` / `feed-restored` | 100770 / 100772 | 8 / 3 | the forwarder lost (regained) a feed | `wz-feed-down` |
| `authlog-row-deleted` | 100771 | 12 | a log row the forwarder had already read is gone | `wz-tamper` |
| `heartbeat` | 100773 | 3 | once a minute, numbered | `wz-heartbeat` |
| `feed-reset` | 100774 | 12 | the log's row ids went backwards: emptied, restored, or newest rows removed | `wz-reset` |
| `feed-gap` | 100775 | 8 | rows were written while the forwarder was away for longer than its memory | unit tests only |

"Unapproved" means still open, declined, or reported. A push the user dismissed does not
count towards a burst, drip or spray. It does count when an approval is judged, so that a
tired person swiping prompts away does not wash the trail clean. An alert uses up the
pushes it reported: the same five are not announced twice.

The thresholds are environment variables (`BURST_N`, `BURST_WIN`, `DRIP_N`, `DRIP_WIN`,
`PRESSURE_N`, `PRESSURE_WIN`, `SPRAY_USERS`, `SPRAY_WIN`, `CROSS_N`, `CROSS_WIN`); the
defaults are in the docstring of `pushwatch.py`.

## Number matching, measured

`chk.sh nm-measure` runs 60 real logins in the number-matching realm and 15 without it.
A typical result:

```
NM_MEASURED options=3 one_tap=6/30 within_bounds=yes retry=15/15 plain_push=15/15 retries_that_needed_more_than_one_tap=13
```

- One blind tap out of three options gets in about one time in three. Expected.
- A refused tap does not burn the challenge. The phone may answer again, so a user who
  taps through all three options gets in every time (15 of 15).
- Without number matching, one tap is enough every time (15 of 15).

This is **not a remote bypass**. Only the holder of the enrolled key can answer at all,
and privacyIDEA's behaviour here is by design. It is a limit on how much number matching
helps against fatigue: it stops the single reflexive tap, it does not stop a person who
has decided to make the prompt go away. That is why an approval that needed refused
answers first is reported as `approved-under-pressure`.

Details that matter if you reproduce it: the default options are letters, numeric is
opt-in; and the more options you configure, the better the odds get for the defender.

## What the log cannot tell you

The phone answers on `/ttype/push`, which is unauthenticated by design (the phone has no
session; its signature is the authentication). privacyIDEA logs a request there that fails
its checks as `CHALLENGE_ANSWERED_FAIL`, attributed to the token's owner. The same row is
written for a wrong number-matching tap, for a bad signature, and for an unsigned request
from anybody who knows a token's serial. The serial is in every login reply.

`chk.sh forged` does exactly that from a stranger's address and checks three things: the
row appears and alerts (100762, naming the stranger's address), it cannot forge a "not me"
report or an approval (those need the signature), and the real phone's signed report is
still believed afterwards. So `push-answer-failed` is a hint and never proof that a person
tapped something. The event was called `push-wrong-answer` until a reviewer pointed this out.

Similarly, "not me" *indicates* that somebody else has a working first factor. It does not
prove it: it holds when a push is only sent after the PIN or password was accepted, which
is how this lab's policy is set up and is checked by `chk.sh baseline`.

## What it does not see

- Pressure slower than its memory. By default: fewer than three unapproved pushes in a day
  before the approval.
- A provider it has no feed for.
- `push-spray` cannot tell an attacker from a shared egress address (an office NAT, a VPN
  concentrator). List those in `SPRAY_IGNORE`.
- Two people with the same local part on different domains are one person unless
  `KEEP_DOMAIN=1`. Aliases across providers go in `aliases.json`.
- Okta's System Log does not say which number was shown or tapped; the number-matching
  events are privacyIDEA only. Whether Okta's "user reported suspicious activity" event
  maps cleanly onto `push-reported` is untested here: the lab phone could not produce one
  on demand.
- The feed to the SIEM is UDP syslog in clear text. On anything but a lab segment, put it
  in a tunnel. The numbered heartbeat exists because the sender cannot know it is heard.
- A row deleted from the log within about a second of being written, before the forwarder
  reads it, is not noticed.

## The forwarder's own access

It would be embarrassing for the detector to be the best credential on the box.

- **Database**: a role with `SELECT` on the authentication log and its reasons table, and
  on two columns of the token table (serial, type). No token secrets, no writes, no temp
  tables, read-only transactions, its own password over the container network.
  `chk.sh ro-role` reads the grants from the catalogue and compares them to that list.
- **Okta**: a service app with one scope (`okta.logs.read`), the narrowest admin role that
  can use it, `private_key_jwt` client authentication and DPoP-bound tokens. `okta_setup.py`
  creates it; `chk.sh okta-least-priv` asks for more with the same key and is refused.
  The private key is the credential: whoever copies the file can read your System Log
  until you rotate it.
- **Container**: read-only root, no capabilities, five mounts (four read-only), an
  environment that holds its own settings and nothing else. `chk.sh isolation` dumps
  everything readable inside it and searches for the workstation's other secrets.

The admin token used by `okta_setup.py` and by the test that sends real Okta pushes stays
on the workstation. `chk.sh wz-okta` checks that no Okta token of any kind is on the SIEM
host, by listing the hashes of every token-shaped string there and comparing locally, with
a planted canary to prove the search works.

## Run it

Needs: rootless Podman, Python 3.11+ with `cryptography`, a running privacyIDEA 3.x with
its PostgreSQL in containers, and a Wazuh manager you can run commands on.

```
cp .env.example .env && chmod 600 .env     # then edit
./up.sh                                    # policies, realm, DB role, lab user + phone, forwarder service
./wazuh/deploy.sh                          # rules onto the manager (decoder: wazuh/nhilab_decoder.xml)
./chk.sh                                   # lists the checks
./chk.sh wz-giveup                         # run one
```

Okta is optional. Set `OKTA_ADMIN_ENV` to a file holding `OKTA_ORG` and `OKTA_TOKEN` for
the one-time setup; without it the forwarder runs on privacyIDEA alone and the Okta checks
fail.

The checks create throwaway users (`pf-<what>-<random>`) with their own software phones
and remove them afterwards. They never delete rows from the authentication log except in
the two checks whose point is exactly that.

## Tests

```
python3 -m unittest test_pushwatch        # 113 tests of the decision logic, no network
python3 mutate.py                         # plants 74 bugs, one at a time; each must fail a test
```

## Review

The first version was reviewed by five readers with different jobs: evade it, find gates
that cannot fail, abuse its privileges, break it at three in the morning, and check its
protocol claims. What changed because of them:

- three pushes a minute apart followed by an approval went unnoticed (pressure window was
  minutes; it is now a day, and pushes are used up once reported)
- dismissing prompts reset the count before an approval
- an approval judged before the other provider's log arrived was never judged again
- the read-only role was reachable through a local socket that trusted everybody
- the forwarder ran on the workstation with the whole environment; it now has a container
- a feed that answered once and then hung was never reported down
- nothing would have noticed the SIEM not receiving anything
- several checks could pass for the wrong reason (time-based matching, a search with no
  positive control, counting leftovers through a filtered view)
- the claims about number matching and about failed answers were stronger than the
  evidence; see the two sections above

`GATES.md` is the acceptance ledger as it was run.

## Scope

Everything here was run against my own lab and my own Okta developer tenant, with users
created for the purpose. Do the same.

MIT licence.
