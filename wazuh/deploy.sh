#!/bin/bash
# Put the push-fatigue rules on the Wazuh manager. Idempotent: no change, no restart.
#
#   SIEM_EXEC  how to run a command on the manager host (default: read from ../.env)
#
# Refuses to load if the key=value decoder and its base rule (see nhilab_decoder.xml) are not
# there, or if the manager's own configuration test fails; in that case the previous rules
# file is put back before anything is restarted.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
[ -n "${SIEM_EXEC:-}" ] || SIEM_EXEC=$(sed -n 's/^SIEM_EXEC=//p' "$D/../.env" | sed 's/^"//; s/"$//')
[ -n "$SIEM_EXEC" ] || { echo "RULES_DEPLOY_FAIL SIEM_EXEC is not set"; exit 1; }
R=/var/ossec/etc/rules/zz_pushwatch_rules.xml
siem(){ $SIEM_EXEC "sh -c '$1'"; }

siem 'grep -q "decoder name=.nhilab-fields" /var/ossec/etc/decoders/*.xml && grep -q "rule id=.100650" /var/ossec/etc/rules/*.xml' \
  || { echo "RULES_DEPLOY_FAIL the key=value decoder or base rule 100650 is missing: load nhilab_decoder.xml first"; exit 1; }
clash=$(siem "grep -l \"rule id=.1007[67][0-9]\" /var/ossec/etc/rules/*.xml /var/ossec/ruleset/rules/*.xml 2>/dev/null | grep -v zz_pushwatch_rules.xml | wc -l")
[ "$clash" = 0 ] || { echo "RULES_DEPLOY_FAIL rule ids 100760-100779 are already used by another file"; exit 1; }

# a sample "this was not me" event must come out of the manager's own test tool as rule 100761:
# a file that parses but hangs off nothing (wrong load order, missing base rule) would pass every other check
proof(){ siem "printf \"%s\\n\" \"Dec  1 00:00:00 lab nhilab: src=pushwatch event=push-reported path=deploy.selftest remote=192.0.2.1 from=pi/TEST\" | /var/ossec/bin/wazuh-logtest 2>&1 | grep -c \"id: .100761.\"" 2>/dev/null; }

want=$(sha256sum < "$D/pushwatch_rules.xml" | cut -d' ' -f1)
have=$(siem "[ -f $R ] && sha256sum < $R | cut -d\" \" -f1 || echo none")
if [ "$want" = "$have" ]; then
  [ "$(proof)" -ge 1 ] 2>/dev/null || { echo "RULES_DEPLOY_FAIL the file is in place but a sample event does not reach rule 100761"; exit 1; }
  echo "RULES_DEPLOYED unchanged sha256=${want:0:12} sample_event=100761"; exit 0
fi

siem "[ -f $R ] && cp -p $R /root/zz_pushwatch_rules.xml.prev; cat > $R.new" < "$D/pushwatch_rules.xml"
siem "mv $R.new $R && chown wazuh:wazuh $R && chmod 660 $R"
if ! siem "/var/ossec/bin/wazuh-analysisd -t" >/dev/null 2>&1; then
  siem "if [ -f /root/zz_pushwatch_rules.xml.prev ]; then cp -p /root/zz_pushwatch_rules.xml.prev $R; else rm -f $R; fi"
  echo "RULES_DEPLOY_FAIL the manager's configuration test rejected the file; previous state restored"; exit 1
fi
siem "systemctl restart wazuh-manager"
up=
for i in $(seq 1 45); do siem "systemctl is-active -q wazuh-manager && /var/ossec/bin/wazuh-control status 2>/dev/null | grep \"wazuh-analysisd is running\" >/dev/null" && { up=1; break; }; sleep 2; done
[ -n "$up" ] || { echo "RULES_DEPLOY_FAIL the manager did not come back after the restart"; exit 1; }
[ "$(proof)" -ge 1 ] 2>/dev/null || { echo "RULES_DEPLOY_FAIL loaded, but a sample event does not reach rule 100761"; exit 1; }
echo "RULES_DEPLOYED restarted sha256=${want:0:12} sample_event=100761"
