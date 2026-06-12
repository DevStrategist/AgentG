#!/usr/bin/env bash
# Simple demo: an agent calls a CLI -> Valiron rates the agent -> the rating prompts a Slack approval.
#
#   bash demo/simple-test.sh          # risky agent 25464 calling the 'gh' CLI -> needs approval (Slack)
#   bash demo/simple-test.sh 25459    # trusted agent -> auto-approves, no Slack
#
# Requires: dashboard (serve) + proxy running on task 'demo', and Slack configured in .env.
set -u
cd "$(dirname "$0")/.."
export KEYRING_STATE=/tmp/keyring-demo.json VALIRON_CHAIN=ethereum

AGENT="${1:-25464}"
CLI=gh
HOST=api.github.com
KR="node bin/keyring"
line(){ echo; echo "────────────────────────────────────────────────────────────"; }

# guard the CLI in "Ask Valiron" mode (so the trust rating decides), policy balanced,
# and clear any cached approval for this host so the demo re-prompts every run.
$KR guard set "$CLI" --mode ask >/dev/null 2>&1
$KR policy reset >/dev/null 2>&1
$KR reset-approvals --task demo --host "$HOST" >/dev/null 2>&1

line
echo "STEP 1 — Valiron rates agent $AGENT"
$KR trust "$AGENT" | node -e 'const d=JSON.parse(require("fs").readFileSync(0));
console.log("   tier:", d.tier||"(unrated)", "| risk:", d.risk||"-", "| route:", d.route);
console.log("   → KEYRING action:", d.action.toUpperCase(), "("+d.reason+")");'

line
echo "STEP 2 — agent $AGENT runs the '$CLI' CLI  →  calls https://$HOST"
echo "          (routed through KEYRING on :8080)"
curl -sS -o /dev/null -w "   → the call returned HTTP %{http_code}\n" \
  --max-time 175 --proxy-header "x-agent-id: $AGENT" -x http://127.0.0.1:8080 "https://$HOST/" 2>/dev/null &
CURL=$!

sleep 4
AP="$($KR pending --task demo --idonly)"
line
if [ -n "$AP" ]; then
  echo "STEP 3 — Valiron's rating wasn't high enough to auto-allow, so KEYRING is"
  echo "         holding the call and asking a human.  📨  Slack message posted."
  echo
  echo "   pending id: $AP"
  echo "   👉 Approve in Slack (Allow for 10 mins), or the dashboard's Pending Approvals,"
  echo "      or run:   $KR approve --id $AP"
  echo
  echo "   waiting for your decision..."
else
  echo "STEP 3 — trusted enough to auto-allow — no human, no Slack."
fi
wait "$CURL"
line
echo "Done. The decision is now in the dashboard's Agent Trust panel + Activity log."
