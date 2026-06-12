#!/usr/bin/env bash
# KEYRING × Valiron demo — "Valiron rates the agent, KEYRING gates it."
#
# Guarded CLI = gh (api.github.com). Agents: 25459 trusted (AAA), 25464 risky (BAA).
#   trusted agent      -> auto-allowed (no human)
#   risky agent        -> held for human approval (Slack / dashboard)
#   under Strict policy -> blocked outright
#   CLI set to Block    -> refused regardless of trust
# Requires: serve + proxy running on task 'demo', Slack configured (optional).
set -u
cd "$(dirname "$0")/.."
export KEYRING_STATE=/tmp/keyring-demo.json VALIRON_CHAIN=ethereum
KR="node bin/keyring"
PORT=8080
CLI=gh
HOST=api.github.com
line(){ echo; echo "──────────────────────────────────────────────"; echo "$1"; echo "──────────────────────────────────────────────"; }
hit(){ curl -s -o /dev/null -w "   -> agent $1 got HTTP %{http_code} from $CLI  (000 = refused)\n" \
  --max-time 25 --proxy-header "x-agent-id: $1" -x "http://127.0.0.1:$PORT" "https://$HOST/" 2>/dev/null; }

line "Beat 0 — guard the '$CLI' CLI (Ask Valiron), policy = balanced"
$KR guard set "$CLI" --mode ask >/dev/null
$KR policy reset >/dev/null
$KR reset-approvals --task demo >/dev/null
$KR guard list | sed 's/^/   /'

line "Beat 1 — TRUSTED agent 25459 (AAA) calls $CLI -> AUTO, no human"
$KR trust 25459 | node -e 'const d=JSON.parse(require("fs").readFileSync(0));console.log("   Valiron:",d.tier||d.route,"-> "+d.action.toUpperCase())'
hit 25459

line "Beat 2 — RISKY agent 25464 (BAA) calls $CLI -> HUMAN approval (Slack/dashboard)"
hit 25464 &
sleep 3
AP=$($KR pending --task demo --idonly)
echo "   [human] approval pending ($AP) — approving from CLI for the demo"
[ -n "$AP" ] && $KR approve --id "$AP" --by '@alex' >/dev/null
wait

line "Beat 3 — operator switches to STRICT policy -> same risky agent BLOCKED"
$KR policy set --profile strict | node -e 'const d=JSON.parse(require("fs").readFileSync(0));console.log("   policy:",d.profile,"(sandbox ->",d.routeMap.sandbox+")")'
$KR reset-approvals --task demo >/dev/null
hit 25464
$KR policy reset >/dev/null

line "Beat 4 — operator sets '$CLI' = Block -> refused regardless of trust"
$KR guard set "$CLI" --mode block >/dev/null
hit 25459
$KR guard set "$CLI" --mode ask >/dev/null

line "Activity (task demo)"
$KR log --task demo | node -e 'const a=JSON.parse(require("fs").readFileSync(0));a.filter(e=>e.cli).slice(-6).forEach(e=>console.log("  ",String(e.decision).padEnd(8),e.reason.padEnd(22),"agent",e.agentId||"-"))'
