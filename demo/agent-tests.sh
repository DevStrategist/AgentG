#!/usr/bin/env bash
# Narrated KEYRING agent tests — runs each scenario with context, for a screen recording.
#
#   bash demo/agent-tests.sh          # interactive: YOU approve the risky one (dashboard/Slack)
#   AUTO=1 bash demo/agent-tests.sh   # hands-free: auto-approves the risky one
#
# Needs: serve + proxy running on task 'demo'; agents 25459/25464; CLI 'gh' guarded.
set -u
cd "$(dirname "$0")/.."
export KEYRING_STATE=/tmp/keyring-demo.json VALIRON_CHAIN=ethereum
KR="node bin/keyring"
TRUSTED=25459; RISKY=25464; CLI=gh; HOST=api.github.com
AUTO="${AUTO:-0}"

R='\033[0m'; B='\033[1m'; D='\033[2m'; G='\033[32m'; RED='\033[31m'; Y='\033[33m'; C='\033[36m'
hr(){ printf "${D}────────────────────────────────────────────────────────────${R}\n"; }
title(){ echo; hr; printf "${B}%s${R}\n" "$1"; hr; }
say(){ printf "${C}%s${R}\n" "$1"; }
good(){ printf "  Result: ${G}HTTP %s${R}  →  %s\n" "$1" "$2"; }
bad(){ printf "  Result: ${RED}HTTP %s${R}  →  %s\n" "$1" "$2"; }

# run the agent's call through KEYRING (curl prints the HTTP code); identity via keyring run
call(){ node bin/keyring run --agent "$1" -- curl -sS -o /dev/null -w "%{http_code}" --max-time 30 "https://$HOST/" 2>/dev/null; }
rating(){ $KR trust "$1" 2>/dev/null | node -e 'const d=JSON.parse(require("fs").readFileSync(0));process.stdout.write(`tier ${d.tier||"unrated"} / route ${d.route} -> ${d.action.toUpperCase()}`)'; }

# clean start
$KR guard set "$CLI" --mode ask >/dev/null 2>&1
$KR policy reset >/dev/null 2>&1
$KR reset-approvals --task demo >/dev/null 2>&1

title "SETUP"
say "Guarded CLI:  $CLI  ($HOST)  ·  mode = Ask Valiron  ·  policy = balanced"
say "Agents:       $TRUSTED = trusted   ·   $RISKY = risky"
say "Each call is: keyring run --agent <id> -- curl $HOST   (the agent's traffic flows through KEYRING)"

# ── TEST 1 ──
title "TEST 1 — TRUSTED agent ($TRUSTED) calls a guarded CLI"
say "Valiron says:  $(rating $TRUSTED)"
say "Why:           high trust → KEYRING auto-allows, no human."
good "$(call $TRUSTED)" "allowed automatically"

# ── TEST 2 ──
title "TEST 2 — RISKY agent ($RISKY) calls the same guarded CLI"
say "Valiron says:  $(rating $RISKY)"
say "Why:           not trusted enough → KEYRING HOLDS the call and asks a human (Slack + dashboard)."
$KR reset-approvals --task demo --host "$HOST" >/dev/null 2>&1
call $RISKY > /tmp/keyring-at2 2>&1 &
sleep 5
AP=$($KR pending --task demo --idonly)
if [ -n "$AP" ]; then
  printf "  ${Y}HELD${R} — approval pending (%s). Slack message posted.\n" "$AP"
  if [ "$AUTO" = "1" ]; then say "  (AUTO) approving for you…"; sleep 1; $KR approve --id "$AP" --by demo >/dev/null
  else
    say "  👉 Approve now:  dashboard http://localhost:3000 → Pending Approvals → Allow"
    say "     (or Slack, or run:  $KR approve --id $AP )"
    printf "  ${D}waiting for your decision…${R}\n"
  fi
  for i in $(seq 1 180); do [ -z "$($KR pending --task demo --idonly)" ] && break; sleep 1; done
fi
wait 2>/dev/null
code=$(tr -dc '0-9' < /tmp/keyring-at2)
[ "${code:-000}" = "200" ] && good "200" "allowed after your approval" || bad "${code:-000}" "denied"

# ── TEST 3 ──
title "TEST 3 — RISKY agent ($RISKY) under a STRICT policy"
$KR policy set --profile strict >/dev/null
say "Change:        operator raised risk appetite to STRICT (sandbox route → block)."
say "Valiron says:  $(rating $RISKY)"
say "Why:           same agent, stricter policy → BLOCKED outright, no human asked."
$KR reset-approvals --task demo --host "$HOST" >/dev/null 2>&1
bad "$(call $RISKY)" "blocked (agent_untrusted)"
$KR policy reset >/dev/null

# ── TEST 4 ──
title "TEST 4 — the CLI '$CLI' turned OFF (Block)"
$KR guard set "$CLI" --mode block >/dev/null
say "Change:        operator set $CLI = Block."
say "Why:           even the TRUSTED agent ($TRUSTED) is refused — an explicit Block beats trust."
bad "$(call $TRUSTED)" "refused (access_disabled)"
$KR guard set "$CLI" --mode ask >/dev/null

# ── TEST 5 ──
title "TEST 5 — an UNGOVERNED destination (example.com)"
say "Why:           no guard covers example.com — the policy posture decides what first contact means."
say "               balanced holds for you · strict blocks · permissive logs. Nothing passes silently."
say "Change:        posture → log for this run (hands-free); watch it pass AND land in the audit."
$KR policy set --unknown-host log >/dev/null
good "$(node bin/keyring run --agent $TRUSTED -- curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://example.com/ 2>/dev/null)" "passed + audited (unknown_host_logged)"
$KR policy set --unknown-host hold >/dev/null

title "SUMMARY — KEYRING Activity"
$KR log --task demo | node -e 'const a=JSON.parse(require("fs").readFileSync(0));a.filter(e=>e.cli).slice(-6).forEach(e=>console.log("  "+String(e.decision).padEnd(8)+"  "+(e.reason||"").padEnd(22)+"  cli="+e.cli+"  agent="+(e.agentId||"-")))'
echo
say "Trusted agents flow · risky ones ask you · blocked tools are off — Valiron rates every agent."
