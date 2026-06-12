# Agent.G

**A local control plane for agent egress: observe, gate, approve, and audit the network calls your AI agents make.**

Agent.G is the product surface; `keyring` is still the package, binary, and internal module name.
The repository lives at [DevStrategist/AgentG](https://github.com/DevStrategist/AgentG).

Agent.G sits between AI agents and the network. It can guard destinations by host, ask Valiron
for an agent trust verdict, hold risky calls for Slack/dashboard approval, and record the traffic
it can see. Credentials stay on the machine.

---

## Current State

### Shipped

- **Agent proxy governance.** `keyring run` launches an agent with `HTTP_PROXY`/`HTTPS_PROXY`
  pointed at the local KEYRING proxy. Guarded destinations can be allowed, denied, held for a
  human, or judged by Valiron.
- **Default unknown-destination posture is allow + log.** In the default `balanced` profile,
  destinations with no guard pass through and land in the audit stream with
  `unknown_host_logged`. This is intentional: the default is not a surprise hold.
- **Strict macOS agent jail.** After `sudo keyring install`, `keyring run` can use the helper and
  `pf` jail rules so jailed agent processes cannot bypass the proxy by unsetting proxy env vars
  or spawning a raw-socket subprocess.
- **Native CLI gates.** `keyring gate install <cli>` can wrap a native CLI and route it through
  Agent.G while preserving the real tool behind a shim.
- **Optional payload inspection.** Per guarded CLI, `keyring guard inspect <cli> strict|lenient`
  can terminate TLS with a local CA and decide on method/path/body actions such as destructive
  deletes or high-value refunds.
- **Machine watcher.** `keyring machine watch` polls macOS socket tables (`netstat -anv` first,
  bounded `lsof` fallback) and records app/process traffic as observations. This is visibility
  only: it cannot block or modify flows.
- **macOS system-proxy capture.** `keyring machine proxy on` points cooperative apps that honor
  macOS proxy settings at the KEYRING proxy. These flows arrive with real hostnames and can be
  governed in machine `governing` mode.
- **Spawned-agent detection path.** Machine-recognized app sources are tracked separately from
  registered agents. Agent-like sources can be adopted into the governed agent path instead of
  being silently trusted.
- **Dead-proxy safeguards.** Proxy health verifies that the listener is actually KEYRING, not just
  "something on the port." `keyring machine proxy off` restores the previous macOS proxy snapshot
  when one exists, and otherwise disables the proxy settings as recovery.

### Not Shipped Yet

- **Full transparent machine-wide capture through `pf rdr`.** The pure parser core exists in
  `src/redirect.js` and is tested: it extracts TLS SNI from ClientHello bytes and parses `pfctl`
  state for original destinations. The resident helper, transparent listener, dead-man switch,
  and pass-rule delegation are not shipped as a working machine-wide interception plane yet.
- **Guaranteed governance of every process on the Mac.** Today, proxy-unaware machine apps can
  still bypass the system-proxy tier. The watcher may observe them after the fact, but it does not
  intercept them.

---

## Quick Demo

**Prerequisites:** Node 18+. Agent.G has zero npm dependencies.

```bash
git clone https://github.com/DevStrategist/AgentG.git agent-g
cd agent-g

npm run setup        # prepares a clean board + starts the proxy and dashboard
npm run demo:tests   # runs the narrated agent tests
npm run stop         # stops everything when you are done
```

Open **http://localhost:3000** alongside the terminal. `npm run demo:tests` walks through trusted,
risky, blocked, and unguarded calls. It pauses once for a dashboard approval unless you run:

```bash
AUTO=1 npm run demo:tests
```

---

## Governance Model

For every proxied connection, Agent.G first asks which guard covers the destination host.

| Case | Result |
|---|---|
| No guard, default `balanced` profile | Pass and audit as `unknown_host_logged`. |
| No guard, `strict` profile | Block. |
| No guard, explicit `--unknown-host hold` | Hold for human approval. |
| Guarded -> Allow | Pass. |
| Guarded -> Deny | Refuse. |
| Guarded -> Ask Human | Hold for dashboard/Slack approval. |
| Guarded -> Ask Valiron | Trusted agents pass; risky/unknown agents ask a human; untrusted agents block. |

Valiron trust is fail-closed: if a guarded Valiron decision cannot be made, Agent.G asks a human
instead of silently allowing the call.

```bash
keyring policy show
keyring policy set --profile strict
keyring policy set --profile balanced --unknown-host hold
keyring policy reset
```

---

## Running An Agent

```bash
keyring guard add gh                              # guard GitHub destinations
keyring agent add 25459 --name deploy-bot         # register an agent identity
keyring run --agent 25459 -- <your agent command> # claude, node bot.js, python agent.py, etc.
```

Without the macOS helper, `keyring run` uses proxy environment variables. With the helper installed,
it can run through the stricter jail path:

```bash
sudo keyring install
keyring jail verify
keyring run --agent 25459 -- <your agent command>
```

When the strict jail is active, a subprocess spawned by the agent is still inside the jail user and
cannot bypass Agent.G by ignoring proxy environment variables.

---

## Machine Coverage

Machine coverage has three rungs. They are intentionally different.

| Rung | Command | Captures | Can Govern? | Limits |
|---|---|---|---|---|
| Socket watcher | `keyring machine watch` | Best-effort outbound sockets with pid/process attribution | No | IPs, not hostnames; short flows can slip between polls. |
| System proxy | `keyring machine proxy on` | macOS apps/CLIs that honor system proxy settings | Yes, in `machine governing` for guarded hosts | Rogue/proxy-unaware processes and some VPN paths bypass it. |
| Transparent `pf` redirect | Not shipped | Intended future capture for proxy-unaware TCP 80/443 | Intended | Parser core is tested; resident helper/listener/dead-man switch still pending. |

Typical pragmatic setup:

```bash
keyring serve
keyring proxy

keyring machine observing
keyring machine watch --interval 2

# macOS only: cooperative apps now route through the proxy
keyring machine proxy on
keyring machine governing

# Recovery from any bad system-proxy state
keyring machine proxy off
keyring machine off
```

In `learning` and `observing`, machine flows are observe-only. In `governing`, app flows that hit a
guard can be denied or held. Unguarded app flows still pass and log by default. System/background
traffic is treated as evidence, not as a Valiron-rated agent.

---

## Payload Inspection

By default, Agent.G gates by destination host and does not decrypt TLS. Payload inspection is opt-in
per CLI:

```bash
keyring guard inspect <cli> <off|strict|lenient>
```

| Mode | Behavior |
|---|---|
| `off` | Default. Host-level gating only. |
| `strict` | Terminate TLS for inspected hosts. If the request cannot be inspected, fail closed. |
| `lenient` | Attempt inspection, with a planned fallback distinction for uninspectable traffic. |

Inspection uses a local CA generated by `sudo keyring install`. The CA private key stays on the
machine at `/var/lib/keyring/ca/keyring-ca.key` with mode `0600`.

Built-in extractors currently cover AWS and Stripe; everything else falls back to generic HTTP
method classification.

---

## Optional Config

The demo and local workflow need no keys. For production use, copy `.env.example` to `.env`.

Slack approvals are optional. Without Slack, approvals happen in the dashboard or CLI:

```bash
keyring pending
keyring approve --id <approval-id>
keyring deny --id <approval-id>
```

To enable Slack approvals, copy `.env.example` to `.env` and set:

- `SLACK_BOT_TOKEN`
- `SLACK_SIGNING_SECRET`
- `SLACK_APPROVAL_CHANNEL`
- `KEYRING_DASHBOARD_URL` for clickable Slack Allow/Deny links

Valiron basic trust lookups are public reads. Set `VALIRON_OPERATOR_KEY` only for Pro/operator
features such as sandbox re-grading.

`.env` is gitignored.

---

## Commands

```text
setup:
  install                               install the macOS strict helper (requires sudo)
  uninstall                             remove helper, pf anchor, and helper users
  jail status | jail verify             inspect strict-mode readiness
  jail up | jail down                   enable/disable pf jail rules

guarded CLIs:
  guard add <cli>
  guard list
  guard set <cli> --mode allow|ask-valiron|ask-human|deny
  guard remove <cli>
  guard inspect <cli> <off|strict|lenient>
  access show --cli <cli>
  access set --cli <cli> [--proxy <m>] [--direct blocked|unblocked]
  gate add <cli> [--path <bin>]
  gate install <cli>
  gate uninstall <cli>

machine:
  machine status | machine off
  machine learning|observing|governing
  machine watch [--interval 2]
  machine proxy on|off
  machine observe --host <host>

agents:
  agent add <id> [--name <name>]
  agent list | agent remove <id>
  run [--agent <id>] -- <cmd>

trust policy:
  trust <agentId>
  policy show | set --profile <balanced|strict|permissive> | reset
  policy set --unknown-host <log|hold|block>

runtime:
  proxy [--task <id>] [--port 8080]
  proxy start|stop|status
  serve [--port 3000]

approvals + audit:
  pending | approve --id <id> | deny --id <id>
  reset-approvals [--host <host>]
  log [--task <id>]
  traffic [--agent <id>] [--new]

slack:
  slack status | slack test
```

Run `node bin/keyring` with no args for the full help.

---

## Layout

```text
bin/keyring             CLI entrypoint
bin/keyring-helper      macOS helper script for jail, proxy, pf, and system integration
src/cli.js              command parser and local orchestration
src/proxy.js            CONNECT proxy and governance point
src/machine-watch.js    socket watcher for observe-only machine capture
src/redirect.js         pure transparent-redirect parsers (SNI + pf state), not a full listener
src/mitm.js             optional TLS inspection path
src/core.js             local state: guards, agents, machine flows, audit, sources
src/policy.js           Valiron and unknown-host policy profiles
src/trust.js            trust orchestrator
src/server.js           dashboard + approval API
public/dashboard.html   Agent.G dashboard
docs/                   design notes and machine-egress scopes
demo/                   demo setup, teardown, and narrated tests
test/                   zero-dependency test suite
```

---

## Known Limits

- The system-proxy tier is cooperative. Apps that ignore macOS proxy settings, low-level network
  clients, and some full-tunnel VPN paths can bypass it.
- The watcher is observe-only and best-effort. It is useful for attribution and spawned-agent
  discovery, not enforcement.
- Full transparent machine-wide `pf` interception is still pending the resident helper/listener
  work and a throughput/dead-man-switch spike.
- Clickable Slack approvals require a dashboard URL reachable by Slack. Without that, dashboard
  and CLI approvals still work.

## License

Agent.G is licensed under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0).

Personal and other noncommercial use is permitted under that license. Commercial or company use
requires a separate commercial license from the licensor. This is source-available software, not an
OSI open source license.
