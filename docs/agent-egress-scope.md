# Scope: Agent Egress Observability — "everything your agent emits"

**Thesis.** Today KEYRING only governs what the operator already thought to guard; unguarded
traffic passes through silently (`proxy.js:91`). This feature inverts onboarding: route everything
the agent emits through KEYRING, *observe* it all at the host level, and let the operator
pick-and-choose what to govern — turning the product from a gate you configure into a map you
explore.

---

## 1. Ground truth (what exists today)

| Fact | Where | Implication |
|---|---|---|
| Unguarded CONNECT → silent `tunnel()`, zero logging | `proxy.js:91` | The insertion point. One function sees 100% of proxied traffic. |
| Traffic already attributed to agent + task | `inferAgent()` `proxy.js:44`, task binding | Per-agent egress maps need no new plumbing. |
| Host→CLI mapping is a **static catalog** of 13 CLIs | `DEFAULT_ALLOW_HOSTS` `core.js:49` | "Govern this host" for arbitrary hosts requires a user-defined host map (today you literally cannot guard an unknown host). |
| Dashboard "Detected, not yet guarded" = catalog minus guarded | `server.js:253` | It's not detection. Phase 2 makes it real (evidence from observed traffic). |
| State = one JSON file, lock + full rewrite per update; audit capped at 500 | `store.js`, `core.js:370` | Cannot write per-connection rows. Observations must be in-memory rollups, flushed debounced. |
| Proxy only sees processes honoring `HTTPS_PROXY` (`keyring run`) or jail-shimmed CLIs | `proxy-env.js`, `jail/` | Coverage is the process tree of `keyring run`. Raw-socket / proxy-ignoring escapes until Phase 4. |
| Plain-HTTP requests to the proxy get 405 | `proxy.js:80` | Port-80 traffic is invisible. Phase 4 (or accept: agents speak HTTPS). |

**Design principles (non-negotiable):**

1. **Host-level metadata only for unguarded traffic.** No TLS decode outside the existing
   opt-in inspection tiers. The pitch stays "your credentials never leave your machine."
2. **Observation never changes traffic behavior.** Phase 1 is read-only; default-allow stays.
3. **Aggregate, don't firehose.** The UX object is a *destination*, not a request.
4. Zero npm dependencies, calm-UI vocabulary, existing polling model.

---

## 2. Phase 1 — Observe (the destinations map)

*Goal: install, run your agent, see everything it talks to. No behavior change.*

### Data model — new state slice `observations`

Keyed by host. In-memory in the proxy process, flushed to the store debounced (≥5 s apart) and
on shutdown; capped at 500 hosts, LRU-evicted by `lastSeen`.

```
observations: {
  "api.example.com": {
    firstSeen, lastSeen,
    connects: 412, bytesUp: 1.2e6, bytesDown: 9.8e6,   // from socket counters on close
    ports: { "443": 410, "8443": 2 },
    agents: { "25459": 380, "_unattributed": 32 },      // honest about attribution gaps
    tasks:  { "default": 412 },
    cli: "gh" | null,                                    // catalog match, if any
    status: "unguarded" | "watching" | "ignored"         // operator triage state (Phase 1: ignore/watch only)
  }
}
```

Plus a global ring buffer `observationSamples` (last 200 connects: ts, host, port, agentId,
taskId) for the per-host drill-in. No bodies, no paths, no headers — connection metadata only.

### Changes

- **`src/proxy.js`** (~40 lines): in the unguarded branch and in `tunnel()`, record
  `{host, port, agentId, taskId}` and wire `socket.bytesRead/bytesWritten` on close into an
  in-memory aggregator. Also record observations for *guarded* traffic (same map, `cli` set) so
  the destinations view is complete, not just the unguarded remainder.
- **`src/core.js`** (~50 lines): `recordObservation(ev)`, `getObservations()`,
  `setObservationStatus(host, status)`; debounced flush helper.
- **`src/server.js`** (~25 lines):
  - `GET /api/traffic` → rollup list (host, counts, agents, firstSeen, lastSeen, cli, status)
  - `GET /api/traffic/:host` → detail + recent samples
  - `POST /api/traffic/:host/status` → `ignore` / `watch`
- **`public/dashboard.html`** (~120 lines): new **Traffic** view in the nav (icon: globe).
  Table: destination · agents · connects · volume · first seen · status · row actions
  *(Ignore / Watch / Govern→Phase 2)*. Summary strip: `N destinations · M new today ·
  K unguarded`. "New today" gets the amber treatment; a first-ever destination triggers the
  aria-live announcer ("New destination: api.foo.com, agent 25464"). Ignored hosts collapse
  under a disclosure.
- **`src/cli.js`** (~20 lines): `keyring traffic [--agent <id>] [--new]` — same rollup in the
  terminal.
- **`test/`**: aggregator unit tests (rollup math, LRU cap, debounce); e2e: run demo, assert
  unguarded host appears in `/api/traffic` with byte counts.

### Acceptance

- `npm run demo:tests` test 5 (unguarded example.com) now *appears* in the Traffic view while
  still passing through unmodified.
- Proxy throughput unchanged within noise (counters only; no extra syscalls per chunk —
  read counters once on `close`).
- State file growth bounded (~100 KB worst case at 500 hosts).

---

## 3. Phase 2 — Act (pick and choose)

*Goal: one click from "I see it" to "it's governed."*

- **Ad-hoc host guarding** — the real engineering item. Extend `core.js` with a state-backed
  `customClis: { name → { hosts: [patterns] } }` merged into `cliForHost()` / `knownClis()` /
  `hostsForCli()`. "Govern" on an uncataloged host creates (or extends) a custom entry —
  suggested name derived from the domain (`api.foo.com` → `foo`). All existing machinery
  (modes, inspection, approval windows, Slack) works unchanged once `cliForHost` resolves.
- **Evidence-based suggestions** — replace the catalog-only suggestions in `/api/clis` with
  observed evidence: "Your agents hit `*.railway.app` 212× since Tuesday — guard `railway`?"
  Catalog match when possible; custom entry otherwise.
- **Block from the table** — "Govern → Deny" is just the custom entry with mode `deny`.
- UI: row action "Govern…" opens an inline scope picker (mode + which host patterns), reusing
  the CLI-card segmented controls. CLI: `keyring guard add <name> --hosts <pattern,…>`.

### Acceptance

- An operator can take any observed host to guarded/ask-human in ≤2 clicks, and the next call
  to it holds in Decisions.

---

## 4. Phase 3 — Detect (the cheap anomaly signal)

*Goal: novelty becomes policy.*

- **Novel-destination rule**: per-policy-profile knob — when an agent contacts a host neither
  guarded nor previously observed *for that agent*: `log` (balanced) / `hold` (strict) /
  `block` (paranoid). Reuses the existing `ask_human` hold path with reason
  `novel_destination`; REASON_TEXT gains one entry. First-contact lookups hit the in-memory
  observations map — no store read on the hot path.
- **Per-agent egress map**: Agents view drill-in — destinations this agent touched, novel-host
  timeline, sourced from `observations.agents` + behavioral ledger.
- Novel-host events also append to `recordBehavior()` so Valiron-style behavioral grading can
  consume them later.

---

## 5. Phase 4 — Harden (close the bypass)

- Extend the macOS pf jail so *all* traffic from `keyring run` processes is redirected to the
  proxy (today only shimmed/gated CLIs are forced) — observation becomes non-bypassable.
- Decide plain-HTTP (port 80) proxying: implement absolute-URI forwarding in the
  `http.createServer` handler, or explicitly document HTTPS-only coverage.
- Surface coverage honestly in the rail: "observing: proxy env" vs "observing: jail-enforced".

---

## 6. Risks & open questions

- **Store contention.** The JSON store is lock + full rewrite; the debounced flush must come
  from the proxy process only. If dashboard `serve` runs separately, it reads observations from
  state — up to 5 s stale. Acceptable for v1? (Alternative: proxy exposes `/observations` on a
  loopback port; more moving parts.)
- **Attribution honesty.** Traffic without agent header/task binding lands in `_unattributed`,
  rendered with the existing "unidentified" amber vocabulary — never silently merged.
- **Privacy posture.** Even host metadata is sensitive (it reveals what tools run). Docs and UI
  must state plainly: connection metadata only, stored locally, capped, never leaves the machine.
- **Naming.** "Traffic" vs "Destinations" vs "Egress map" for the nav item — pick one and align
  CLI verb (`keyring traffic`).
- **Wildcard collapsing.** Group `a.railway.app`, `b.railway.app` under `*.railway.app` in the
  view? Recommended (catalog patterns already exist) but adds rollup-merge logic.

## 7. Estimate

| Phase | Size | Touches |
|---|---|---|
| 1 — Observe | ~250 LoC + tests | proxy, core, server, dashboard, cli |
| 2 — Act | ~150 LoC + tests | core (custom hosts), server, dashboard, cli |
| 3 — Detect | ~120 LoC + tests | policy, proxy, dashboard |
| 4 — Harden | jail work, macOS-specific | jail, bin, docs |

Phase 1 is shippable alone and is the validation gate: if watching the destinations view fill up
during `npm run demo:tests` doesn't feel like magic, stop before Phase 2.
