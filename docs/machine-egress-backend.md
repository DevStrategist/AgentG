# Thought Experiment: Machine-Wide Egress — the backend that UI would need

**Status: thought experiment, not committed scope.** Companion to `machine-egress-ui.md`; same
gates apply (v2 shipped and proven, demand legible via counters, route decision made). This
document answers one question: *if* that UI were built, what backend capability does every
sentence of it silently assume? Written to be the decision artifact for the pf-vs-NE fork and
for whether the price is worth paying at all.

**The architectural thesis up front:** machine-wide governance only scales if KEYRING stops
being a relay and becomes a *decision point*. Today the proxy carries every governed byte.
At machine bandwidth (browser video, Time Machine, `brew upgrade`) a Node relay is the wrong
data plane. The design that survives: **govern the handshake, delegate the stream** — the
proxy sees first contact, decides, then installs a tagged pf pass rule so the flow's remaining
bytes never touch Node; pf counters keep the byte accounting. Decisions stay in `core.js`;
packets stay in the kernel.

---

## 1. Ground truth (what exists today, and what it implies at machine scale)

| Fact | Where | Implication |
|---|---|---|
| Helper is a one-shot verb runner (17 verbs: `jail-up`…`self-uninstall`) | `bin/keyring-helper` | Machine scope needs the helper to grow a *resident* role (watchdog, NAT lookup) — the biggest ethos change in this doc |
| Jail = pf default-deny on one UID; counters polled every 5 s | `write_anchor`, `server.js` jailWatch | The pf plumbing generalizes; the per-UID scoping is exactly what machine-wide removes |
| Observations: in-memory, debounced 5 s flush, capped at 500 hosts / 200 samples | `core.js` `_obs`, `OBS_MAX_*` | Caps sized for agents die at machine scale — needs aggregation, not bigger caps |
| Proxy relays every byte of governed flows | `proxy.js` | Fine for CLI calls; disqualifying for machine bandwidth — hence handshake/stream split |
| Polling dashboard: 7 endpoints × 1.2 s, full payloads | `dashboard.html` `poll()` | Machine-scale payloads make delta/summary endpoints a prerequisite, not a nicety |
| Zero npm dependencies; helper auditable as one file | repo-wide | Both survive under the pf route; the NE route breaks the second by existence |
| Fail-closed precedent is per-agent (`failClosed`, `policy.js`) | `policy.js` | Machine scope inverts it for non-agent provenance — fail-open needs *mechanism*, not policy |

## 2. The five planes

Machine-wide backend capability decomposes into five planes. Each maps to the UI sections that
consume it.

### 2.1 Capture plane (UI: Traffic lanes, rail `Machine` line)

- **pf route:** extend the anchor with machine-scope `rdr` of outbound 80/443 to the proxy's
  transparent listener (v2's listener, re-used), excluding: the proxy's own UID (loop
  prevention), loopback (dashboard circularity excluded by construction — UI §10 asserts this;
  the anchor is where it's proven), and the jail UID (agents keep their dedicated v2 path so
  agent vs machine failure semantics can diverge).
- **Original-destination lookup:** a transparent listener sees a socket, not a CONNECT — the
  real dst lives in pf's NAT state (`DIOCNATLOOK` on `/dev/pf`, root-only). Helper gains
  `nat-lookup <src-ip:port>` — and because one-shot exec per flow is too slow at machine
  volume, this is the first resident-helper duty: a tiny lookup service on a root-owned UNIX
  socket. (†NE route: the OS hands over dst *and* process identity per flow; this entire
  subsection evaporates — that's the toll's purchasing power.)
- **SNI peek** is v2's, unchanged. **QUIC:** blocking UDP 443 machine-wide degrades every
  browser — unacceptable. Phase M1 passes QUIC un-relayed but *observed* (pf counters +
  UDP dst), surfaced honestly as `quic · unobserved` per the UI's honesty rules. QUIC Initial
  decryption for SNI (it's readable, but it's real crypto work) is named as a later
  capability, not assumed.
- **DNS observation** (not governance): a passive port-53 tap gives the name⇄IP table that
  makes IP-only flows legible in Traffic. Read-only, never blocks — the v1 "document the
  leak" posture continues, now with better evidence.

### 2.2 Attribution plane (UI: Apps lanes, Sources view, every qualifier)

- `provenance: agent | app | system` derived server-side: jail UID ⇒ agent; match against a
  **versioned system-noise catalog** (`apsd`, `nsurlsessiond`, `trustd`, … — shipped like the
  CLI preset catalog, updated deliberately) ⇒ system; else app.
- **pf route — socket→process, best-effort:** resident helper resolves src-port → pid →
  `proc_pidpath` at flow-open; cache by (pid, exe path, start-time). Short-lived flows *will*
  be missed — the API must carry `attribution: { name, method: 'socket-lookup', confidence }`
  or `null`, because the UI renders the qualifier and the `unattributed ×N` row from exactly
  this field. **The backend never guesses; absence is a value.**
- **App identity** is the stable key (bundle path + signing identity via one `codesign -dv`
  per new executable, cached), never pid. The `/api/sources` registry hangs off it.
- Valiron never rates apps. `trust: null` for non-agent sources, enforced in `trust.js`, so
  the UI's `—` cell is a contract, not a rendering choice.
- **Recognition identity** (UI §9): the attribution cache graduates into minted, durable
  source ids — `srcId = hash(exe path · signing identity · binary hash · parent-chain shape)`,
  computed once per new executable at first flow (one `codesign -dv` + SHA-256, cached),
  persisted in the store alongside the operator's `name`. The `agentLike` flag is derived
  server-side from the source's aggregate hitting the **model-API catalog**
  (`api.anthropic.com`, `api.openai.com`, … — versioned like the system-noise list). When a
  known path's hash changes, mint a *new* id carrying a `predecessor` hint — the lineage
  suggestion is the UI's to offer and the operator's to confirm; the backend never merges.
- **Adoption** (UI §9): `POST /api/sources/<id>/adopt` mints a real agent identity
  (`identity.js`, unchanged) and asks the helper to wrap the binary — `shim-install`'s
  machinery reused with a wrapper that execs `keyring run --agent <id> -- <original>`. The
  server re-checks the adopted path's hash whenever the source next appears; mismatch or an
  unjailed flow from an adopted path sets `shimLost` (UI renders `shim lost — re-adopt?`).
  Re-shimming only ever happens via a fresh explicit adopt call.

### 2.3 Data plane (UI: Traffic at scale, polling survival)

- **Aggregate, don't enumerate.** Per (host × app × provenance × day): counts, bytes
  (pf counters), first/last seen. Raw per-flow samples only for agent provenance (today's
  behavior) and for held/denied machine flows — the rows an operator will actually open.
  System noise never produces per-flow rows. `OBS_MAX_*` becomes per-provenance budgets with
  top-N eviction (evict quiet system hosts first, agent hosts never).
- **API reshape:** `/api/traffic` answers grouped (`?group=provenance`) with collapsed
  summaries (`Safari · 62 hosts · 1.2 MB`) and paginated drill-down (`?expand=<appId>`),
  plus server-side filter (`?q=`) — the UI's filter input is server-backed or it's a lie at
  this volume. Poll payloads stay flat: summaries by default, detail on demand.
- Store stays JSON-on-disk for *decisions and rules* (write-rare); aggregates flush debounced
  like `_obs` today. If write volume ever forces a database, that's a sign the aggregation is
  wrong, not that a dependency is right.

### 2.4 Policy plane (UI: scope axis, learning mode, fatigue test)

- `decide()` gains a provenance dimension ahead of profile: agents — unchanged full matrix;
  apps — `log` unless an explicit per-app gate exists (†honest only under NE attribution; under
  pf, per-*host* gates only, exactly as the UI caps it); system — `pass+log`, structurally
  ungateable (not a default — *absent code path*, so no config drift can ever hold an OS
  update; UI §11's "indefensible state" is excluded by construction).
- **Learning mode is a server state, not a UI banner:** `machine.mode ∈ off | learning |
  observing | governing`, with `learning` carrying a deadline. During learning the decision
  path for machine provenance is forced to `log`; at expiry the server emits **rule
  suggestions** computed from the learned aggregate (top apps × host-groups), delivered
  through the existing `suggestions` channel (`/api/clis` shape) — the UI batch-suggest
  reuses plumbing that already exists.
- Rules gain `appliesTo: 'agents' | 'agents+apps' | 'machine'` (default `'agents'` — every
  existing rule keeps today's meaning; migration is a no-op field add).

### 2.5 Liveness plane (UI: fail-open copy, dead-proxy test, `keyring machine off`)

The fail-open promise is the hardest engineering in this document, because it must hold when
Node is the thing that died.

- **Dead-man switch, not watchdog politeness:** machine-scope pf rules are installed with the
  resident helper holding them *contingent on a heartbeat* — proxy pings the helper's socket
  every 2 s; on 3 misses the helper flushes the machine anchor (Mac online, ungoverned, amber
  `bypassing — fail-open` in the rail) while leaving the jail anchor untouched (agents fail
  closed, red `halted`). The split failure semantics the UI rail shows are *implemented here*,
  in one place, in root-owned code.
- `keyring machine off` talks to the helper socket directly — no proxy, no dashboard, no
  Node server required. The recovery command works precisely because it doesn't traverse
  anything that can be broken.
- **VPN / captive-portal suspension:** helper (or server) watches route/interface changes
  (`route -n monitor` / `scutil`); on change, machine capture suspends and `/api/machine`
  reports `suspended · VPN detected`. Resume is manual or on revert — never silent
  re-engagement. The UI never claims coverage it doesn't have because the backend refuses to.

## 3. Holds at machine scale

Reuses v2's hold machinery (`/api/pending`, `expiresAt`, client-driven expiry) with three
hardenings: a concurrent-held-socket cap (beyond it, new first-contacts resolve `log` with an
audit note — never silently dropped); per-(app × host × session) roll-up *at write time* (the
UI's `Safari · 38 new destinations` is one pending entry with `rolledCount`, not 38); and the
`approved_late`/409 race contract from v2 §8 unchanged.

## 4. API contract (delta the UI consumes)

```
GET  /api/machine        { mode, learning: { until }, suspended: { reason } | null,
                           route: 'pf'|'ne', attributionMethod }
POST /api/machine        { mode: 'off'|'learning'|'observing'|'governing' }   // 409 helper too old
GET  /api/sources        [ { srcId, name?, signed, attributionMethod, agentLike,
                             ledger: { hosts, bytes, guardedTouches, firstSeen },
                             adopted: { agentId, shimLost } | null, predecessor? } ]
POST /api/sources/<id>        { name }                                    // operator naming
POST /api/sources/<id>/adopt  → { agentId }   // 409: helper too old / path gone / unsigned changed
GET  /api/traffic        ?group=provenance &expand=<appId> &q= &page=    // summaries by default
audit/pending entries +  provenance, app: { id, name, attribution } | null
GET  /api/proxy/health + heartbeat: { helperResident, lastBeat }         // rail derives bypassing/halted
```

Everything else (`/api/approve|deny`, grants, policy, jail) is consumed unchanged — the same
"holds are rule-agnostic in shape" dividend that paid out in the unknown-host scope.

## 5. The helper question (named, not dodged)

Today's helper is a one-shot, single-file, auditable verb runner — that's a security *feature*.
This scope makes it resident root code with a socket API (NAT lookup, heartbeat dead-man,
route monitor). That is the real cost of the pf route, and it must be paid in the helper's
own currency: still one file, still zero deps, socket accepts a fixed verb set from the
keyring UID only, every verb idempotent, and the resident process can always be killed with
the anchors flushing themselves (dying *is* the fail-open path). Adoption adds exactly one
verb — `adopt <path> <agentId>`, a `shim-install` variant — and inherits its discipline:
root writes to a binary path happen only on an explicit verb, never from resident-loop logic. If that contract can't be
kept readable in one sitting, the pf route loses its main advantage over NE and the toll
comparison should be re-run.

## 6. Risks & open questions

- **Throughput honesty.** Even handshake-only capture relays held flows and first contacts;
  a busy first hour pushes real traffic through Node. The "Netflix test" (UI's dead-proxy test
  sibling): a 4K stream through a fresh machine-scope enable must not stutter once its host is
  allowed. If pf pass-rule delegation can't be made to work per-flow, this whole scope's data
  plane needs rethinking — that experiment is the *first* spike, before any API work.
- **Attribution race windows** (pf): pid reuse, exec-after-connect, short flows. Mitigation is
  the confidence field and the UI qualifier — but if real-world miss rates exceed ~10–20%, the
  Apps experience is mush and the NE toll becomes the honest recommendation.
- **Fingerprint evasion & shim fragility:** a recompiled or renamed binary mints a fresh
  source id — by design (never guess), but it means recognition only binds the careless;
  adversarial containment remains blocking's job. Package managers overwrite shims
  (`brew upgrade`); detection is hash-mismatch + unjailed-flow (`shimLost`), recovery is an
  explicit re-adopt, never a silent root re-write. Exec-level truth (full argv, guaranteed
  parentage) is Endpoint-Security-territory — same signed-extension toll as NE, evaluate
  them together.
- **pf rdr + user-space VPNs** (utun): redirect ordering vs VPN tunnels is genuinely fiddly;
  suspension (§2.5) is the v1 answer, coexistence is unscoped.
- **System-noise catalog drift:** macOS updates add daemons; an unknown Apple daemon lands in
  `apps` (amber-ish) rather than `system` (quiet). Wrong-but-loud beats wrong-but-silent;
  catalog updates ride releases.
- **Privacy posture:** machine observation sees the operator's *personal* traffic, not just
  agents'. Aggregation-not-enumeration (§2.3) is also the privacy answer (no per-flow browsing
  log by default), and it should be stated in README-level copy if this ever ships.

## 7. Sequencing & sizing (order-of-magnitude)

| Phase | Contents | Size (LoC, sans tests) | Gate to next |
|---|---|---|---|
| **M-spike** | pf pass-rule delegation experiment + NAT-lookup latency | throwaway | Netflix test passes; lookup < 1 ms |
| **M1 — observe** | machine anchor, resident helper (lookup+dead-man), attribution cache + recognition ids + `agentLike`, aggregation, `/api/machine`+`/api/sources`+traffic reshape, learning mode | helper ~300 · proxy ~200 · core/store ~310 · server ~170 | dead-proxy test; fatigue test trivially passes (nothing held) |
| **M2 — govern** | per-host machine gates, holds w/ roll-ups + caps, suggestions at learning expiry, adoption (helper `adopt` verb + identity mint + `shimLost`), VPN suspension | ~430 | fatigue test under governance; attribution miss-rate measured |
| **M3 — the toll** | NE provider (separate signed component), exact attribution, per-app gates | out of Node, unsized here | only if M2's miss-rate or per-app demand forces it |

Total pf-route backend: **~1,750 LoC + tests** — roughly 3× the ~550 dashboard estimate, which
matches the UI doc's "backend is the real bill" guess. M1 alone delivers the observe-only
product the UI doc says should ship first (recognition rides along — it's observation that
remembers); M2 is separable and carries adoption; M3 is a different product decision wearing
an engineering hat.

## 8. The verdict the experiment suggests

The backend decomposes cleanly and almost everything reuses shipped plumbing (holds, grants,
suggestions, anchors, counters) — the two genuinely new inventions are the **resident helper
with a dead-man switch** (fail-open as mechanism) and **handshake/stream splitting** (pf as
data plane). Both are pf-route-only costs; both evaporate under NE — but NE evaporates the
clone-and-run ethos in exchange. Run the M-spike before believing any of this: if pf pass-rule
delegation works, machine-wide observe (M1) is a modest, honest product; if it doesn't, the
relay-everything fallback makes KEYRING the machine's bottleneck, and this thought experiment's
answer becomes "not with this architecture."
