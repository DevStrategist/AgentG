# UI Spec: Transparent Redirect (Jail v2) — governing the proxy-unaware

Companion to `govern-all-egress-scope.md` §5 Phase D, v2 ("pf `rdr` transparent redirect to the
proxy + SNI peek for CONNECT-less TLS"). Cohesion contract of `govern-all-egress-ui.md` carries
over verbatim: no new colors, no modals, no new component classes; every async change is a toast
+ announcer sentence; focus survives re-render via `data-fk`.

**The premise inverts v1's story.** v1 made bypass *loud* (refused + red `bypass attempt`); v2
makes the same traffic *governed*. The UI's job flips from celebrating refusals to narrating
flows that arrive with strictly less evidence — no CLI, no agent identity, no payload, just an
SNI hostname pulled off a socket. Less evidence is not a degraded card; it is the design.
Honest-fallback grammar (first-contact holds, "by host" classification) already exists for this.

## 0. The gate, made legible

The scope doc gates v2 on "v1 failure-mode UX proves too hostile". That decision should be
readable in v1's own UI before any v2 code lands: the Policy coverage panel gains one quiet
counter line — `direct attempts refused · 12 this week` (sourced from existing
`jail_direct_attempt` decisions). When operators see that number stay hot, v2 is justified;
when it sits at zero, this whole spec stays shelved. (~6 LoC, shippable today, intentionally
listed here and not in v1's spec — it exists to arbitrate *this* scope.)

## 1. What v2 changes for the UI (ground truth)

| New fact | Source | UI consequence |
|---|---|---|
| `origin: 'proxy' \| 'redirect'` on every audit/pending entry | transparent listener in `proxy.js` | Cards, rows, and stepper must say how a flow was captured |
| Evidence shrinks to SNI host + dst ip:port | SNI peek (no CONNECT, no headers) | No method/path/body/CLI props — existing conditional prop rows degrade for free |
| Attribution shrinks to "inside the jail" | no `x-keyring-cli`, no proxy env | `unidentified agent` amber tag is now the *normal* case for redirect flows |
| Holds keep a client socket open mid-handshake | held ClientHello, unforwarded | Expiry is client-driven (~30–75 s) — countdown becomes load-bearing, not decoration |
| New refusal classes: no-SNI TLS, QUIC/UDP 443 | transparent listener / pf | New `REASON_TEXT` entries + roll-up treatment (bursts, not items) |
| rdr on + proxy down = jail has **no network at all** | pf rdr to a dead port | The one state the UI must scream about |
| Helper gains `jail-rdr on\|off`; `jail-status` reports `rdr:{supported,on}` | `bin/keyring-helper` | "Helper too old" upgrade state (`sudo keyring install`) |

`jail_direct_attempt` survives but narrows to what rdr cannot capture (raw UDP, exotic
protocols). The red treatment stays; it just becomes rare — which is the point.

## 2. Decisions — the redirected hold

A variant of the focal card, in first-contact's honest-fallback grammar:

- **Intent line:** `A jailed process wants to reach api.foo.com.` Name exactly what is known:
  not which agent, not which CLI, host in mono. (Reuses the `intentParts` fallback path —
  same shape as today's `jail_direct_attempt` phrasing.)
- **Tags:** `redirected` (plain tag, title: "captured at the socket — this process never spoke
  to the proxy; host known from the TLS hello") + the usual `first contact` / `no rule` when
  unknown, `unidentified agent` (amber, stays). Risk is never `destructive` for redirect flows —
  there is no payload to judge, so the two-press approve arm never triggers; gate by host only.
- **Props:** `Origin — transparent redirect · SNI` row added; `Destination — api.foo.com`
  unchanged; `Request` row simply absent (already conditional). Never render placeholders for
  evidence we structurally cannot have.
- **Stepper:** `Redirect — pf rdr (done) → Identify — SNI only (skip-style) → Match/Posture —
  <as Phase B/C> → Decision`. The skip-style second node is the story, same as first-contact's
  dashed `Match — no rule`.
- **Countdown:** the focal-top `data-exp` span exists; for redirect holds it reads
  `client waiting · 38s`, turns amber under 15 s, and the announcer fires once at 15 s
  ("Hold expiring in 15 seconds"). At zero the card flips itself to resolved (`hold_expired`)
  and Approve disables — never let an operator "approve" a socket that already died.
- **New `REASON_TEXT`:** `hold_expired` "held too long — the client gave up waiting" ·
  `no_sni_refused` "TLS without SNI — no hostname to judge" · `quic_blocked` "QUIC refused —
  retried over TCP where KEYRING can see it" · `rdr_halted` "redirect is on but the proxy is
  down — nothing inside the jail can reach the network".
- **No-SNI refusals:** the props row shows what *is* known — `Destination — 203.0.113.7:443`.
  The grant menu offers the exact IP literal only (`Allow 203.0.113.7 for 10 minutes`); never
  synthesize a wildcard from an IP (`parentPattern` already returns null for IPs — keep it so).

## 3. Traffic — origin honesty

- Host rows' meta line gains the capture mix where it isn't pure proxy:
  `212 via proxy · 14 redirected` (mono counts, same `gmeta` grammar). Rows seen *only* via
  redirect get a quiet `redirected` chip — these are exactly the destinations the env-var proxy
  was blind to, i.e. v2's reason to exist, so the table must make them findable at a glance.
- The empty-state teaching line is posture-aware: with rdr on, drop "agents launched outside
  `keyring run` bypass it" for jail traffic and say so: "Inside the jail, every TCP destination
  appears here — proxy-aware or not."

## 4. Guards — inspection honesty at the seam

Payload inspection (`Strict`/`Lenient`) assumes a client that *asked* for a proxy and trusts
the KEYRING CA. A redirected client did neither — MITM-ing it mostly produces handshake
failures at the client.

- v2.0 rule: **redirect-origin flows are always judged at host level**, regardless of the
  rule's inspection seg. The seg's title text says so: "payload decode applies to proxy-aware
  calls; redirected calls are judged by host (SNI)". The stepper's `Identify — SNI only` node
  keeps the per-decision story consistent.
- If the backend ever attempts opportunistic MITM on redirect flows, the guard card must show
  the evidence line `3 TLS failures from redirected clients — they may not trust the KEYRING CA`
  (quiet, `gmeta` style). Until then, don't build it — listed here so the seam is named.

## 5. Policy — the coverage panel grows the controls

The coverage panel (introduced in `govern-all-egress-ui.md` §5 as the rail's click-through
destination) is where rdr lives. The rail stays display-only.

- **`Transparent redirect` row,** segmented `On | Off`, posting `POST /api/jail/rdr`. Three
  non-toggle states render as text instead of the seg: `helper too old — run sudo keyring
  install` (amber, command in mono — an empty state that teaches), `unsupported on this OS`
  (plain; jail is macOS-only and the UI says so honestly), and `jail off — enable the jail
  first` (the rdr toggle never appears ahead of its prerequisite).
- **`DNS` line,** display-only this round: `system resolver only — destination names leak`
  (amber dot). The scope doc calls DNS an open question; the UI's job is to not pretend it's
  solved.
- One sentence of copy anchors the mental model: *"Redirect changes what is seen, never what
  is allowed — posture and guards decide as always."* Profile cards are untouched.

## 6. Rail — the ladder gets a top rung and a red rung

Egress line states, strongest first:

| State | Dot | Copy | Condition |
|---|---|---|---|
| transparent | green | `Egress · transparent` | rdr on, proxy listening |
| jail-enforced | green | `Egress · jail-enforced` | v1 default-deny, rdr off |
| proxy env only | amber | `Egress · proxy env only` | jail open |
| **halted** | red | `Egress · HALTED` | **rdr on, proxy not listening** |
| offline | red | `Egress · offline` | proxy down, rdr off |

`halted` is the state v2 invents and the one unforgivable silence: pf is redirecting every jail
socket to a dead port, so agents have *no network at all*. It must be unmissable within one
poll (debounce by a single missed poll to survive `npm run setup` ordering, then commit):
rail goes red, **and** the Decisions empty-slot variant replaces "You're all clear" with
"Egress is halted — redirect is on but the proxy is down. Nothing inside the jail can reach
the network. `keyring serve`" (mono command; same pattern as the strict-wall variant that
already exists). Announcer: "Egress halted: proxy down while redirect is active."

## 7. Agents — explicitly nothing

Redirected flows are unattributed and the Agents view already renders `unidentified ×N`
honestly. **Do not infer attribution** when exactly one `keyring run` session is active — the
attribution-honesty principle outranks the convenience. Helper-assisted pid→session attribution
is the v2.1 seam; the `unidentified` cell is where it will open.

## 8. States nobody designed for

- **QUIC-heavy agent:** every UDP-443 refusal as its own decision would bury the stream. Roll
  up per host per session, exactly like `jail_direct_attempt` packet counters today:
  one row, `QUIC refused ×41 — forced to TCP`, count updating in place.
- **Approve/expire race:** operator clicks Approve in the same poll the socket dies → toast
  `Could not approve — the client had already given up` (`err`), card resolves `hold_expired`.
  The backend answer (409) decides; the UI never pretends the approval landed.
- **Burst of redirected first-contacts** (proxy-unaware agent, fresh jail): same mitigation as
  Phase C's burst line — ">3 holds waiting — consider a guard for *.foo.com" — no new
  component; verify it triggers on redirect holds too.
- **Migration morning:** rdr defaults *off*. An operator who upgrades and never opens Policy
  sees zero change. That is the acceptance test for the rollout, same as the rules migration.

## 9. Contract with the backend (the fields this UI consumes)

```
audit/pending entries +  origin: 'proxy'|'redirect'     // every entry; UI branches card/row/stepper
                         sni: 'api.foo.com'             // redirect flows; feeds host matching + display
                         dst: '203.0.113.7:443'         // always known for redirect; shown when no SNI
                         rolledCount: 41                 // QUIC/no-SNI roll-ups
                         reason: hold_expired | no_sni_refused | quic_blocked | rdr_halted
GET  /api/jail        +  rdr: { supported, on, helperVersion }
POST /api/jail/rdr       { on: true|false }              // 409 when helper too old / jail off
GET  /api/proxy/health   unchanged — `halted` is derived client-side: jail.rdr.on && !listening
```

Holds for redirect flows reuse `/api/pending` + `/api/approve|deny` unchanged; `expiresAt`
already exists and already feeds `data-exp`.

## 10. Acceptance (the cohesion bar)

1. Cohesion bar of `govern-all-egress-ui.md` §8 carries over verbatim — zero new colors,
   modals, or component vocabularies (CSS diff adds variants only).
2. A first-time viewer can narrate a redirected hold without instruction: what is known (host
   via SNI, origin inside the jail), what is not (agent, payload), and why approve is gated by
   host alone.
3. `halted` is visible in the rail *and* explained with a recovery command in Decisions within
   one poll of derivability — and never flashes during normal startup ordering.
4. A hold that expires resolves itself truthfully: countdown announced at 15 s, Approve
   disabled at zero, resolved reason `hold_expired`, no approvable corpses.
5. `test/dashboard-a11y.test.js` extends to: countdown announcements, the halted announcement,
   the rdr toggle (and its three text states), and all four new reason strings.

## 11. Estimate

| Piece | LoC (dashboard) |
|---|---|
| §0 gate counter (ships with v1) | ~6 |
| Decisions redirect variant: intent, tags, props, stepper, countdown, reasons | ~90 |
| Traffic origin mix + chip + copy | ~30 |
| Guards inspection title + (deferred) CA-failure evidence line | ~15 |
| Policy coverage rows + rdr toggle + states | ~45 |
| Rail ladder + halted + Decisions halted variant | ~35 |
| Roll-ups (QUIC / no-SNI) | ~40 |
| **Total** | **~260** |

Single file, zero dependencies, polling unchanged. Backend transparent-mode parsing
(`proxy.js`) and helper verbs are the hard part and are scoped in `govern-all-egress-scope.md`
Phase D v2 — this spec is gated on that work and on §0's counter proving v1's refusal UX is
actually hurting real agents.
