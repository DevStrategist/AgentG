# Thought Experiment: Machine-Wide Egress — the UI if KEYRING governed everything

**Status: thought experiment, not committed scope.** This document exists to make a future
decision cheap, not to schedule work. It assumes `govern-all-egress` (shipped) and
`transparent-redirect-ui.md` (v2, itself gated) as prior art. Nothing here should be built
until §1's gates trip.

**The premise is an identity fork.** Everything KEYRING governs today is traffic *you launched
through it*. Machine-wide governance inverts that: every connection from the Mac — browsers,
OS daemons, updaters, other people's software — flows through KEYRING. The product stops being
an agent cockpit and becomes the machine's egress authority (Little Snitch territory). The UI
question is whether the existing five-view, calm-by-default vocabulary survives that inversion
without becoming a firewall console. Thesis: it survives **only if agents stay the protagonist**
— the machine's traffic is scenery, never the story, unless the operator promotes it.

---

## 1. Gates (what would have to be true)

1. **v2 shipped and proved out** — transparent redirect inside the jail is the dress rehearsal:
   SNI-only evidence, holds with client timeouts, roll-ups. Machine-wide reuses every one of
   those UI patterns at 100× volume. If v2's grammar feels strained in the jail, it collapses
   machine-wide.
2. **Demand is legible in the product** — same trick as v2's §0 gate counter: Traffic's
   empty-state line ("agents launched outside `keyring run` bypass it") gains a quiet
   `learn more` seam only if users actually ask for machine coverage. Anecdote isn't a gate;
   a counter is. Proposed: count of distinct *unjailed* agents observed contacting guarded
   hosts (detectable today via guarded-CLI shims running outside `keyring run`).
3. **A route decision** — §2's table. The UI inherits its honesty ceiling from this choice.

## 2. The route decision sets the UI's ceiling

| | pf machine-wide | Network Extension |
|---|---|---|
| Process attribution | Best-effort: poll pf state / socket→pid lookup; can miss short-lived flows | Exact, OS-provided per flow |
| UI consequence | Every process name renders with an `attributed by socket lookup` qualifier; short flows render `unattributed` | Names render unqualified; "unattributed" disappears as a category |
| Consent surface | `sudo` + our own two-step toggle | System Settings approval dialog (Apple's UI, not ours) + our toggle |
| Kill switch | `keyring machine off` (CLI, documented in-UI) | Same, plus OS-level extension disable |
| Ethos cost | None (zero-dep, clone-and-run) | Signed, notarized system extension — a different product |

The attribution row is the one that matters: **the entire Apps experience is downstream of
whether a process name can be trusted.** Under pf, machine governance should cap at
*observe + per-host rules* (host is provable; process is a hint). Under NE, per-app rules
become honest. This spec marks NE-only affordances with †.

## 3. Provenance is the new first-class dimension

Every flow gets `provenance: agent | app | system`. Agents = jail traffic (v1/v2, unchanged).
Apps = attributed non-jail processes. System = Apple daemons (`apsd`, `nsurlsessiond`,
`trustd`, …; a shipped denylist-of-noise, versioned like the CLI catalog). Every view re-reads
through this lens — no new views, no new colors. Provenance is a *fact* (plain tag), never an
alarm.

Within `app`, attribution quality forms a ladder the UI renders but never inflates:
`unattributed` → `recognized` (stable fingerprint id, §9) → `named` (operator label on a
recognized source) → `adopted` (graduates out of `app` into `agent` at next launch, §9).
Each rung is earned by evidence, never inferred.

## 4. Decisions — the focal slot has an owner

**Rule zero: only agent holds take the focal slot.** A held deploy must never queue behind
Safari. This is the single most important sentence in this document.

- App/system holds exist only where the operator explicitly set a gate (§6); they render in
  the recent stream with a `app · Safari` / `system` provenance tag and surface via the
  pending count, not the focal card. When no agent hold waits, the freshest app hold may
  occupy the focal slot (existing recent-resolution behavior — free).
- A held *browser* flow has a human staring at a spinner. The hold card gains one line of
  empathy + a deadline: `someone is waiting on this · 24s` — same `data-exp` machinery as v2.
- Volume: machine-wide first contacts roll up per process per session (`Safari · 38 new
  destinations`) with inline expand — reusing the v2 QUIC roll-up pattern, not new components.
- Intent grammar extends honestly: `Safari wants to reach api.foo.com.` (app), `The system
  wants to reach time.apple.com.` (system). Verb stays "reach" — we decode nothing here
  (§7: pinning makes machine-wide inspection a non-feature).

## 5. Traffic — lanes, or drowning

Today's flat host table dies at machine scale (hundreds of hosts before lunch). It becomes
three collapsible provenance groups, agent-first:

- **Agents** — exactly today's table, always expanded. The protagonist keeps the stage.
- **Apps** — grouped by process†(under pf: by host with process hints), collapsed by default,
  one summary row each: `Safari · 62 hosts · 1.2 MB · watching`. Expand for the host table.
- **System** — one quiet row, period: `macOS services · 41 hosts · watching`. Expanding it is
  the only way to see Apple's chatter. It never tags `new`, never alarms. Amber in this group
  is reserved for one case: a *guarded* host contacted by a non-agent process (your Railway
  token's host, touched by something that isn't your agent — that's a real story).
- Search/filter (already overdue at agent scale) becomes a hard prerequisite: one inline
  filter input, no new component class — it's a `seg` + text input above the table.
- The summary strip becomes provenance-aware: `3 agents · 12 apps · system quiet`.

## 6. Policy — posture grows a scope axis

The single biggest conceptual change, expressed in the existing table grammar:

- **Route→action table gains a provenance dimension.** Defaults that make the product
  survivable: agents keep today's full posture matrix; apps default `log` (observe, never
  hold); system defaults `pass + log`, not gateable under pf (†NE: per-app gates unlock).
  Holding app traffic is opt-in per app, never a profile default — approval fatigue at
  machine scale isn't a UX wrinkle, it's product death.
- **Profile cards** each grow one machine sentence: balanced — "The machine is observed;
  only agents are held." strict — "Apps you've gated are held; system passes and is logged."
  permissive — "Everything passes and is logged."
- **Coverage panel gains the Machine row** — the consent moment, and it uses the
  press-again-to-confirm pattern (today reserved for destructive approves; turning the
  machine's network into governed territory *is* destructive-grade). Disclosure sentence,
  verbatim: *"Every connection from this Mac will pass through KEYRING. Agent traffic fails
  closed. Everything else fails open — if KEYRING dies, your Mac stays online."* That
  fail-open/fail-closed split is non-negotiable UI copy because it's the safety contract.
- **Learning mode is mandatory, not a maybe** (the v1 scope's deferred idea, now structural):
  first 30 minutes after enabling, machine scope is observe-only while Traffic populates;
  a single `bg-sink` banner counts down and then suggests batch rules from what it saw
  ("Safari talked to 62 hosts — allow browsers?"). No holds fire during learning. Ever.

## 7. Guards — scope qualifier, inspection honesty

- Rules gain a quiet scope line: `applies to · agents` (default, today's behavior) /
  `agents + apps`† / `machine`. Rendered as one more `gmeta` line on the card; segmented
  control only on expand. A guard that fires on non-agent traffic shows it:
  `last matched · Safari · 2 min ago`.
- **Inspection machine-wide is a non-feature and the UI says so.** Cert pinning means MITM of
  apps/system mostly produces breakage, not evidence. The inspection seg renders disabled
  with title "payload decode is for proxy-aware agent traffic — machine flows are judged by
  host" for any rule scoped beyond agents. (Same honesty seam as v2 §4; the answer hardens
  from "deferred" to "no".)

## 8. Agents — becomes Sources, carefully

Nav item stays `Agents` until the day apps earn governance (†); then it renames `Sources` with
two sections — Agents (identity, trust, Valiron: unchanged) and Apps (process name, signing
identity†, destinations, data volume). Under pf-route, Apps rows carry the
`attributed by socket lookup` qualifier and unattributed short-lived flows aggregate into one
honest `unattributed ×N` row — the v1 attribution-honesty principle, surviving its hardest
test. Valiron ratings never apply to apps; the trust column renders `—`, not a fake grade.

## 9. Recognition & adoption — identity for the uninvited

Machine scope sees a rogue agent as an anonymous app flow. This section gives it identity in
two rungs of strictly increasing evidence — and it is the strongest product argument for
machine scope existing at all: the machine layer notices agents you forgot to govern and
walks them into the jail.

- **Recognized sources.** The backend mints a stable fingerprint id (`src_a1b2`: executable
  path + signing identity + binary hash + parent chain) so the same process is the same row
  tomorrow. The row gains an inline-editable name (the custom-guard host-line pattern,
  `data-fk` preserved) and fingerprint facts in `gmeta` grammar — an `unsigned` qualifier
  renders as a plain tag (it's a fact lowering confidence, not an alarm).
- **The agent tell.** A recognized source whose ledger includes a model-API host
  (`api.anthropic.com`, `api.openai.com`, … — a shipped, versioned catalog, sibling of the
  system-noise list) gets a quiet `looks like an agent` chip, and surfaces as an
  evidence-based suggestion in Guards' detected section: "talks to Anthropic and your guarded
  Railway host — adopt it?" Suggestion only; nothing auto-acts.
- **Ledger, never trust.** Per-source history line: `41 destinations · 2 guarded-host touches
  · since Tue`. Facts only — no grades, no color scale. The Valiron column stays `—` until the
  agent is registered post-adoption; KEYRING's observed history must never cosplay as a
  rating.
- **Adopt flow.** Row action `Adopt…` opens an inline disclosure (no modal): *"Installs a shim
  on `/usr/local/bin/scraper` — future launches run inside the jail as agent `src_a1b2`
  (rename it now). Running processes are unaffected until relaunch."* Confirm is
  press-again — it modifies a binary on disk, destructive-grade weight. Toast + announcer.
  The row shows `adopted · awaiting relaunch` until the first jailed flow arrives, then
  graduates to the Agents section wearing a quiet `new`-style tag — full v1/v2 governance,
  payload decode, Valiron seam open.
- **Honesty rules (hard).** Fingerprints bind the careless, not the adversarial — recompile
  and the id changes; the adopt disclosure's title text says so. Exec-level truth (command
  line, guaranteed parent chain, no race windows) is Endpoint-Security-only (‡ — same
  signed-extension toll family as †NE, paid together if ever). When a known path's binary
  hash changes, that is a **new** source with a link-suggestion — `was this Dave's scraper?
  (binary changed)` — confirmed by the operator; the UI never silently merges identities.

## 10. Rail — two scopes, one truth

The egress line splits (the only rail change):

```
Agents   · transparent        (green — v2 ladder, unchanged)
Machine  · observing          (plain — or `governing`, `learning · 22 min`, `off`)
```

Failure semantics diverge and the rail must show it: proxy down ⇒ Agents line goes red
`halted` (fail-closed, v2 behavior), Machine line goes amber `bypassing — fail-open` (the Mac
is online and ungoverned, by design). The recovery command for the worst case lives in the
Decisions halted variant *and* in `keyring status`, because when the machine path wedges, the
dashboard may be what you can't reach: **`keyring machine off` works from any terminal with no
proxy, no dashboard, no questions.** The dashboard itself binds loopback and is never routed
through the governed path — circularity is excluded by construction, and `test/` proves it.

## 11. States nobody designed for

- **The browser-deadlock trap:** operator gates Safari, then opens the dashboard *in Safari*
  to approve Safari's held flow. Loopback exemption (§10) means the dashboard always loads —
  but the operator is approving the very tab that's spinning. The hold card's `someone is
  waiting` line (§4) is what makes this legible instead of haunted.
- **3 a.m. OS update:** system provenance is never held (§6), so updates pass and log. The
  alternative — a Mac that can't patch because a dashboard nobody is watching held it — is
  the indefensible state this spec exists to make impossible.
- **VPN / captive portal:** pf rdr interacts badly with both. Machine row gains a derived
  state `suspended · VPN detected` (plain, honest) rather than silently double-governing.
  Detection is backend's problem; the UI's job is to never claim coverage it doesn't have.
- **First-boot storm:** enabling machine scope on a busy Mac without learning mode would
  generate hundreds of first-contact rows in one poll. Learning mode (§6) isn't a nicety —
  it's the only reason the enable toggle is shippable.
- **The unattributed guarded-host touch** (pf route): a flow KEYRING can't attribute contacts
  a guarded host. This is simultaneously the scariest event in the product and an
  attribution-honesty test: tag `unattributed` (amber) + `guarded host` — never guess a
  process name. It takes the focal slot only if no agent hold waits.
- **Shim lost:** package managers overwrite binaries (`brew upgrade` clobbers an adopted
  agent's wrapper). The next unjailed flow from a previously-adopted path flips the source row
  to `shim lost — re-adopt?` (amber — this one genuinely *is* "needs you"). Never silently
  re-shim; root-owned writes to binaries happen only on explicit press-again confirm.

## 12. Acceptance (the thought experiment's bar)

1. **The protagonist test:** in every populated view, an operator's eye lands on agent state
   first. A screen-recording of a busy machine must read as "agent cockpit with machine
   awareness," not "firewall console with an agents tab."
2. **The dead-proxy test:** kill the proxy with machine governance on. The Mac stays online
   (fail-open proven), agents fail closed, both rails tell the truth, and recovery needs one
   documented command.
3. **The fatigue test:** 8 working hours on a developer's Mac under balanced profile produces
   *zero* non-agent holds with default settings.
4. Cohesion bar carries over verbatim: no new colors, no modals; provenance groups, scope
   lines, and the Machine row are compositions of existing components.
5. `dashboard-a11y.test.js` extends to: provenance group disclosure, the Machine confirm
   two-step, learning-mode banner, and the suspended/bypassing rail states.
6. **The adoption-loop test:** a first-time operator can narrate spot → adopt → relaunch →
   same identity governed in the jail, without instruction. And `grep`-checkable: no
   trust-grade vocabulary anywhere near a source ledger — history renders facts only.

## 13. Sizing (order-of-magnitude, for the decision only)

| Piece | LoC (dashboard) |
|---|---|
| Decisions: provenance variants, roll-ups, waiting line, focal priority | ~100 |
| Traffic: provenance lanes, filter input, summary strip | ~120 |
| Policy: scope axis, Machine row + confirm, learning mode | ~90 |
| Guards scope line + disabled-inspection honesty | ~30 |
| Agents→Sources second section | ~60 |
| Recognition: source ids, qualifiers, ledger line, inline naming | ~55 |
| Adopt flow + graduation + shim-lost state | ~50 |
| Agent-tell chip + adopt suggestion | ~15 |
| Rail split + failure states | ~30 |
| **Total** | **~550** |

Dashboard stays single-file and dependency-free at roughly +60% — survivable, but this is the
size at which the single file argues for section comments as a table of contents. The backend is
the real bill (attribution plumbing, fail-open path, VPN detection, learning mode, NE if
chosen), plausibly 3–5× the dashboard cost, and is deliberately unscoped here.

## 14. The verdict the experiment suggests

The vocabulary survives the inversion — provenance lanes, roll-ups, and the scope axis are
compositions, not new language. What's genuinely at risk is the *posture*: one wrong default
(holding app traffic, gating system daemons, fail-closed machine-wide) turns a calm product
hostile. If this is ever built: pf route first, observe-only first, agents-as-protagonist
always — and the moment per-app *governance* (not observation) is wanted, that's the signal
to pay the Network Extension toll, because honest per-app rules need honest attribution.

Recognition & adoption (§9) sharpen the verdict: machine scope's best self is not a firewall
but a *funnel* — observe the machine, recognize the agents you forgot, adopt them into the
jail where the real product (identity, Valiron, payload decode) already works. If the funnel
story doesn't resonate with users, machine scope is probably Little Snitch's job, not ours.
