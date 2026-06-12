# UI Spec: Govern All Egress — cohesion contract

Companion to `govern-all-egress-scope.md` (Phase C). This is not a redesign: the dashboard's
design language already encodes the product's values (calm by default, amber means *your turn*,
one green on screen, honesty about uncertainty). New capability must be expressed **entirely in
the existing vocabulary** — if a new concept seems to need a new component, the concept is
probably wrong.

## 0. The vocabulary (what we're being cohesive *with*)

Extracted from `public/dashboard.html` as it stands:

| Token | Meaning | Existing uses |
|---|---|---|
| **Amber** | needs *you* — attention, not danger | held decisions, `unidentified`, `new` traffic tag |
| **Green** | allowed/healthy — at most one loud green per screen | Approve button, allowed dots, `guarded` chip |
| **Red** | blocked/destructive | denied dots, destructive tag, danger-inverted buttons |
| **Blue** | read-only/informational | `read` risk tag, `watching` |
| Focal card | the one thing that matters now | awaiting decision / last resolution |
| Segmented control | mutually exclusive modes | Gate, Payload inspection |
| Card grid | a governed thing + its controls | CLI cards |
| Panel + table | quiet evidence | Traffic, Route→action, Trust ledger |
| Quiet row action | low-stakes verb | Watch / Ignore / Revert now |
| Anchored menu | graduated alternatives to the primary action | "Allow… " grant menu |
| Tag | one fact about the focal item | `mutating`, `trust AA`, `unidentified agent` |
| Stepper | how policy arrived at the verdict | Intercept → Decode → Classify → Decision |
| Eyebrow/H1/sub | every view's identity | LIVE/Decisions, EGRESS MAP/Traffic… |
| Empty state that teaches | CLI command in mono | "Run one with `keyring run --agent <id>`" |

**Hard rules carried forward:** no modals (menus and inline disclosure only); no new colors;
destructive actions invert button weight (stopping is primary); every async change lands as a
toast + aria-live announcement; focus survives re-render via `data-fk`.

---

## 1. Decisions — the unknown-destination hold

The focal card already handles "agent wants to do X". First contact is a *variant*, not a new card.

- **Intent line** (honest-fallback style, like undecoded requests today):
  `unknown-agent wants to reach api.sketchy-saas.com.` — verb stays neutral ("reach"), object
  is the host in mono. No invented verbs for traffic we didn't decode.
- **Tags:** `first contact` (amber) replaces a risk tag — we *don't know* the risk; saying so
  is the design. Plus the usual `unidentified agent` / `trust` / `route` tags when present.
- **Props rows:** add `Rule — none (unknown destination)`; for matched-rule holds the row
  reads `Rule — sketchy-saas (custom)` and is the only place rule identity appears (quiet).
- **Stepper:** `Intercept ✓ → Match — no rule (dashed skip-style node) → Posture — balanced:
  hold (amber) → Decision — awaiting you`. Same four-node track; the dashed node *is* the story.
- **Actions:** primary `Approve once` (green, unchanged). The grant menu retargets from CLI to
  host: `Allow api.sketchy-saas.com for 10 minutes` / `Always allow this host` /
  `Always allow *.sketchy-saas.com` (pattern variant listed only when the host has a
  registrable parent — never offer `*.com`). Deny button unchanged; its own menu gains
  `Block this host always`. No danger inversion — unknown ≠ destructive.
- **Resolved state:** `Stopped before anything was sent · unknown destination` via three new
  `REASON_TEXT` entries (`unknown_destination`, `unknown_destination_blocked`,
  `unknown_host_logged` — operator language: "no rule covered this host").
- **Jail bypass attempts (Phase D)** enter the same stream as resolved-denied items with a red
  `bypass attempt` tag and reason text "tried to go around the proxy — refused by the jail".
  They never need approval (already refused), so they don't take the focal slot from real
  holds — but when the stream is otherwise clear, the freshest bypass attempt *is* the focal
  card (existing "recent resolution" behavior covers this for free).
- **Announcer:** "Approval required: unknown-agent wants to reach api.sketchy-saas.com — first
  contact." / "Bypass attempt refused: api.sketchy-saas.com."

## 2. Traffic — Govern in place

Traffic is where "I see it" becomes "it's governed". The row action grammar already exists.

- Row actions become `Govern…` · `Watch` · `Ignore` (Guard/`Protect <cli>` stays for catalog
  matches — the preset is the suggestion).
- **`Govern…` expands an inline disclosure row** beneath the host row (no modal): two segmented
  controls reusing `.seg` verbatim — *Scope*: `api.foo.com | *.foo.com` (only when a parent
  pattern is meaningful) and *Gate*: `Allow | Ask Valiron | Ask Human | Deny` — plus one quiet
  confirm button `Create guard`. Collapses on confirm; toast `Guarding api.foo.com — Ask Human`;
  row status chip flips to `guarded · foo`.
- **Status chip vocabulary** gains `blocked` (red-soft) for hosts denied by strict posture, so
  the table reads truthfully under every profile: `guarded · railway` / `watching` /
  `unguarded` / `blocked`.
- Summary strip third stat becomes posture-aware: `0 unguarded` under strict reads
  `12 blocked` — the number that matters per profile.
- Guarded rows' host cell links the rule name to the Guards view (`go('guards')` + scroll, the
  only cross-view link in the app; earns its existence because rule identity lives there).

## 3. Guards — Protected CLIs grows up (rename + split)

Nav item renames `Protected CLIs` → `Guards` (count = active rules). Same view shape:

- **Section 1 — Active guards.** The exact CLI card, unchanged for presets. Custom-rule cards
  differ only in: host line becomes an editable mono row (click to edit, Enter commits —
  `data-fk` preserves focus), a `custom` badge where presets show nothing, and a quiet
  `Remove guard` row action bottom-right. Gate + inspection segs identical. (Inspection seg on
  a custom rule with no extractor shows `Strict` titled "decode TLS; judge by generic
  method+path" — honest about what generic decoding gives.)
- **Section 2 — Detected, not yet guarded** becomes evidence-based: the card's host line is
  joined by a `gmeta`-style line — `seen 212× since Tue · 3 agents · 51 kB`. Catalog matches
  keep `Protect railway`; non-catalog hosts get `Guard this host` (opens the same inline
  picker as Traffic). Suggestions are *observed* hosts only — the catalog stops pretending to
  be detection.
- **One-time rename banner**, first visit only (localStorage flag), quiet `bg-sink` strip:
  "Protected CLIs are now Guards — same rules, and now any host can have one." Dismiss ×.

## 4. Policy — posture is part of risk appetite

- **Profile cards** get one more sentence in their existing description (`defs`), because that
  paragraph is where each profile already explains itself: balanced adds "Unknown destinations
  are held for you."; strict adds "Unknown destinations are blocked."; permissive adds
  "Unknown destinations pass and are logged."
- **Route → action table** gains a final row separated by a heavier rule:
  `unknown destination → ask human (balanced)` using the same `v.human/auto/block` chips. The
  row's *Meaning* cell: "no rule covers the host".
- Standing grants panel already absorbs host grants with zero change (a grant row reads
  `api.foo.com · allowed by dashboard · reverts to Ask Human`) — verify copy fits, nothing new.

## 5. Rail — coverage becomes honest

- Footer line 1 becomes coverage: dot green + `Egress · jail-enforced` when Phase D default-deny
  is on; dot amber + `Egress · proxy env only` otherwise. (Replaces today's binary
  `Egress proxy live/offline`; "offline" stays the red state.)
- `Strict jail` line keeps its slot; under Phase D its states are `enforcing` (green) /
  `open` (amber). Clicking either footer line navigates to Policy, where a small coverage
  panel (same `panel` grammar) explains the posture and shows the jail toggle when the helper
  is installed — the rail stays display-only, the *destination* is actionable.

## 6. Agents — one addition, deferred-graceful

Per-agent destination counts (`first contact ×3 today`) appended to the trust-ledger row's
`chip` cluster, sourced from observations. Full per-agent egress drill-in stays Phase 3 of the
observability scope — the chip is the seam it will open from.

---

## 7. States nobody designed for (so we design them now)

- **Burst of first-contact holds** (fresh install, chatty agent): pending items already queue
  in the focal slot newest-first; the recent list shows the rest. Add a single amber line under
  the focal card when >3 holds wait: "4 more first contacts waiting — consider a guard for
  *.foo.com" (suggests the dominant parent domain). One line, no new component.
- **Strict profile, agent fully blocked:** Decisions all-clear card must not say "You're all
  clear" while red fills the stream — when the last 10 entries are all blocked-unknown, the
  empty-slot copy becomes "Strict posture is blocking unknown destinations. Review Traffic to
  allow what's legitimate." (`lastlink` pattern, links to Traffic.)
- **Migration morning:** rules migrated from CLIs are visually identical preset cards — an
  operator who never reads the banner sees *nothing changed*. That is the acceptance test.

## 8. Acceptance (the cohesion bar)

1. Zero new colors, zero modals, zero new component classes beyond composition of existing ones
   (`grep`-checkable: the CSS diff adds variants, not vocabularies).
2. Every new async action: toast + announcer sentence + `data-fk` focus survival.
3. The five-view walkthrough reads as one product: Decisions says *what happened*, Traffic says
   *to where*, Guards says *under what rule*, Policy says *by what appetite*, Agents says *by
   whom*. Each new element answers its view's question and no other's.
4. A first-time viewer of the demo can narrate an unknown-host hold end-to-end (notice → judge
   → "always allow" → see the rule in Guards → see the grant in Policy) without instruction.
5. `test/dashboard-a11y.test.js` extends to the inline govern picker, the grant-menu variants,
   and the new announcer strings.

## 9. Estimate (replaces the Phase C line)

| Piece | LoC (dashboard) |
|---|---|
| Decisions variants (intent, tags, stepper node, menus, reasons) | ~80 |
| Traffic govern-in-place + status vocabulary | ~70 |
| Guards rename, custom cards, evidence suggestions, banner | ~90 |
| Policy posture row + profile copy + coverage panel | ~40 |
| Rail coverage + states-nobody-designed-for | ~40 |
| **Total** | **~320** |

Single file, zero dependencies, polling unchanged.
