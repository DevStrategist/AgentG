# Scope: Govern All Agent Egress — "nothing passes silently"

**Thesis.** Phase 1 of `agent-egress-scope.md` shipped: every destination an agent contacts is
*observed* (Traffic view). This scope inverts the default: every destination is *governed*.
The silent pass-through branch (`proxy.js:106`) disappears; what happens to an ungoverned host
is a policy decision, not an architectural gap. Three decisions are settled:

1. **Unknown-host posture is policy-driven** — follows the active trust profile
   (permissive = log, balanced = hold, strict = block).
2. **Host rules become the first-class primitive** — the 13-CLI catalog becomes built-in
   presets over host groups, not the unit of governance.
3. **Jail hardening is in scope** — proxy coverage becomes non-bypassable for `keyring run`
   process trees, and the UI reports coverage honestly.

---

## 1. Ground truth (what exists today)

| Fact | Where | Implication |
|---|---|---|
| Ungoverned CONNECT → `tunnel()` pass-through | `proxy.js:106` | The single branch this whole scope replaces. |
| Rules are keyed by CLI name; hosts hang off the rule | `accessRules[cli]`, `core.js` (`ensureAccessRule`, `hostsForCli`) | Inverted from what we want. Host-first means `resolveRule(host)` is the lookup, CLI is metadata. |
| CLI catalog is hardcoded, 13 entries | `DEFAULT_ALLOW_HOSTS` `core.js:49` | Becomes the *preset* catalog: named host groups with nice defaults. |
| `POST /api/clis` accepts only a name; unknown names guard nothing | `server.js:271` | API must accept host patterns. |
| Policy engine already maps trust → auto/human/block per profile | `policy.js` (`PROFILES`, `decide()`) | The unknown-host knob is one more per-profile field, not a new engine. |
| Approval plumbing (pending, expiry, Slack, grants, windows) is rule-agnostic in shape | `approver.js`, `proxy.js:185`, `core.js` grants | Holds for unknown hosts reuse it unchanged. |
| Agent can self-identify CLI via `x-keyring-cli` header | `proxy.js:42` | Under host-first this header becomes a *hint*, never an authority — a lying agent must not pick its gate. |
| Observations slice + Traffic view shipped | `core.js` `_obs`, dashboard Traffic | "Govern this host" has a natural home: the Traffic row. |
| Plain HTTP (port 80) to the proxy → 405 | `proxy.js` http handler | Already fail-closed. Keep; document. |
| Jail = macOS pf UID filtering; today only shimmed/gated CLIs are forced through the proxy | `jail/bootstrap.sh`, `bin/keyring-helper` (`add-host-block`) | Raw-socket processes inside `keyring run` can still bypass. Phase D closes this. |
| Direct-access blocks are already managed per-host | `keyring-helper add-host-block` / `remove-host-block` | The per-host enforcement primitive exists; default-deny is a policy flip of the same mechanism. |

**Design principles (carried over, still non-negotiable):**

1. Host-level metadata only for non-inspected traffic — no TLS decode outside opt-in inspection.
2. Zero npm dependencies; calm-UI vocabulary; existing polling model.
3. Fail closed, never silently open (`failClosed` precedent in `policy.js:33`).
4. Attribution honesty — `_unattributed` traffic is named as such, never merged.

---

## 2. Phase A — Host rules first-class (the refactor)

*Goal: `resolveRule(host)` is the only question the proxy asks. Everything else is presentation.*

### Data model

```
rules: {
  "<ruleId>": {
    id, name,                       // "railway" (preset) or "sketchy-saas" (custom)
    hosts: ["*.railway.com", …],    // the matching surface — THE primary key, conceptually
    source: "preset" | "custom",    // preset = created from the catalog; custom = operator-defined
    mode: "allow"|"ask_valiron"|"ask_human"|"deny",
    inspection: "off"|"strict"|"lenient",
    grant, approvalWindow,          // unchanged semantics, now per rule
    createdBy, createdAt
  }
}
```

- `resolveRule(host)`: longest-pattern match wins (exact > wildcard > none). Precomputed
  matcher rebuilt on rule change, in-memory on the hot path.
- **Migration**: on first load, existing `accessRules[cli]` entries become rules with
  `source:"preset"`, `name:cli`, `hosts:hostsForCli(cli)`. One-way, versioned in the store
  (`store.js` schema bump). Old key kept until verified, then dropped.
- The CLI catalog (`DEFAULT_ALLOW_HOSTS`) remains as the **preset library**: "Protect railway"
  instantiates a rule from it. `cliForHost()` survives only to *suggest* preset names.
- `x-keyring-cli` header: demoted to attribution metadata. Rule resolution is by host only.
- Extractor selection (`extract/index.js`) keys off rule `name` for presets, `generic`
  otherwise — unchanged behavior for the 13 knowns.

### Touches

`core.js` (~120 LoC: rules slice, resolver, migration), `proxy.js` (~30: lookup swap),
`server.js` (~60: `GET/POST/PATCH/DELETE /api/rules`, keep `/api/clis` as a thin alias one
release for the dashboard), `cli.js` (~30: `keyring guard add <name> --hosts <p,…>`),
tests (rule resolution incl. wildcard precedence, migration round-trip).

### Acceptance

- All existing tests pass post-migration with zero behavior change for the 13 presets.
- `keyring guard add sketchy --hosts api.sketchy-saas.com --mode ask_human` holds the next
  call to that host in Decisions.

---

## 3. Phase B — Policy-driven default for unmatched hosts

*Goal: the `if (!cli) tunnel()` branch is replaced by a policy decision.*

### The knob

One per-profile field in `policy.js`:

```
unknownHost: 'log' (permissive) | 'hold' (balanced) | 'block' (strict)
```

Overridable like every other policy field (env `VALIRON_UNKNOWN_HOST`, runtimeConfig).

### Semantics

- **log** — tunnel + observation (today's behavior), but audited as
  `decision:'allowed', reason:'unknown_host_logged'` so it appears in Decisions, not just Traffic.
- **hold** — reuse the existing pending/approval path with `reason:'unknown_destination'`.
  The hold is **per host × agent, first contact only**: approval menu offers
  *Approve once* / *Allow this host for 10 min* / *Always allow this host* (creates a custom
  `allow` rule — the graduated-grant menu, retargeted). Deny offers *Block this host always*.
  Without "always" actions this is unusable approval fatigue; with them, the system converges
  to a learned allowlist within a session.
- **block** — refuse + audit `reason:'unknown_destination_blocked'`; Traffic row shows it red
  with an *Allow…* action. Strict becomes a true allowlist model.
- Expiry of an unknown-host hold follows the profile too: log-profile timeout → allow;
  hold/block profiles → deny (consistent with `failClosed`).
- `REASON_TEXT` in the dashboard gains the three reasons.
- IP-literal CONNECTs match no pattern → they take this path by construction. Good.

### Touches

`policy.js` (~10), `proxy.js` (~40: replace the branch), `core.js` (~20: first-contact set,
piggybacks on observations), `approver.js` (0 — shape unchanged), dashboard (~60: menu
variants, REASON_TEXT, Policy view knob row), tests (each posture × timeout).

### Acceptance

- Demo test 5 (`example.com`) under balanced: holds with "unknown destination", and
  "Always allow" creates a visible custom rule; under strict: blocked; under permissive:
  passes but appears in Decisions.

---

## 4. Phase C — Dashboard: from approval screen to control plane

Fully specified in **`govern-all-egress-ui.md`** — a per-view design spec bound to the
dashboard's existing vocabulary (calm-by-default, amber = your turn, one green on screen, no
modals, no new colors). Summary of what lands where:

- **Decisions**: first-contact hold as a focal-card *variant* (honest intent line, `first
  contact` tag, dashed Match node in the stepper, grant menu retargeted to hosts); jail bypass
  attempts as red resolved items.
- **Traffic**: `Govern…` inline disclosure on every row (scope + gate segmented controls);
  posture-aware status vocabulary (`blocked` chip under strict).
- **Guards** (renamed from Protected CLIs): preset cards unchanged; custom-rule cards with
  editable host lists; evidence-based suggestions replace catalog-minus-guarded.
- **Policy**: posture sentence in each profile card + an *unknown destination* row in the
  route table; coverage panel (jail posture) as the actionable destination for the rail.
- **Rail**: honest coverage line (`jail-enforced` green / `proxy env only` amber).
- Edge states designed up front: first-contact bursts, strict-profile all-blocked, and the
  migration morning (preset cards must look untouched).

(~320 LoC dashboard total per the UI spec's estimate. Stays single-file, polling, zero-dep.
The UI spec's §8 acceptance bar — no new colors/modals/component classes, announcer + focus
coverage, five-view narrative coherence — gates this phase.)

---

## 5. Phase D — Jail hardening (non-bypassable coverage)

> **Status: shipped (v1).** Ground-truth correction: the pf anchor already implemented
> default-deny for the jail uid (`block drop out quick … user $jail_uid` in `write_anchor`) —
> the doc below overstated the gap. What actually shipped: (1) bypass-attempt surfacing — the
> server diffs `jail-counters` (pf block-rule packet counters) every 5 s and writes
> `jail_direct_attempt` decisions rendered with the red *bypass attempt* treatment; (2) governed
> plain-HTTP forwarding — absolute-URI port-80 requests are observed + audited, forwarded only
> under an explicit allow or log posture, refused loudly otherwise (`plain_http_refused`);
> (3) `jail-status` now proves `default_deny` from the *loaded* ruleset and the rail trusts only
> that. v2 (transparent rdr + SNI peek) remains deferred. Requires `sudo keyring install` to
> refresh the privileged helper.

*Goal: a process inside `keyring run` cannot reach the network except through the proxy.*

- **v1 — default-deny, not transparent redirect**: extend the pf ruleset so the jail user's
  egress is *denied by default*, with the only pass rule being loopback to the proxy port.
  Today's per-host `add-host-block` flips to "block all, allow proxy". Processes that ignore
  `HTTPS_PROXY` fail *loudly* (connection refused) instead of escaping silently — an
  observable failure, which is the honest v1.
- Refused direct attempts are logged by a pf log reader (or detected via the helper polling
  `pfctl -s` counters) and surfaced as `decision:'denied', reason:'jail_direct_attempt'` —
  these are the most interesting events in the product (an agent trying to sneak around).
- **v2 (scoped, deferred unless v1 lands fast)**: pf `rdr` transparent redirect to the proxy +
  SNI peek for CONNECT-less TLS, so even proxy-unaware processes are governed rather than
  refused. Meaningfully harder (transparent-mode parsing in `proxy.js`); only worth it if v1
  failure-mode UX proves too hostile to real agents.
- DNS: jail allows UDP/TCP 53 only to the system resolver (or blocks + forces DoH through
  proxy — open question below).
- Helper (`bin/keyring-helper`) gains `jail-default-deny on|off`; `/api/jail` reports the
  posture; rail + `keyring status` display it.
- Linux: out of scope this round; document macOS-only honestly (jail already is).

### Acceptance

- Inside `keyring run`, `curl --noproxy '*' https://example.com` is refused, the attempt
  appears in Decisions as a jail-direct attempt, and the same call via the proxy is governed
  by Phases A/B.

---

## 6. Risks & open questions

- **Approval fatigue under balanced.** First-contact-only holds + "Always allow" mitigate, but
  a chatty agent on a fresh install will generate a burst. Consider a one-time "learning mode"
  banner (first 10 min: log + batch-suggest rules) if demo feedback says so.
- **Wildcard precedence disputes.** `api.foo.com` allow vs `*.foo.com` deny — longest-match
  must be specified and tested exhaustively; it's the new security boundary.
- **Store contention** (inherited): rules are read-hot/write-rare — fine; first-contact set
  lives with observations (in-memory, debounced flush).
- **DNS in the jail.** Allowing raw 53 leaks destinations and is itself an exfil channel;
  blocking it breaks everything that doesn't use the proxy. v1: allow system resolver only,
  document the leak; revisit with v2 transparent mode.
- **`/api/clis` alias lifetime.** One release, then dashboard speaks `/api/rules` only.
- **Naming.** "Guards" (rules) vs "Presets" (catalog) — align dashboard nav, CLI verbs
  (`keyring guard …`), and docs in one pass.

## 7. Sequencing & estimate

| Phase | Size | Gate to next |
|---|---|---|
| A — Host rules first-class | ~240 LoC + migration tests | Zero behavior change for presets |
| B — Policy default | ~130 LoC + posture tests | Demo test 5 governed under all three profiles |
| C — Dashboard | ~320 LoC (see UI spec) | Operator can govern any observed host in ≤2 clicks |
| D — Jail default-deny | helper + pf, macOS | Bypass attempt refused *and surfaced* |

A and B are the product inversion and ship together (A alone changes nothing visible; B without
A can't express "always allow this host"). C lands with them. D is independent and can trail by
a release — the rail's coverage line keeps us honest in the meantime.
