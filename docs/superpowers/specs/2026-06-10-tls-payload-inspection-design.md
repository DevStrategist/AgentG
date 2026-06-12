# TLS Payload Inspection for KEYRING

**Date:** 2026-06-10
**Status:** Design — approved for planning
**Topic:** Give KEYRING's policy engine visibility into request payloads (method, path, body → typed actions) by terminating TLS for guarded hosts, closing the payload-visibility gap between the shipped product and the agentg.dev marketing.

---

## Problem

KEYRING's proxy is a pure `CONNECT` tunnel (`src/proxy.js`). It sees only `host:port` from the CONNECT line and never decrypts TLS. Every policy decision is therefore made at host granularity: it cannot tell a `GET /v1/tickets` from a `DELETE /v1/databases/prod` on the same host.

agentg.dev sells a payload-level product. The hero demo shows per-action decisions:
`POST /v1/refunds amount=4200 · within policy · amount < $5k`, `SELECT * FROM tickets LIMIT 50 · read-only`, `ec2:TerminateInstances · destructive · production cluster`. The "Immutable audit log" card claims *"Every API call, parameter, and response is recorded."* None of this is possible without seeing inside the TLS stream.

This design adds selective TLS interception so the policy engine can decide on the actual operation, not just the destination.

## Goals

- Decide allow / ask-human / block on the **decoded operation** (method, path, headers, body → a typed action descriptor) for guarded, inspectable hosts.
- Decode requests into **typed actions** via an extensible per-CLI extractor framework (e.g. `ec2:TerminateInstances`, `refund` with `amount`), with a generic method+path fallback for any CLI without a dedicated extractor.
- Reuse the existing approval pipeline (pending → Slack/dashboard → resolve), Valiron trust evaluation, and audit log — enriched with action context, not replaced.
- Preserve the "zero npm dependencies" property: no new packages.
- Stay fail-closed: a guarded call KEYRING cannot inspect does not silently pass.

## Non-Goals (YAGNI for this MVP)

- HTTP/2 payload inspection — KEYRING advertises only `http/1.1` in ALPN to upstreams; HTTP/2-only endpoints are uninspectable and follow the fail-closed path.
- WebSocket payload inspection — after an `Upgrade`, the connection is treated as uninspectable.
- Response **body** policy — the audit records response status + size, but policy decisions are made on the request only.
- YAML/declarative policy-as-code — a separate gap; here rules are extractor/code-defined plus a few operator-settable thresholds stored in state.
- Non-macOS CA install — the privileged helper is macOS-only today; this design extends that, not the platform matrix.

---

## Decisions (settled during brainstorming)

1. **Policy depth:** Full structured extraction — typed per-API actions, built as an extensible extractor framework with a generic method+path fallback. Ship AWS + Stripe reference extractors; everything else degrades to generic.
2. **CA trust:** System trust store install via the existing `sudo keyring install` privileged helper (macOS keychain), not per-process env injection.
3. **Cert generation:** Shell out to the system `openssl` binary. Preserves the zero-npm-dependency headline; adds a runtime dependency on `openssl` (always present on macOS).
4. **Uninspectable posture:** governed by a single per-CLI `inspection` tri-state (see below). When a CLI is set to inspect, an uninspectable call fails closed by default; an operator can set the CLI to fall back to host-level gating instead.
5. **HTTP bridge:** Terminate the client's TLS with a minted leaf, hand the **decrypted** socket to an in-process Node `http.Server` (`server.emit('connection', tlsSocket)`) for parsing, re-originate each request with Node's `https` client. Leverages Node's HTTP parser instead of hand-rolling framing.

### Per-CLI `inspection` setting (tri-state)

A single new field on each guarded CLI's access rule controls interception. It collapses "is this CLI intercepted?" and "what happens when interception isn't possible?" into one knob:

- `off` (**default**) — never intercept; decide at host level exactly as today. Upgrading KEYRING changes no existing behavior until an operator opts a CLI in.
- `strict` — intercept and decide on the payload; if the call is uninspectable (cert pinning, non-HTTP/1.1), **fail closed**.
- `lenient` — intercept and decide on the payload; if the call is uninspectable, **fall back to host-level gating** (raw tunnel + today's decision) and log that the payload was uninspectable.

"Fail closed by default" (decision 4) means: among CLIs an operator has chosen to inspect, `strict` is the recommended setting and the one the docs lead with.

---

## Architecture

Each unit has one job and is independently testable.

### `src/ca.js` — certificate authority + leaf minting

- **Generate** the KEYRING root CA (key + self-signed cert) via `openssl`, written to a keyring-owned dir (`/var/lib/keyring/ca/` when installed; a user-local dir in demo/fallback mode). CA private key is mode `0600`.
- **Mint** a per-host leaf cert signed by the CA, on demand, via `openssl` shell-out. Subject CN + SAN = the requested host. Short validity.
- **Cache** minted leaves in-memory keyed by host (one mint per host per process). Mint is ~10–50 ms; cache makes it one-time.
- **Trust boundary (documented):** anyone who can read the CA private key can mint certs the machine trusts. The key is owned by the proxy's uid (root under strict jail) at `0600`.

### `bin/keyring-helper` — extend with CA install/uninstall (privileged)

- `ca-install`: add the CA cert to the **System keychain** as a trusted root via `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <ca.pem>`. Idempotent.
- `ca-uninstall`: remove it via `security delete-certificate`.
- Wired into the existing `sudo keyring install` / `uninstall` flow so the CA lifecycle rides the helper that already exists.

### `src/mitm.js` — the dual-TLS bridge

Given a client socket and the requested host:

1. Respond `200 Connection Established` on the CONNECT, then perform a TLS handshake **as the server** toward the client, presenting the minted leaf for that host (`tls.createSecureContext` with the leaf+CA, via an SNICallback for the host).
2. Open KEYRING's own TLS connection **as the client** to the real upstream, advertising ALPN `['http/1.1']` only.
3. Feed the decrypted client socket into an in-process `http.Server` (`server.emit('connection', decryptedSocket)`); for each parsed request, invoke a per-request **decision hook** with `{method, path, headers, body}`.
4. On **allow**: re-originate the request to the upstream TLS connection with Node's `https` client, stream the response back; record response status + size.
5. On **block**: write a synthetic `403` (with a short KEYRING reason body) over the decrypted channel; do not touch the upstream.
6. **Keep-alive:** each request on the socket is evaluated independently.

`mitm.js` owns only socket/TLS/relay plumbing — no policy logic.

### `src/extract/` — typed action extraction

- Registry: `extract(cli, parsedRequest) → { action, target, fields, risk } | null`.
- `extract/aws.js` — decode SigV4/EC2/S3-style calls into actions (e.g. `ec2:TerminateInstances`, target = instance id).
- `extract/stripe.js` — decode REST calls into actions (e.g. `refund` with `fields.amount`).
- `extract/generic.js` — fallback for any CLI: `action = "<METHOD> <path>"`, coarse `risk` from method (GET/HEAD → read-only, DELETE/PUT/POST → mutating).
- A request that no specific extractor claims falls through to generic; generic never returns null.

### `src/payload-policy.js` — action → decision

- `decide(actionDescriptor, { cli, rule, trust }) → { action: 'allow'|'human'|'block', reason }`.
- Layers on top of the existing per-CLI proxy mode and Valiron trust: a CLI in `ask_valiron` mode with a trusted agent can still be forced to `human`/`block` by a destructive action; a benign read can be auto-allowed.
- Home of the rule examples from the mock: destructive verbs → ask, threshold rules (`amount < $5k` → allow). Operator-settable thresholds live in state; structural rules live with each extractor.

### `src/proxy.js` — integration

The `connect` handler gains a branch *before* the current raw `tunnel(...)`, keyed on the CLI's `inspection` setting:

- Not guarded → raw tunnel (unchanged).
- Guarded, `inspection: off` → raw tunnel, then today's host-level decision (unchanged path).
- Guarded, `inspection: strict|lenient` → delegate to `mitm.js`, whose decision hook runs `extract()` → `payload-policy.decide()` + `trust.evaluate()`, then drives the existing approval/audit pipeline with enriched context.
- Guarded, inspecting, client rejects the CA (pinning) or speaks non-HTTP/1.1 → uninspectable: `strict` fails closed (connection dies, nothing forwarded); `lenient` raw-tunnels and applies today's host-level decision, logging the call as uninspectable.

The kill-switch (task-active check), Valiron evaluation, approval-window, and audit calls are reused as-is, with `action`/`method`/`path`/`target`/`fields` added to their context objects.

---

## Data flow

```
agent → CONNECT host:443 → KEYRING proxy
  guarded?  ── no ─────────────→ raw tunnel (ungoverned, unchanged)
  inspection: off ─────────────→ raw tunnel + host-level decision (unchanged)
  inspection: strict|lenient:
    mint leaf(host) ──→ TLS-terminate client ──→ http.Server parses request
      extract(cli, req) → actionDescriptor
      payload-policy.decide(action, {cli, rule, trust.evaluate(agent)})
        allow → re-originate to upstream (ALPN http/1.1), relay response, audit(status,size)
        human → existing pending → Slack/dashboard (shows the real action) → resolve
        block → synthetic 403 over decrypted channel, audit
  uninspectable (pinned / non-http1.1): strict → fail-closed · lenient → host-gate
```

## Approval + audit enrichment

- Pending-approval and audit records gain `action`, `method`, `path`, `target`, `fields`, plus response `status`/`size` on completion.
- Slack Block Kit and the dashboard render the actual operation (`ec2:TerminateInstances on i-09f3`) instead of just a host — directly realizing the agentg.dev mock.
- No change to the pending → resolve → Slack-update lifecycle or the HMAC-signed link mechanism.

## Error handling & edge cases

- **Cert-pinning client:** client TLS handshake to KEYRING fails; connection closes; nothing forwarded. Under `strict` this is the intended fail-closed outcome; an operator may set the CLI to `lenient` to keep it usable under host-level gating.
- **Non-HTTP/1.1 over TLS (HTTP/2, gRPC, binary):** ALPN offers only `http/1.1`; if the client insists on `h2` or sends unparseable bytes, the request is uninspectable → `strict` fails closed, `lenient` host-gates.
- **WebSocket `Upgrade`:** treated as uninspectable post-upgrade → `strict` fails closed, `lenient` host-gates.
- **Upstream TLS failure:** synthetic `502` back to the client, audited.
- **`openssl` missing:** CA generation/mint fails loudly at install/startup with a clear message; KEYRING does not silently fall back to plaintext tunneling for guarded hosts.
- **Large/streaming bodies:** the decision hook buffers up to a configurable cap for extraction; beyond the cap, extraction sees the truncated head and risk defaults conservatively (mutating). Body is still streamed upstream on allow.

## Testing strategy

Plain-node assertions, matching the existing `test/` harness (no framework).

- **Unit — `ca.js`:** minted leaf verifies against the CA (`openssl verify`); leaf SAN matches the host; cache returns the same leaf for repeat hosts.
- **Unit — extractors:** raw request bytes → expected `{action, target, fields, risk}` for AWS, Stripe, and generic.
- **Unit — `payload-policy`:** decision table over (action risk × CLI mode × trust) → expected allow/human/block.
- **Integration — `mitm.js` + `proxy.js`:** local HTTPS echo upstream; client configured to trust the KEYRING CA; assert: benign `GET` passes through; `DELETE` is held for approval; a body-threshold rule fires (`amount` over/under limit); a blocked action returns `403` over the decrypted channel; a cert-pinning client under `strict` fails closed; the same client under `lenient` raw-tunnels and applies the host-level decision.

## Claim to revisit (honest copy)

The site's "< 2ms added latency" holds for the pass-through path (raw `net.connect` pipe). The inspected path adds leaf minting (one-time per host, cached) plus per-request parse + re-origination. The README/site copy should be scoped to "<2ms on pass-through; inspection adds a small per-request overhead," and a benchmark script should measure the inspected path to publish a real number.

## Rollout

1. Land `ca.js` + helper `ca-install` behind the existing install flow; CA generated but interception off by default.
2. Land `mitm.js` + `extract/` + `payload-policy.js`; the per-CLI `inspection` field defaults to `off`, so existing host-level behavior is unchanged until an operator sets a CLI to `strict` or `lenient`.
3. Enrich approval/audit/Slack/dashboard with action context.
4. Update README/site copy for the latency claim and the new inspection capability.
