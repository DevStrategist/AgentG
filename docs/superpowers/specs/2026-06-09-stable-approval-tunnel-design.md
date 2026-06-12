# Stable approval tunnel for KEYRING Slack links

**Date:** 2026-06-09
**Status:** Approved design, pending implementation

## Problem

Clicking **Allow/Deny** in a Slack approval message opens a dead URL. The Slack links are
built from `KEYRING_DASHBOARD_URL`, which was set to an **ephemeral Cloudflare quick tunnel**
(`https://keep-moment-signal-funeral.trycloudflare.com`). Quick tunnels get a random hostname
and die when the `cloudflared` process stops, so the URL is now unreachable.

## Key constraint (why a plain cloud server won't work)

Approval state lives in a **local file on the Mac** (`/var/lib/keyring/state.json`). The local
**proxy** polls that file to release a held connection. The Slack link hits
`/api/slack/decision`, which calls `ap.resolve(...)` — a write to that same local file. Therefore
**whatever serves the Slack link must reach the machine running the proxy.** A standalone
Railway/cloud server would resolve approvals in its own container's state, which the local proxy
never reads. Conclusion: keep the dashboard local; give it a *stable public URL* via a tunnel.

## Chosen approach

A **named Cloudflare Tunnel** (stable hostname, owned domain) fronting the local dashboard,
protected by **Cloudflare Access** (SSO) with a bypass for the signed decision path.

- Domain: `agentg.dev` (DNS on Cloudflare)
- Hostname: `act.agentg.dev`
- Origin: `http://localhost:3000` (the local KEYRING dashboard server)

## Components

1. **Named tunnel** `keyring-dashboard` — created under the user's Cloudflare account;
   long-lived credentials in `~/.cloudflared/<tunnel-id>.json` and `~/.cloudflared/cert.pem`.
2. **DNS route** — `act.agentg.dev` → `<tunnel-id>.cfargotunnel.com` (created by
   `cloudflared tunnel route dns keyring-dashboard act.agentg.dev`).
3. **Ingress config** `~/.cloudflared/config.yml`:
   - `act.agentg.dev` → `http://localhost:3000`
   - catch-all → `http_status:404`
4. **Tunnel service** — `cloudflared service install` (launchd) so the tunnel auto-starts on
   boot and restarts on failure.
5. **Dashboard LaunchAgent** — `~/Library/LaunchAgents/dev.agentg.keyring-dashboard.plist`
   running `node <repo>/bin/keyring serve` with `WorkingDirectory=<repo>` (so `.env` loads),
   `RunAtLoad=true`, `KeepAlive=true`. Ensures the tunnel always has a live origin.
6. **Cloudflare Access application** on `act.agentg.dev`:
   - **Bypass** policy for path `/api/slack/decision*` — Slack links are clicked from arbitrary
     phones/browsers and cannot pass SSO; they are HMAC-signed (`verifyDecisionToken`) so safe.
   - **Allow** policy requiring the user's email/identity for everything else.
7. **Config wiring** — `KEYRING_DASHBOARD_URL=https://act.agentg.dev` in `.env`; restarting the
   dashboard calls `core.setRuntimeConfig({ dashboardUrl })`, and the proxy reads
   `runtimeConfig.dashboardUrl` when building Slack links (shared state). The signing secret
   (`KEYRING_SIGNING_SECRET`) is already shared between proxy and dashboard, so links sign and
   verify across both.

## Data flow (after setup)

```
Slack "Allow" click (phone/browser)
  -> https://act.agentg.dev/api/slack/decision?id&decision&token   (Access: bypass)
  -> Cloudflare edge -> named tunnel -> localhost:3000 (dashboard)
  -> verifyDecisionToken() OK -> ap.resolve(id,'approved') -> writes /var/lib/keyring/state.json
  -> local proxy's waitForApprovalOrPolicy() sees status!=pending -> releases the held connection
```

Admin dashboard load (`/`, `/api/clis`, `/api/policy`, …) -> Access SSO required.

## Responsibilities (interactive vs automated)

**User (interactive, their Cloudflare account):**
- `cloudflared tunnel login` (browser OAuth authorizing the `agentg.dev` zone).
- Cloudflare Zero-Trust console: create the Access application + the two policies
  (bypass for `/api/slack/decision`, allow-by-email for the rest). Exact click-path provided
  at implementation time.

**Assistant (automated, with the above in place):**
- `cloudflared tunnel create keyring-dashboard`
- `cloudflared tunnel route dns keyring-dashboard act.agentg.dev`
- Write `~/.cloudflared/config.yml`
- Write + load the dashboard LaunchAgent plist (`launchctl`, user-level, no sudo)
- Update `.env` `KEYRING_DASHBOARD_URL`, restart the dashboard
- Verify (below)

**Sudo steps (prompt for the user's password — user runs, or assistant runs and user enters pw):**
- `sudo cloudflared service install` (installs the tunnel as a boot LaunchDaemon) and start it.
  Until this is run, the tunnel can be run in the foreground/background with
  `cloudflared tunnel run keyring-dashboard` for immediate testing without sudo.

## Verification

1. `cloudflared tunnel info keyring-dashboard` shows a healthy connection.
2. From the public side: `curl -sI https://act.agentg.dev/` → Access challenge (302/login) for
   the dashboard, and `curl -s https://act.agentg.dev/api/slack/decision?...` reachable (bypass).
3. `keyring slack test` posts an approval card; the Allow link host is `act.agentg.dev`.
4. Click Allow on a *real* held approval → confirm the audit shows `approved` and the proxy
   released the connection (end-to-end). I'll drive a synthetic held approval to test without
   needing a real agent run.

## Security notes

- Without Access, the stable URL would expose unauthenticated config-mutation endpoints
  (`/api/clis/<>/mode`, `/api/policy`, `/api/approve`) to the internet. Access closes that.
- The `/api/slack/decision` bypass is safe **only** because tokens are HMAC-signed with a real
  secret. This depends on the earlier fail-closed signing fix (no `dev-insecure-secret`
  fallback). `KEYRING_SIGNING_SECRET` must remain set.
- Consider rotating `KEYRING_SIGNING_SECRET` since the old ephemeral URL exposed signed links.

## Out of scope

- Moving approval state to a shared/cloud datastore (the "Railway as approval plane" option).
- Authn on the dashboard app itself (Access handles edge auth; app stays unauthenticated behind it).
- Auto-starting the KEYRING **proxy** on boot (separate from this work).

## Bootstrapping note

This unblocks the original goal independently of Railway. Railway CLI login is *not* required
for this work.
