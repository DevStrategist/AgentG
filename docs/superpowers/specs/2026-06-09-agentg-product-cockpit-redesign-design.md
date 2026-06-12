# agentg Product Cockpit Redesign Design

## Purpose

The current dashboard is functionally useful but reads like a dense demo page. The redesign must make the product feel like `agentg`: a calm, buyer-ready control plane for AI-agent network and CLI safety.

The app must keep the design language direction from `agentg.dev` without copying the landing page. The result is a real product cockpit: persistent app navigation, compact operational views, live decision handling, configuration pages, trust policy controls, and audit history.

## Product Positioning

User-facing product name:

```text
Agent.G / agentg
```

Implementation may keep the current package, binary, and backend module names as `keyring` unless a separate rename is requested. The UI copy must use `agentg` or `Agent.G`.

Core product claim:

```text
agentg intercepts guarded agent network calls and CLI operations, routes them through policy, pauses risky actions for human approval, and logs every decision.
```

## Primary Audience

The primary user is a serious evaluator/operator: someone assessing whether agentg can safely control AI agents that touch production tools. They need to understand the product quickly, but the UI should feel like a real operating surface rather than a marketing page.

## Design Direction

Use the Agent G landing page as a design-language reference:

- off-white canvas
- faint structural grid
- calm black typography
- restrained green status accent
- amber only for waiting human decisions
- monospaced operational labels
- pill-shaped nav/status affordances
- high whitespace discipline, but app-scale density
- soft bordered white panels with subtle elevation

Do not copy the landing page layout. Avoid hero sections, email capture, huge marketing headlines, or page sections that explain features as if this is a website. The product opens as an app shell.

## Information Architecture

The dashboard becomes a multi-page cockpit.

### Live Decisions

Default page. Shows current approval queue, recent guarded events, selected request details, and approve/deny controls.

This page is the signature product visual: a live decision stream with a persistent inspector. It visualizes how agentg works through real operational data rather than a separate illustration.

### Protection

Configure guarded CLIs and strict enforcement.

Content:

- protected CLI list
- mode controls: allow, ask Valiron, ask human, deny
- detected CLI suggestions
- host scope preview
- strict gate install/uninstall
- helper, proxy, jail, and destination-block controls

### Agents

Register and manage agent identities.

Content:

- registered agents
- Valiron agent id
- copyable `keyring run --agent ...` command
- latest trust/action badge
- recent behavior summary

### Trust

Configure Valiron policy and inspect trust mapping.

Content:

- current profile: balanced, strict, permissive
- route map: prod, prod_throttled, sandbox, sandbox_only
- evaluated agents table
- tier/risk/action/score

### Audit

Filtered history of all access decisions.

Content:

- time, CLI, agent, host, decision, reason, approver
- filters by CLI, agent, decision, and time
- empty state for no events

## App Shell

Use a product shell, not a landing page shell.

Desktop layout:

- fixed left sidebar at 248px on wide desktop
- workspace/environment card near the top
- product nav in the sidebar with small counts
- top utility bar with breadcrumb, search, refresh, and run demo
- content area with compact page header
- main workspace in two columns: stream/table on the left, inspector on the right

Responsive behavior:

- below tablet width, hide the persistent sidebar and use the topbar as the primary anchor
- stack stream and inspector
- stream rows collapse into two-column mobile cards
- inspector actions become full-width stacked buttons
- no horizontal scrolling from long commands or hostnames

## Live Decisions Page

### Header

Use a small product-page header:

- title: `Live decisions`
- support copy: one sentence explaining selection and approval
- segmented filters: Active, Passed, Held, Denied

Do not use a large hero headline on this page.

### Status Strip

Four compact status cards:

- Pending
- Protected
- Policy
- Helper / Enforcement

These cards summarize state and help evaluators trust the system without dominating the page.

### Decision Stream

The stream is a table-like panel with:

- time
- request summary
- policy path
- state

Rows support these states:

- pass: green leading rail and green status pill
- awaiting: amber leading rail, amber-tinted row, awaiting status pill
- hold: black leading rail, hold status pill
- deny: red leading rail, deny status pill

The selected awaiting row drives the inspector. Avoid modals for routine approvals.

### Selected Request Inspector

The inspector is persistent and anchored to the right on desktop.

Content:

- selected state: awaiting human
- countdown/age
- agent id/name
- risk or route badge
- decision title
- short reason line
- facts: CLI, host, task, command
- why agentg paused this
- approve once and deny actions
- audit id / signed decision note

Approval actions must feel direct and serious. Use a black primary button and a quiet bordered secondary button. Button labels must be action-oriented:

- `Approve once`
- `Deny`

## Protection Page

The Protection page must reuse the app shell and Agent G visual language, but the layout can be more configuration-oriented.

Required sections:

- summary cards for helper, proxy, jail, and destination blocks
- protected CLI list with mode segmented controls
- detected CLI suggestions
- strict gate table with install, uninstall, remove
- helper controls: jail up/down, proxy start/stop, refresh blocks

The mode control must be compact and clear:

```text
Allow | Ask Valiron | Ask Human | Deny
```

`Ask Valiron` is the default for newly protected CLIs.

## Agents Page

Required sections:

- registered agents list
- trust/action badges
- copy command control
- remove control
- add agent form

Use copy that helps the evaluator understand the run path:

```text
keyring run --agent <id> -- <your agent command>
```

## Trust Page

Required sections:

- policy profile selector
- route map chips
- evaluated agents table
- behavior counts

The profile selector must clearly communicate that a change affects future Ask Valiron decisions.

## Audit Page

Required sections:

- filter bar
- event table
- empty state

The audit page can be dense. It must use the same row typography as the decision stream but without the large inspector.

## Interaction Model

### Refresh

The current API polling model can remain. The UI must:

- show last updated time
- keep selected request stable across refreshes if the approval id still exists
- gracefully clear the inspector when the selected request resolves

### Approve/Deny

When approving or denying:

- disable both decision buttons
- show immediate progress state
- optimistically mark the request as resolving
- refresh after the API call
- show a concise toast on success or failure

Failure copy must be explicit:

- approval already resolved
- request not found
- proxy/helper error
- Slack update failed but local decision succeeded

### Selection

Rows are selectable. The default selected row must be the newest pending approval. If no pending approval exists, select the newest audit event or show a calm empty inspector.

### Empty States

Live Decisions empty state:

```text
No guarded calls yet.
Run an agent through agentg to see decisions appear here.
```

Protection empty state:

```text
No protected CLIs yet.
Choose a detected tool or add one by name. New tools default to Ask Valiron.
```

Agents empty state:

```text
No agents registered.
Register an agent id, then launch it through agentg.
```

### Error States

System errors must appear in the relevant status card and as a toast only when caused by a user action. Avoid large alert blocks unless the app cannot operate.

## Data Flow

The existing endpoints are sufficient for the first implementation.

Poll:

- `GET /api/proxy/health`
- `GET /api/clis`
- `GET /api/pending`
- `GET /api/audit`
- `GET /api/trust`
- `GET /api/agents`
- `GET /api/gates`

Mutations:

- `POST /api/approve`
- `POST /api/deny`
- `POST /api/clis`
- `POST /api/clis/:cli/mode`
- `DELETE /api/clis/:cli`
- `POST /api/agents`
- `DELETE /api/agents/:agentId`
- `POST /api/policy`
- `POST /api/jail/up`
- `POST /api/jail/down`
- `POST /api/proxy/start`
- `POST /api/proxy/stop`
- `POST /api/proxy/refresh-blocks`
- `POST /api/gates`
- `POST /api/gates/:name/install`
- `POST /api/gates/:name/uninstall`
- `DELETE /api/gates/:name`

The frontend can remain a no-build HTML/CSS/JS app for now.

## Visual System

### Typography

Use a distinctive but calm sans-serif for UI text and a clear monospace for operational data. Avoid landing-page headline scale inside the app. Page titles must be app-scale, roughly 22-28px on desktop.

Recommended hierarchy:

- app nav and row text: 13px
- operational metadata: 10-12px monospace
- page title: 23-28px
- inspector title: 20-22px

### Color

Use color sparingly:

- green: active/pass/healthy
- amber: awaiting human approval
- black: hold/manual block state and primary action
- red: deny or destructive block
- neutrals: tinted off-white, white panels, calm gray text

Do not use neon color, gradient text, glassmorphism, decorative orbs, or large dark dashboard panels.

### Layout

Use stable product dimensions:

- sidebar: 248px on wide desktop
- topbar: 58-60px
- status cards: 64-74px high
- stream row: 70-74px
- inspector action buttons: 44-46px

Use cards only for real app panels: status cards, stream, inspector, configuration groups. Do not nest cards inside cards.

## Accessibility

Requirements:

- semantic `nav`, `main`, `section`, `aside`, `button`
- visible focus states for buttons, inputs, tabs, and rows
- buttons at least 44px high on mobile
- no color-only state indicators; state text must be present
- sufficient contrast for muted text
- reduced-motion support
- long commands wrap or truncate without breaking layout

## Testing

Manual visual verification:

- desktop at 1440px
- tablet around 900px
- mobile around 390px

Functional verification:

- `npm test`
- start dashboard with `npm run serve`
- open dashboard in browser
- check there are no console errors
- exercise approve/deny with demo pending request
- exercise add/remove agent
- exercise protect CLI and mode changes
- exercise policy profile switch

## Non-Goals

- No full backend rename from KEYRING to agentg in this redesign.
- No new framework or build pipeline.
- No TLS interception visuals or claims.
- No marketing landing page work.
- No Slack Socket Mode redesign.

## Implementation Notes

The current `public/dashboard.html` is the primary implementation target. It can be rewritten into an app shell while preserving the existing endpoint contract.

Keep CSS tokenized in the single file unless the project later adopts a component framework.

The final companion mockup used for design approval was:

```text
.superpowers/brainstorm/18130-1780962770/content/agentg-actual-product-shell.html
```
