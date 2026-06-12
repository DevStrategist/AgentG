# agentg Product Cockpit Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the dashboard into a production-grade agentg app shell with live decisions, protection, agents, trust, and audit pages.

**Architecture:** Keep the no-build static dashboard and preserve the existing server/API contract. Replace the old single-scroll dashboard with an app shell, client-side view switching, state adapters for existing API payloads, and focused render functions for each page.

**Tech Stack:** HTML, CSS, vanilla JavaScript, existing Node HTTP server, existing `/api/*` endpoints, Playwright for browser verification.

---

## File Structure

- Modify `public/dashboard.html`: replace the current one-page dashboard with the new app shell, styling, render functions, data adapters, and event handlers.
- Modify no backend files unless browser verification exposes an endpoint contract bug.
- Test with `npm test`, `npm run serve`, and Playwright browser checks at desktop, tablet, and mobile widths.

## Task 1: Replace Dashboard Shell and Visual System

**Files:**
- Modify: `public/dashboard.html`

- [ ] **Step 1: Replace static HTML structure**

Create the new shell in `public/dashboard.html`:

```html
<div class="app">
  <aside class="sidebar">
    <div class="brand">Agent.G</div>
    <section class="env-card" id="workspace-card"></section>
    <nav class="nav" aria-label="Product">
      <button data-view="live" class="active">Live decisions</button>
      <button data-view="protection">Protected CLIs</button>
      <button data-view="agents">Agents</button>
      <button data-view="trust">Trust policy</button>
      <button data-view="audit">Audit log</button>
    </nav>
  </aside>
  <section class="main">
    <header class="topbar">
      <div id="breadcrumbs"></div>
      <input id="global-search" aria-label="Search events, agents, CLIs">
      <button id="btn-refresh-now">Refresh</button>
      <button id="btn-run-demo">Run demo</button>
    </header>
    <main class="content">
      <section id="view-live" class="view active"></section>
      <section id="view-protection" class="view"></section>
      <section id="view-agents" class="view"></section>
      <section id="view-trust" class="view"></section>
      <section id="view-audit" class="view"></section>
    </main>
  </section>
</div>
```

- [ ] **Step 2: Replace CSS**

Add tokenized CSS for the agentg app shell:

```css
:root {
  color-scheme: light;
  --paper: #fbfbf8;
  --sidebar: #f5f5f1;
  --panel: #fff;
  --ink: #0a0d18;
  --text: #2d3038;
  --muted: #686d76;
  --soft: #9da1a9;
  --line: #e5e6e9;
  --line-strong: #d7d9de;
  --green: #00bd73;
  --green-ink: #047a53;
  --green-soft: #ebfbf3;
  --amber: #ffbd2f;
  --amber-ink: #a14b0f;
  --amber-soft: #fff8e6;
  --red: #ba4e2a;
  --red-soft: #fff2ee;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --ease: cubic-bezier(.22, 1, .36, 1);
}
```

- [ ] **Step 3: Verify static shell**

Run: `npm run serve`

Expected: dashboard serves at `http://localhost:3000` and the browser console has no syntax errors.

## Task 2: Add State, Adapters, and Live Decisions Page

**Files:**
- Modify: `public/dashboard.html`

- [ ] **Step 1: Add application state**

Add the state object:

```js
const state = {
  activeView: 'live',
  selectedDecisionId: null,
  query: '',
  proxy: {},
  clis: { protected: [], suggestions: [] },
  pending: [],
  audit: [],
  trust: { agents: [], policy: {} },
  agents: { agents: [] },
  gates: [],
  updatedAt: null
};
```

- [ ] **Step 2: Add decision adapters**

Implement `decisionItems()`, `decisionTone()`, `selectDefaultDecision()`, and `selectedDecision()` so pending approvals and audit events render in one stream.

- [ ] **Step 3: Add live page render**

Implement `renderLive()` with:

- compact page header
- status strip
- decision stream
- selected request inspector
- approve/deny controls for pending items

- [ ] **Step 4: Verify live rendering**

Run: `npm run serve`, open `http://localhost:3000`, and confirm the Live page renders with loading/empty states even when no pending approvals exist.

## Task 3: Add Protection, Agents, Trust, and Audit Pages

**Files:**
- Modify: `public/dashboard.html`

- [ ] **Step 1: Add Protection page**

Implement `renderProtection()` with helper/proxy/jail/block status cards, protected CLI rows, mode controls, suggestions, add CLI form, gate controls, and add gate form.

- [ ] **Step 2: Add Agents page**

Implement `renderAgentsPage()` with registered agent rows, copy command, remove action, and add agent form.

- [ ] **Step 3: Add Trust page**

Implement `renderTrustPage()` with policy profile selector, route map chips, and evaluated agents table.

- [ ] **Step 4: Add Audit page**

Implement `renderAuditPage()` with the existing audit table fields and search filtering.

- [ ] **Step 5: Verify view switching**

Click every sidebar view.

Expected: each view becomes active, breadcrumb updates, and no prior page content remains visible.

## Task 4: Wire Mutations and Interaction States

**Files:**
- Modify: `public/dashboard.html`

- [ ] **Step 1: Preserve existing mutation behavior**

Wire event delegation for:

- approvals: `POST /api/approve`, `POST /api/deny`
- protected CLI add/mode/remove
- gate register/install/uninstall/remove
- jail/proxy controls
- agent add/remove/copy command
- trust policy switch

- [ ] **Step 2: Add busy states**

Use:

```js
function setBusy(button, label) {
  if (!button) return () => {};
  const previous = button.textContent;
  button.disabled = true;
  button.textContent = label;
  return () => {
    button.disabled = false;
    button.textContent = previous;
  };
}
```

- [ ] **Step 3: Add toast feedback**

Use success, warning, and error toast states for user actions.

- [ ] **Step 4: Verify actions against server**

With `npm run serve` running, click non-privileged actions such as Refresh, view switching, Add Agent, Copy Command, and policy switch. Privileged helper actions may show helper errors but must not break the app.

## Task 5: Final Verification and Polish

**Files:**
- Modify: `public/dashboard.html`

- [ ] **Step 1: Run tests**

Run: `npm test`

Expected: all existing tests pass.

- [ ] **Step 2: Run browser verification**

Start the dashboard:

```bash
npm run serve
```

Open `http://localhost:3000` in the browser. Check:

- no console errors
- desktop layout at 1440px
- tablet layout at 900px
- mobile layout at 390px
- no horizontal overflow
- stream and inspector stack correctly on narrow widths

- [ ] **Step 3: Check git diff**

Run:

```bash
git diff -- public/dashboard.html docs/superpowers/plans/2026-06-09-agentg-product-cockpit-redesign.md
```

Expected: only intentional dashboard and plan changes appear.
