# macOS Strict CLI Gating Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add macOS strict CLI gating so guarded native CLI calls such as `railway whoami` are forced through KEYRING, with `pf` kernel rules and destination IP blocks.

**Architecture:** Port the proven helper/jail pattern from `/Users/axiom/Documents/Code/keyring` into this repo while preserving the newer Valiron-aware proxy. Core state gains gated CLI metadata and direct-access rules. A privileged helper owns macOS system mutations; normal commands call it through a narrow sudoers entry after `sudo keyring install`.

**Tech Stack:** Node.js CommonJS, built-in `child_process`/`fs`/`path`/`net`, macOS `pf`, shell scripts, existing JSON store, existing dashboard HTML.

---

## File Structure

- Create `bin/keyring-helper`: root-only helper for `pf`, jail users, shims, and jailed command execution.
- Create `jail/bootstrap.sh`: one-time installer for helper, sudoers, users, bundled runtime, and shared state.
- Create `jail/verify-pf-user.sh`: non-destructive macOS `pf` UID filtering verification.
- Create `src/invoker.js`: resolves invoking user and avoids nested sudo during install.
- Modify `src/core.js`: add gated CLI state, direct access rules, Railway `.app` host coverage, host expansion helpers, and proxy grant helpers.
- Modify `src/cli.js`: add `install`, `uninstall`, `jail`, `gate`, `access`, and helper-backed `run`.
- Modify `src/server.js`: add helper-backed status/control APIs and include direct/gate status in `/api/clis` and `/api/proxy/health`.
- Modify `src/proxy.js`: keep Valiron trust decisions, but use the extended access-rule model and proxy grants.
- Modify `public/dashboard.html`: surface kernel/gate status and proxy/direct access state without breaking the existing dashboard.
- Modify `test/core.test.js`: add unit coverage for gate state, direct access rules, host expansion, and helper command source guards.
- Modify `package.json`: add a safe preflight script if needed.

## Task 1: Core State and Tests

**Files:**
- Modify: `src/core.js`
- Modify: `test/core.test.js`

- [ ] **Step 1: Write failing core tests**

Add tests after the existing guarded CLI assertions in `test/core.test.js`:

```js
// --- strict macOS gates ---
ok('railway hosts include app domain', core.hostsForCli('railway').includes('*.railway.app'));
ok('expanded railway hosts include app endpoints', (() => {
  const hosts = core.expandedHostsForCli('railway');
  return hosts.includes('backboard.railway.com') &&
    hosts.includes('backboard.railway.app') &&
    hosts.includes('api.railway.app');
})());
ok('gate add records cli path and config paths', (() => {
  const gate = core.addGate('railway', { binPath: '/opt/homebrew/bin/railway' });
  return gate.name === 'railway' &&
    gate.binPath === '/opt/homebrew/bin/railway' &&
    gate.enforcement === 'registered' &&
    gate.configPaths.includes('.railway');
})());
ok('gate update marks shimmed', (() => {
  const gate = core.updateGate('railway', { enforcement: 'shimmed', realPath: '/opt/homebrew/bin/railway.keyring-real' });
  return gate.enforcement === 'shimmed' && gate.realPath.endsWith('.keyring-real');
})());
ok('gate remove deletes registration', (() => {
  core.removeGate('railway');
  return !core.getGate('railway');
})());
ok('access rule includes direct and proxy states', (() => {
  const rule = core.ensureAccessRule('railway');
  return rule.direct === 'blocked' &&
    rule.proxy === 'requires_approval' &&
    rule.enforcement === 'real';
})());
ok('direct unblock then block records audit', (() => {
  core.setAccessRule('railway', { direct: 'unblocked', by: 'test', source: 'unit' });
  const rule = core.setAccessRule('railway', { direct: 'blocked', by: 'test', source: 'unit' });
  const latest = core.getAudit().slice(-1)[0];
  return rule.direct === 'blocked' &&
    latest.reason === 'direct_access_blocked' &&
    latest.cli === 'railway';
})());
ok('proxy grant can expire', (() => {
  const rule = core.grantProxyAccess('railway', { durationMs: 1, by: 'unit', source: 'test' });
  return !core.proxyGrantActive(rule, Date.now() + 10);
})());
```

- [ ] **Step 2: Run test and verify it fails**

Run: `node test/core.test.js`

Expected: fails with missing functions such as `core.expandedHostsForCli is not a function`.

- [ ] **Step 3: Implement core state**

In `src/core.js`, add `VALID_DIRECT`, `DEFAULT_CONFIG_PATHS`, `DEFAULT_EXPANDED_HOSTS`, gate CRUD helpers, expanded host helpers, `setAccessRule`, and `proxyGrantActive`. Preserve existing exports and behavior for `guard` commands.

Use these exact function names:

```js
const VALID_DIRECT = new Set(['blocked', 'unblocked']);

const DEFAULT_CONFIG_PATHS = {
  railway: ['.railway'],
  gh: ['.config/gh'],
  aws: ['.aws'],
  gcloud: ['.config/gcloud'],
  doctl: ['.config/doctl'],
  fly: ['.fly'],
  heroku: ['.netrc'],
  vercel: ['.local/share/com.vercel.cli', '.vercel']
};

const DEFAULT_EXPANDED_HOSTS = {
  railway: ['backboard.railway.com', 'backboard.railway.app', 'api.railway.app'],
  gh: ['api.github.com', 'objects.githubusercontent.com', 'codeload.github.com'],
  aws: ['ec2.amazonaws.com', 's3.amazonaws.com', 'sts.amazonaws.com']
};

function expandedHostsForCli(name) {
  return DEFAULT_EXPANDED_HOSTS[name] || hostsForCli(name).filter(h => !h.startsWith('*.'));
}

function defaultAllowHostsForGatedClis(gatedNames) {
  const out = new Set();
  for (const name of gatedNames) {
    for (const host of hostsForCli(name)) out.add(host);
  }
  return [...out];
}

function addGate(name, opts = {}) {
  return update(s => {
    if (!s.gatedClis) s.gatedClis = {};
    if (s.gatedClis[name]) throw new Error('gate_already_exists');
    s.gatedClis[name] = {
      name,
      binPath: opts.binPath || null,
      realPath: opts.realPath || null,
      configPaths: opts.configPaths || DEFAULT_CONFIG_PATHS[name] || [],
      enforcement: opts.enforcement || 'registered',
      addedAt: now()
    };
    return s.gatedClis[name];
  });
}
```

Also export:

```js
expandedHostsForCli, defaultAllowHostsForGatedClis,
addGate, listGates, getGate, updateGate, removeGate,
setAccessRule, proxyGrantActive
```

- [ ] **Step 4: Run core tests**

Run: `node test/core.test.js`

Expected: all core tests pass.

## Task 2: Helper, Bootstrap, and Invoker

**Files:**
- Create: `bin/keyring-helper`
- Create: `jail/bootstrap.sh`
- Create: `jail/verify-pf-user.sh`
- Create: `src/invoker.js`
- Modify: `test/core.test.js`

- [ ] **Step 1: Write non-root source tests**

Add tests that inspect helper source without running privileged commands:

```js
const fs = require('fs');
const helperSource = fs.readFileSync(path.join(__dirname, '..', 'bin', 'keyring-helper'), 'utf8');
ok('helper defines keyring-jail and keyring-proxy users', helperSource.includes('JAIL_USER="keyring-jail"') && helperSource.includes('PROXY_USER="keyring-proxy"'));
ok('helper pf rules allow jail only to loopback proxy', helperSource.includes('pass out quick proto tcp from any to 127.0.0.1 port $port user $jail_uid') && helperSource.includes('block drop out quick proto tcp from any to any user $jail_uid'));
ok('helper blocks gated destination ips except proxy user', helperSource.includes('table <keyring_gated_ips> persist') && helperSource.includes('pass  out quick proto tcp from any to <keyring_gated_ips> user $proxy_uid') && helperSource.includes('block drop out quick proto tcp from any to <keyring_gated_ips>'));
```

- [ ] **Step 2: Run test and verify it fails**

Run: `node test/core.test.js`

Expected: fails because `bin/keyring-helper` does not exist.

- [ ] **Step 3: Add helper and scripts**

Copy the helper architecture from `/Users/axiom/Documents/Code/keyring/bin/keyring-helper`, keeping verbs:

```text
jail-up
jail-down
jail-status
proxy-start
proxy-stop
proxy-status
add-host-block
remove-host-block
list-host-blocks
flush-host-blocks
shim-install
shim-uninstall
run
self-uninstall
```

Copy and adapt `/Users/axiom/Documents/Code/keyring/jail/bootstrap.sh` and `/Users/axiom/Documents/Code/keyring/jail/verify-pf-user.sh`. The bootstrap must bundle this repo into `/usr/local/lib/keyring` and install `/usr/local/libexec/keyring-helper`.

Create `src/invoker.js`:

```js
function resolveInvokingUser(env = process.env, fallback = () => null) {
  if (env.SUDO_USER && env.SUDO_USER !== 'root') return env.SUDO_USER;
  if (env.USER && env.USER !== 'root') return env.USER;
  if (env.LOGNAME && env.LOGNAME !== 'root') return env.LOGNAME;
  return fallback();
}

function bootstrapInvocation(script, invoker, alreadyRoot) {
  if (alreadyRoot) {
    return { cmd: 'bash', args: [script], env: { ...process.env, SUDO_USER: invoker } };
  }
  return { cmd: 'sudo', args: [`SUDO_USER=${invoker}`, 'bash', script], env: process.env };
}

module.exports = { resolveInvokingUser, bootstrapInvocation };
```

- [ ] **Step 4: Run source tests**

Run: `node test/core.test.js`

Expected: helper source tests pass.

## Task 3: CLI Commands and Helper-Backed Run

**Files:**
- Modify: `src/cli.js`
- Modify: `test/core.test.js`

- [ ] **Step 1: Write CLI source tests**

Add source inspection tests:

```js
const cliSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'cli.js'), 'utf8');
ok('cli exposes install and jail commands', cliSource.includes("case 'install'") && cliSource.includes("case 'jail'"));
ok('cli exposes gate commands', cliSource.includes("case 'gate'") && cliSource.includes('shim-install') && cliSource.includes('shim-uninstall'));
ok('cli run invokes helper run verb', cliSource.includes("HELPER, 'run'") && cliSource.includes('keyring-jail'));
```

- [ ] **Step 2: Run test and verify it fails**

Run: `node test/core.test.js`

Expected: fails because CLI does not expose these commands.

- [ ] **Step 3: Implement CLI commands**

Update `src/cli.js` to import `path`, `fs`, `execFileSync`, and `resolveInvokingUser`. Add:

```js
const HELPER = '/usr/local/libexec/keyring-helper';
function helper(...args) {
  const r = spawnSync('sudo', ['-n', HELPER, ...args], { encoding: 'utf8' });
  if (r.error) return { ok: false, error: 'helper_exec_failed', raw: r.error.message };
  if (r.status !== 0 && /a password is required/i.test(r.stderr || '')) return { ok: false, error: 'not_installed', raw: 'run: sudo keyring install' };
  try { const parsed = JSON.parse((r.stdout || '').trim()); return { ok: !!parsed.ok, data: parsed, error: parsed.error, raw: r.stdout }; }
  catch (e) { return { ok: false, error: 'helper_bad_output', raw: (r.stdout || '') + (r.stderr || '') }; }
}
function helperOrDie(...args) {
  const r = helper(...args);
  if (!r.ok) die(r.error === 'not_installed' ? 'KEYRING privileged helper not installed. run once: sudo keyring install' : `helper error: ${r.error}`);
  return r.data;
}
```

Add cases for `install`, `uninstall`, `jail`, `gate`, and `access`.

Modify `run` so it resolves the binary, records audit, and if helper is installed invokes:

```js
spawnSync('sudo', ['-n', HELPER, 'run', invoker, configPaths, String(proxyPort), absBin, ...rest], { stdio: 'inherit' });
```

If helper is not installed, fall back to the current proxy-env behavior so the existing demo still works.

- [ ] **Step 4: Run CLI help smoke checks**

Run:

```bash
node bin/keyring
node bin/keyring jail verify
node bin/keyring gate list
```

Expected: help includes install/jail/gate; `jail verify` prints instructions without mutating; `gate list` prints `[]`.

## Task 4: Server and Dashboard Status

**Files:**
- Modify: `src/server.js`
- Modify: `public/dashboard.html`

- [ ] **Step 1: Add API tests by source inspection**

Add tests:

```js
const serverSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
ok('server exposes jail and gate APIs', serverSource.includes('/api/jail') && serverSource.includes('/api/gates'));
ok('server exposes destination block refresh', serverSource.includes('/api/proxy/refresh-blocks') && serverSource.includes('add-host-block'));
```

- [ ] **Step 2: Run test and verify it fails**

Run: `node test/core.test.js`

Expected: fails because APIs are missing.

- [ ] **Step 3: Implement APIs**

In `src/server.js`, add helper wrapper and endpoints:

```text
GET /api/gates
POST /api/gates
POST /api/gates/:name/install
POST /api/gates/:name/uninstall
DELETE /api/gates/:name
GET /api/jail
POST /api/jail/up
POST /api/jail/down
POST /api/proxy/start
POST /api/proxy/stop
POST /api/proxy/refresh-blocks
```

Extend `/api/proxy/health` to include `helper`, `proxyUser`, `shimsExist`, `blockedIpCount`, and `blockedIps`.

- [ ] **Step 4: Implement minimal dashboard controls**

In `public/dashboard.html`, add a compact enforcement status section using existing styles. It should display helper/jail/proxy/gate state and expose buttons for jail up/down, proxy start/stop, gate install/uninstall, and refresh blocks. Keep existing protected CLI controls working.

- [ ] **Step 5: Run local server smoke**

Run:

```bash
node bin/keyring serve --port 3100
curl -s http://127.0.0.1:3100/api/proxy/health
curl -s http://127.0.0.1:3100/api/gates
```

Expected: server starts, health returns JSON even if helper is not installed, gates returns `[]`.

Stop the server after the smoke check.

## Task 5: Proxy Integration and Final Verification

**Files:**
- Modify: `src/proxy.js`
- Modify: `test/core.test.js`

- [ ] **Step 1: Add proxy behavior tests by source inspection**

Add tests:

```js
const proxySource = fs.readFileSync(path.join(__dirname, '..', 'src', 'proxy.js'), 'utf8');
ok('proxy checks proxy denied state before trust evaluation', proxySource.indexOf("accessRule.proxy === 'denied'") > -1 && proxySource.indexOf('trust.evaluate') > proxySource.indexOf("accessRule.proxy === 'denied'"));
ok('proxy records access disabled audit', proxySource.includes("reason: 'access_disabled'"));
```

- [ ] **Step 2: Run test and verify current behavior**

Run: `node test/core.test.js`

Expected: pass or fail only on missing source-string details. Adjust proxy minimally if needed.

- [ ] **Step 3: Keep Valiron behavior intact**

Do not remove Valiron trust evaluation. Keep the order:

1. infer CLI from host
2. if unguarded, pass through
3. if guarded and task inactive, deny
4. if proxy denied, deny
5. if proxy allowed, tunnel
6. otherwise evaluate Valiron and approval path

- [ ] **Step 4: Run full tests**

Run:

```bash
npm test
```

Expected: all tests pass.

- [ ] **Step 5: Non-root live smoke**

Run:

```bash
node bin/keyring jail verify
node bin/keyring gate list
node bin/keyring access show --cli railway
node bin/keyring serve --port 3100
```

Expected: no privileged mutation occurs unless explicitly running `sudo keyring install`; commands produce clear JSON or instructions.

## Implementation Notes

- Do not run `sudo keyring install`, `keyring jail up`, `gate install`, or any command that mutates `/etc`, `/usr/local/bin`, `/usr/local/libexec`, users, groups, or `pf` without an explicit user request.
- Preserve the currently running demo server if possible. If code changes require restart, restart only the local Node sessions we launched.
- Commit after each task if the working tree is clean enough to isolate the task. The existing uncommitted Railway host-map fix should be kept separate from the strict-gating commits unless the user asks to combine them.
