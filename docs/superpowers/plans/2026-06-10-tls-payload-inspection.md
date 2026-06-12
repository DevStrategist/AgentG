# TLS Payload Inspection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let KEYRING decide allow/ask/block on the *decoded operation* (method, path, body → a typed action) for guarded hosts, by selectively terminating TLS — closing the payload-visibility gap vs agentg.dev.

**Architecture:** A per-CLI `inspection` tri-state (`off`/`strict`/`lenient`) on each access rule. When set, the proxy mints a leaf cert (signed by a system-trusted KEYRING CA, via `openssl`), terminates the client's TLS, parses each request with an in-process `http.Server`, runs it through an extractor (`aws`/`stripe`/`generic`) and a payload policy layered on the existing Valiron-trust decision, then relays upstream, holds for approval, or returns a synthetic 403. Reuses the existing approval/audit/Slack pipeline, enriched with action context.

**Tech Stack:** Node 18+ (built-in `tls`, `http`, `https`, `net`, `child_process`), zero npm deps, `openssl` CLI for cert generation, bash privileged helper for keychain install. Tests are plain-node (`node test/x.test.js`) with a local `ok(name, cond)` assertion helper, registered in `package.json`'s `test` script.

**Reference spec:** `docs/superpowers/specs/2026-06-10-tls-payload-inspection-design.md`

---

## File Structure

**New files:**
- `src/payload-policy.js` — `decide(descriptor, { trust, rule }) → { action, reason }`. Pure. Maps action risk + amount thresholds + Valiron trust → allow/human/block.
- `src/extract/index.js` — extractor registry + dispatch; always returns a descriptor (never null).
- `src/extract/generic.js` — method+path → descriptor, coarse risk from verb.
- `src/extract/stripe.js` — Stripe REST → descriptor (`refund` with `fields.amount`, etc.).
- `src/extract/aws.js` — AWS → descriptor (`X-Amz-Target` / `Action=` → `service:Action`, instance-id target).
- `src/ca.js` — CA lifecycle + per-host leaf minting via `openssl`, in-memory leaf cache.
- `src/mitm.js` — dual-TLS bridge: terminate client TLS, parse via `http.Server`, call a decision hook, relay upstream / 403.
- `test/payload-policy.test.js`, `test/extract.test.js`, `test/ca.test.js`, `test/mitm.test.js`, `test/proxy-inspect.test.js`.

**Modified files:**
- `src/core.js` — add `inspection` field to access rules + `VALID_INSPECTION` + `setInspection(cli, mode)`; preserve `inspection` through `_setProxy`/`setAccessRule`.
- `src/proxy.js` — branch on `accessRule.inspection`; for `strict`/`lenient` delegate to `mitm.js`; enrich audit/approval context with the action descriptor.
- `src/cli.js` — `keyring guard inspect <cli> <off|strict|lenient>`; CA generation + helper `ca-install` wired into `keyring install`.
- `bin/keyring-helper` — `ca-install` / `ca-uninstall` subcommands (macOS keychain).
- `src/slack.js` — render the action in the approval Block Kit when present.
- `public/dashboard.html` — show the action in Pending Approvals + Activity rows.
- `package.json` — register the 5 new test files in the `test` script.
- `README.md` — scope the latency claim; document `guard inspect` + CA install.

**Shared contract (used across tasks):**

An **action descriptor** (extractor output → policy + audit + Slack input):
```js
{
  cli: 'stripe',                 // which CLI/extractor produced it
  action: 'refund',              // string identifier ('ec2:TerminateInstances', 'GET /v1/x', ...)
  target: 're_123' ,             // string|null — the object acted on
  fields: { amount: 4200 },      // object — extracted params (may be {})
  risk: 'mutating'               // 'read' | 'mutating' | 'destructive'
}
```

`payload-policy.decide(descriptor, { trust, rule })` returns `{ action: 'allow'|'human'|'block', reason: string }`, where `trust` is the object returned by `src/trust.js`'s `evaluate()` (`{ action: 'auto'|'human'|'block'|'pending', ... }`) or `null`.

---

## Task 1: Payload policy engine (pure)

**Files:**
- Create: `src/payload-policy.js`
- Test: `test/payload-policy.test.js`

- [ ] **Step 1: Write the failing test**

Create `test/payload-policy.test.js`:
```js
// Payload policy — maps an action descriptor + Valiron trust + per-CLI rule to allow/human/block.
const { decide } = require('../src/payload-policy');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

const auto  = { action: 'auto' };
const human = { action: 'human' };
const block = { action: 'block' };

// reads always pass, regardless of trust
ok('read + untrusted -> allow', decide({ risk: 'read', fields: {} }, { trust: block, rule: {} }).action === 'allow');

// destructive never auto-allows, even for a trusted agent
ok('destructive + trusted -> human', decide({ risk: 'destructive', fields: {} }, { trust: auto, rule: {} }).action === 'human');
ok('destructive + untrusted -> block', decide({ risk: 'destructive', fields: {} }, { trust: block, rule: {} }).action === 'block');

// mutating follows trust when no threshold configured
ok('mutating + trusted -> allow', decide({ risk: 'mutating', fields: {} }, { trust: auto, rule: {} }).action === 'allow');
ok('mutating + human-trust -> human', decide({ risk: 'mutating', fields: {} }, { trust: human, rule: {} }).action === 'human');
ok('mutating + no trust -> human', decide({ risk: 'mutating', fields: {} }, { trust: null, rule: {} }).action === 'human');

// amount threshold: under the limit auto-allows a mutating call; at/over escalates to human
ok('mutating refund under limit -> allow', decide({ risk: 'mutating', fields: { amount: 4200 } }, { trust: auto, rule: { amountLimit: 5000 } }).action === 'allow');
ok('mutating refund over limit -> human', decide({ risk: 'mutating', fields: { amount: 9000 } }, { trust: auto, rule: { amountLimit: 5000 } }).action === 'human');

// a blocking trust verdict still blocks a mutating call under the limit
ok('mutating under limit but untrusted -> block', decide({ risk: 'mutating', fields: { amount: 10 } }, { trust: block, rule: { amountLimit: 5000 } }).action === 'block');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `node test/payload-policy.test.js`
Expected: throws `Cannot find module '../src/payload-policy'`.

- [ ] **Step 3: Write the implementation**

Create `src/payload-policy.js`:
```js
// Payload policy — given a decoded action descriptor, the agent's Valiron trust verdict, and the
// per-CLI access rule, decide what KEYRING does with THIS request: allow / human / block.
//
// Layered on top of trust (src/trust.js) and the per-CLI mode (src/core.js access rules):
//   - reads (GET/HEAD)        -> always allow
//   - destructive (DELETE/…)  -> human at minimum; block if trust says block; never auto-allow
//   - mutating (POST/PUT/…)   -> follow trust (auto->allow), unless an amount threshold escalates
//
// `trust` is the object from trust.evaluate(): { action: 'auto'|'human'|'block'|'pending', ... },
// or null when no agent identity was bound. `rule` is the access rule; rule.amountLimit (number)
// optionally gates calls carrying a numeric `fields.amount`.

// Map a Valiron trust verdict to a base payload action.
function trustBase(trust) {
  if (!trust) return 'human';
  if (trust.action === 'auto') return 'allow';
  if (trust.action === 'block') return 'block';
  return 'human'; // 'human' | 'pending' | anything unexpected
}

function decide(descriptor, ctx = {}) {
  const { trust = null, rule = {} } = ctx;
  const risk = (descriptor && descriptor.risk) || 'mutating';
  const fields = (descriptor && descriptor.fields) || {};
  const base = trustBase(trust);

  // Reads are safe to auto-allow.
  if (risk === 'read') return { action: 'allow', reason: 'read_only' };

  // Destructive actions never auto-allow; a blocking trust verdict still blocks.
  if (risk === 'destructive') {
    if (base === 'block') return { action: 'block', reason: 'destructive_untrusted' };
    return { action: 'human', reason: 'destructive_requires_human' };
  }

  // Mutating. An explicit blocking trust verdict wins outright.
  if (base === 'block') return { action: 'block', reason: 'mutating_untrusted' };

  // Amount threshold: only meaningful when both a limit and a numeric amount are present.
  const limit = typeof rule.amountLimit === 'number' ? rule.amountLimit : null;
  const amount = typeof fields.amount === 'number' ? fields.amount : null;
  if (limit != null && amount != null) {
    if (amount >= limit) return { action: 'human', reason: 'amount_over_limit' };
    return { action: 'allow', reason: 'amount_within_limit' };
  }

  // No threshold in play -> follow the trust verdict.
  if (base === 'allow') return { action: 'allow', reason: 'mutating_trusted' };
  return { action: 'human', reason: 'mutating_requires_human' };
}

module.exports = { decide, trustBase };
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `node test/payload-policy.test.js`
Expected: `9 passed, 0 failed`.

- [ ] **Step 5: Register the test and commit**

Edit `package.json`'s `test` script to append ` && node test/payload-policy.test.js` at the end of the existing chain.

Run: `npm test 2>&1 | tail -3` — confirm the existing suite plus the new file all pass.

```bash
git add src/payload-policy.js test/payload-policy.test.js package.json
git commit -m "feat: payload policy engine (action risk + amount threshold + trust)"
```

---

## Task 2: Generic extractor + registry

**Files:**
- Create: `src/extract/generic.js`
- Create: `src/extract/index.js`
- Test: `test/extract.test.js`

- [ ] **Step 1: Write the failing test**

Create `test/extract.test.js`:
```js
// Extractors — turn a parsed HTTP request into a typed action descriptor.
const { extract } = require('../src/extract');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// generic: risk derived from the HTTP verb, action is "<METHOD> <path>"
const g1 = extract('unknowncli', { method: 'GET', path: '/v1/tickets?limit=50', headers: {}, body: Buffer.from('') });
ok('generic GET -> read', g1.risk === 'read' && g1.action === 'GET /v1/tickets' && g1.cli === 'unknowncli');

const g2 = extract('unknowncli', { method: 'DELETE', path: '/v1/db/prod', headers: {}, body: Buffer.from('') });
ok('generic DELETE -> destructive', g2.risk === 'destructive' && g2.action === 'DELETE /v1/db/prod');

const g3 = extract('unknowncli', { method: 'POST', path: '/v1/things', headers: {}, body: Buffer.from('') });
ok('generic POST -> mutating', g3.risk === 'mutating');

// always returns a descriptor, never null
ok('never null', !!extract('x', { method: 'PATCH', path: '/y', headers: {}, body: Buffer.from('') }));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `node test/extract.test.js`
Expected: throws `Cannot find module '../src/extract'`.

- [ ] **Step 3: Write the generic extractor**

Create `src/extract/generic.js`:
```js
// Generic extractor — the fallback for any CLI without a dedicated decoder. Risk comes from the
// HTTP verb; the action is "<METHOD> <pathname>" with the query string stripped for readability.
const READ = new Set(['GET', 'HEAD', 'OPTIONS']);
const DESTRUCTIVE = new Set(['DELETE']);

function riskForMethod(method) {
  const m = String(method || '').toUpperCase();
  if (READ.has(m)) return 'read';
  if (DESTRUCTIVE.has(m)) return 'destructive';
  return 'mutating'; // POST/PUT/PATCH/etc.
}

function pathname(p) {
  const s = String(p || '/');
  const q = s.indexOf('?');
  return q === -1 ? s : s.slice(0, q);
}

function extract(cli, req) {
  const method = String(req.method || 'GET').toUpperCase();
  return {
    cli,
    action: `${method} ${pathname(req.path)}`,
    target: pathname(req.path),
    fields: {},
    risk: riskForMethod(method)
  };
}

module.exports = { extract, riskForMethod };
```

- [ ] **Step 4: Write the registry**

Create `src/extract/index.js`:
```js
// Extractor registry. Dispatch a parsed request to the CLI-specific extractor when one exists,
// otherwise fall back to the generic decoder. Always returns a descriptor (never null), so the
// policy engine always has something to decide on.
const generic = require('./generic');

// CLI-specific extractors are registered here as they land. Each exports extract(cli, req).
const REGISTRY = {
  // 'aws': require('./aws'),     // added in Task 4
  // 'stripe': require('./stripe'), // added in Task 3
};

function extract(cli, req) {
  const specific = REGISTRY[cli];
  if (specific) {
    try {
      const d = specific.extract(cli, req);
      if (d) return d;
    } catch (e) { /* fall through to generic on any decode error */ }
  }
  return generic.extract(cli, req);
}

module.exports = { extract, REGISTRY };
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `node test/extract.test.js`
Expected: `4 passed, 0 failed`.

- [ ] **Step 6: Register the test and commit**

Append ` && node test/extract.test.js` to `package.json`'s `test` script.

```bash
git add src/extract/generic.js src/extract/index.js test/extract.test.js package.json
git commit -m "feat: extractor registry + generic method/path decoder"
```

---

## Task 3: Stripe extractor

**Files:**
- Create: `src/extract/stripe.js`
- Modify: `src/extract/index.js` (register stripe)
- Test: `test/extract.test.js` (extend)

- [ ] **Step 1: Add failing tests**

Append to `test/extract.test.js` BEFORE the final `console.log` line:
```js
// stripe: a refund POST decodes to action 'refund' with a numeric amount field
const s1 = extract('stripe', { method: 'POST', path: '/v1/refunds', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: Buffer.from('charge=ch_123&amount=4200') });
ok('stripe refund -> action refund', s1.action === 'refund' && s1.risk === 'mutating');
ok('stripe refund amount parsed', s1.fields.amount === 4200);

// stripe: a GET is a read
const s2 = extract('stripe', { method: 'GET', path: '/v1/charges/ch_1', headers: {}, body: Buffer.from('') });
ok('stripe GET charge -> read', s2.risk === 'read');

// stripe: deleting a resource is destructive
const s3 = extract('stripe', { method: 'DELETE', path: '/v1/customers/cus_9', headers: {}, body: Buffer.from('') });
ok('stripe DELETE customer -> destructive', s3.risk === 'destructive' && s3.target === 'cus_9');
```

- [ ] **Step 2: Run to verify the new assertions fail**

Run: `node test/extract.test.js`
Expected: the 4 generic assertions PASS; the new stripe assertions FAIL (stripe falls through to generic, so `s1.action` is `'POST /v1/refunds'`, not `'refund'`).

- [ ] **Step 3: Write the Stripe extractor**

Create `src/extract/stripe.js`:
```js
// Stripe extractor — decode Stripe REST calls into typed actions. Stripe uses form-encoded bodies
// (application/x-www-form-urlencoded). We map the resource collection in the path to an action and
// pull common numeric fields (amount) out of the body.
const READ = new Set(['GET', 'HEAD']);

// /v1/<resource>[/<id>] -> { resource, id }
function parsePath(path) {
  const clean = String(path || '/').split('?')[0].replace(/^\/v1\//, '');
  const [resource, id] = clean.split('/');
  return { resource: resource || '', id: id || null };
}

function parseForm(body) {
  const out = {};
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
  if (!text) return out;
  for (const pair of text.split('&')) {
    const i = pair.indexOf('=');
    if (i === -1) continue;
    const k = decodeURIComponent(pair.slice(0, i));
    const v = decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
    out[k] = v;
  }
  return out;
}

// resource collection -> singular action verb for a write
const ACTION_BY_RESOURCE = { refunds: 'refund', charges: 'charge', payouts: 'payout', transfers: 'transfer' };

function extract(cli, req) {
  const method = String(req.method || 'GET').toUpperCase();
  const { resource, id } = parsePath(req.path);

  if (method === 'DELETE') {
    return { cli, action: `delete:${resource}`, target: id, fields: {}, risk: 'destructive' };
  }
  if (READ.has(method)) {
    return { cli, action: `get:${resource}`, target: id, fields: {}, risk: 'read' };
  }

  // write (POST/PUT/PATCH)
  const form = parseForm(req.body);
  const fields = {};
  if (form.amount != null && form.amount !== '' && !Number.isNaN(Number(form.amount))) fields.amount = Number(form.amount);
  const action = ACTION_BY_RESOURCE[resource] || `write:${resource}`;
  return { cli, action, target: id, fields, risk: 'mutating' };
}

module.exports = { extract };
```

- [ ] **Step 4: Register stripe**

In `src/extract/index.js`, replace the commented stripe line in `REGISTRY` with an active entry:
```js
const REGISTRY = {
  'stripe': require('./stripe'),
  // 'aws': require('./aws'),     // added in Task 4
};
```

- [ ] **Step 5: Run to verify all pass**

Run: `node test/extract.test.js`
Expected: `7 passed, 0 failed`.

- [ ] **Step 6: Commit**

```bash
git add src/extract/stripe.js src/extract/index.js test/extract.test.js
git commit -m "feat: stripe extractor (refund/amount decode)"
```

---

## Task 4: AWS extractor

**Files:**
- Create: `src/extract/aws.js`
- Modify: `src/extract/index.js` (register aws)
- Test: `test/extract.test.js` (extend)

- [ ] **Step 1: Add failing tests**

Append to `test/extract.test.js` BEFORE the final `console.log` line:
```js
// aws: a query-protocol EC2 call (Action=TerminateInstances) -> ec2:TerminateInstances, destructive
const a1 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'ec2.amazonaws.com', 'content-type': 'application/x-www-form-urlencoded' },
  body: Buffer.from('Action=TerminateInstances&InstanceId.1=i-09f3&Version=2016-11-15')
});
ok('aws ec2 terminate -> action', a1.action === 'ec2:TerminateInstances' && a1.cli === 'aws');
ok('aws ec2 terminate -> destructive', a1.risk === 'destructive');
ok('aws ec2 terminate -> target instance', a1.target === 'i-09f3');

// aws: a query-protocol read (DescribeInstances) -> read
const a2 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'ec2.amazonaws.com' },
  body: Buffer.from('Action=DescribeInstances&Version=2016-11-15')
});
ok('aws ec2 describe -> read', a2.risk === 'read' && a2.action === 'ec2:DescribeInstances');

// aws: a JSON-protocol call via X-Amz-Target -> service:Operation
const a3 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'dynamodb.us-east-1.amazonaws.com', 'x-amz-target': 'DynamoDB_20120810.DeleteTable' },
  body: Buffer.from('{"TableName":"prod"}')
});
ok('aws json target -> action', a3.action === 'dynamodb:DeleteTable' && a3.risk === 'destructive' && a3.target === 'prod');
```

- [ ] **Step 2: Run to verify the new assertions fail**

Run: `node test/extract.test.js`
Expected: the 7 prior assertions PASS; the 4 new aws assertions FAIL.

- [ ] **Step 3: Write the AWS extractor**

Create `src/extract/aws.js`:
```js
// AWS extractor — decode AWS API calls into "service:Operation" actions. AWS uses two wire styles:
//   - JSON protocol: the operation is in the `X-Amz-Target` header ("Service_Date.Operation").
//   - query protocol (EC2/STS/etc.): the operation is the `Action=` form field in the body.
// The service is taken from the X-Amz-Target prefix or the host (`<service>.<region>.amazonaws.com`).
// Risk is inferred from the operation verb (Describe/Get/List -> read; Delete/Terminate -> destructive).

const READ_PREFIX = /^(Describe|Get|List|Lookup|Query|Scan|BatchGet)/;
const DESTRUCTIVE_PREFIX = /^(Delete|Terminate|Remove|Destroy|Purge|Stop|Disable|Revoke)/;

function riskForOp(op) {
  if (READ_PREFIX.test(op)) return 'read';
  if (DESTRUCTIVE_PREFIX.test(op)) return 'destructive';
  return 'mutating';
}

function serviceFromHost(host) {
  const h = String(host || '').split(':')[0];
  const m = h.match(/^([a-z0-9-]+)\./);
  return m ? m[1] : 'aws';
}

function parseForm(body) {
  const out = {};
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
  for (const pair of text.split('&')) {
    const i = pair.indexOf('=');
    if (i === -1) continue;
    out[decodeURIComponent(pair.slice(0, i))] = decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
  }
  return out;
}

function firstJsonStringValue(body, keys) {
  let obj = null;
  try { obj = JSON.parse(Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '')); } catch (e) { return null; }
  if (!obj || typeof obj !== 'object') return null;
  for (const k of keys) if (typeof obj[k] === 'string') return obj[k];
  return null;
}

function extract(cli, req) {
  const headers = req.headers || {};
  const target = headers['x-amz-target'];

  // JSON protocol: X-Amz-Target = "DynamoDB_20120810.DeleteTable"
  if (target) {
    const dot = String(target).split('.');
    const op = dot[dot.length - 1] || 'Unknown';
    const svcRaw = (dot[0] || '').split('_')[0] || serviceFromHost(headers.host);
    const service = svcRaw.toLowerCase();
    const tgt = firstJsonStringValue(req.body, ['TableName', 'Name', 'BucketName', 'FunctionName', 'QueueUrl']);
    return { cli, action: `${service}:${op}`, target: tgt, fields: {}, risk: riskForOp(op) };
  }

  // query protocol: Action=TerminateInstances in the form body
  const form = parseForm(req.body);
  if (form.Action) {
    const op = form.Action;
    const service = serviceFromHost(headers.host);
    const tgt = form['InstanceId.1'] || form.InstanceId || form.GroupId || form.BucketName || null;
    return { cli, action: `${service}:${op}`, target: tgt, fields: {}, risk: riskForOp(op) };
  }

  // Unrecognized AWS shape -> let the registry fall back to generic.
  return null;
}

module.exports = { extract, riskForOp };
```

- [ ] **Step 4: Register aws**

In `src/extract/index.js`, set `REGISTRY` to:
```js
const REGISTRY = {
  'stripe': require('./stripe'),
  'aws': require('./aws'),
};
```

- [ ] **Step 5: Run to verify all pass**

Run: `node test/extract.test.js`
Expected: `11 passed, 0 failed`.

- [ ] **Step 6: Commit**

```bash
git add src/extract/aws.js src/extract/index.js test/extract.test.js
git commit -m "feat: aws extractor (query + json protocol -> service:operation)"
```

---

## Task 5: Certificate authority + leaf minting

**Files:**
- Create: `src/ca.js`
- Test: `test/ca.test.js`

- [ ] **Step 1: Write the failing test**

Create `test/ca.test.js`:
```js
// CA + leaf minting via openssl. Verifies a minted leaf chains to the CA and carries the host SAN.
const os = require('os');
const path = require('path');
const fs = require('fs');
const { execFileSync } = require('child_process');

const CA_DIR = path.join(os.tmpdir(), 'keyring-ca-test-' + Date.now());
process.env.KEYRING_CA_DIR = CA_DIR;

const ca = require('../src/ca');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

try {
  const root = ca.ensureCA();
  ok('CA cert + key written', fs.existsSync(root.caCertPath) && fs.existsSync(root.caKeyPath));

  const leaf = ca.mintLeaf('api.example.com');
  ok('leaf has key + cert PEM', /BEGIN/.test(leaf.key) && /BEGIN CERTIFICATE/.test(leaf.cert));

  // write the leaf to disk and verify it against the CA
  const leafPath = path.join(CA_DIR, 'leaf.crt');
  fs.writeFileSync(leafPath, leaf.cert);
  const verify = execFileSync('openssl', ['verify', '-CAfile', root.caCertPath, leafPath], { encoding: 'utf8' });
  ok('leaf verifies against CA', /OK/.test(verify));

  // SAN contains the host
  const text = execFileSync('openssl', ['x509', '-in', leafPath, '-noout', '-text'], { encoding: 'utf8' });
  ok('leaf SAN contains host', text.includes('api.example.com'));

  // cache returns the same cert for the same host
  ok('leaf cached per host', ca.mintLeaf('api.example.com').cert === leaf.cert);
} catch (e) {
  ok('ca test harness (openssl present?)', false);
  console.log('  ', e.message);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `node test/ca.test.js`
Expected: throws `Cannot find module '../src/ca'`.

- [ ] **Step 3: Write the implementation**

Create `src/ca.js`:
```js
// KEYRING certificate authority. Generates a local root CA and mints per-host leaf certs on demand,
// both via the system `openssl` binary (keeps KEYRING dependency-free). Leaf certs are cached in
// memory per host. The CA cert is what gets installed into the system trust store by the helper;
// the CA key is what signs leaves and must stay private (mode 0600).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const SHARED_CA_DIR = '/var/lib/keyring/ca';
function caDir() {
  if (process.env.KEYRING_CA_DIR) return process.env.KEYRING_CA_DIR;
  try { fs.accessSync('/var/lib/keyring', fs.constants.W_OK); return SHARED_CA_DIR; }
  catch (e) { return path.join(os.homedir(), '.keyring', 'ca'); }
}
function caCertPath() { return path.join(caDir(), 'keyring-ca.crt'); }
function caKeyPath() { return path.join(caDir(), 'keyring-ca.key'); }

function openssl(args, opts = {}) { return execFileSync('openssl', args, { encoding: 'utf8', ...opts }); }

// Generate the root CA if it does not already exist. Idempotent.
function ensureCA() {
  const dir = caDir();
  fs.mkdirSync(dir, { recursive: true });
  const certPath = caCertPath(), keyPath = caKeyPath();
  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) return { caCertPath: certPath, caKeyPath: keyPath };

  const cnf = path.join(dir, 'ca-openssl.cnf');
  fs.writeFileSync(cnf, [
    '[req]', 'distinguished_name=dn', 'x509_extensions=v3_ca', 'prompt=no',
    '[dn]', 'CN=KEYRING Local CA', 'O=KEYRING',
    '[v3_ca]', 'basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign,cRLSign'
  ].join('\n') + '\n');

  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '3650', '-config', cnf]);
  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o644);
  return { caCertPath: certPath, caKeyPath: keyPath };
}

const _leafCache = new Map(); // host -> { key, cert }

// Mint (or return a cached) leaf cert for `host`, signed by the CA.
function mintLeaf(host) {
  if (_leafCache.has(host)) return _leafCache.get(host);
  const { caCertPath: cc, caKeyPath: ck } = ensureCA();

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keyring-leaf-'));
  const keyPath = path.join(tmp, 'leaf.key');
  const csrPath = path.join(tmp, 'leaf.csr');
  const crtPath = path.join(tmp, 'leaf.crt');
  const extPath = path.join(tmp, 'leaf.ext');
  const cnfPath = path.join(tmp, 'leaf.cnf');
  try {
    fs.writeFileSync(cnfPath, ['[req]', 'distinguished_name=dn', 'prompt=no', '[dn]', `CN=${host}`].join('\n') + '\n');
    fs.writeFileSync(extPath, [
      'subjectAltName=DNS:' + host,
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth'
    ].join('\n') + '\n');

    openssl(['genrsa', '-out', keyPath, '2048']);
    openssl(['req', '-new', '-key', keyPath, '-out', csrPath, '-config', cnfPath]);
    openssl(['x509', '-req', '-in', csrPath, '-CA', cc, '-CAkey', ck, '-CAcreateserial',
      '-out', crtPath, '-days', '825', '-extfile', extPath]);

    const leaf = { key: fs.readFileSync(keyPath, 'utf8'), cert: fs.readFileSync(crtPath, 'utf8') };
    _leafCache.set(host, leaf);
    return leaf;
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) {}
  }
}

function caCertPem() { return fs.readFileSync(caCertPath(), 'utf8'); }
function clearCache() { _leafCache.clear(); }

module.exports = { ensureCA, mintLeaf, caCertPem, caDir, caCertPath, caKeyPath, clearCache };
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `node test/ca.test.js`
Expected: `5 passed, 0 failed`. (Requires `openssl` on PATH — present on macOS by default.)

- [ ] **Step 5: Register the test and commit**

Append ` && node test/ca.test.js` to `package.json`'s `test` script.

```bash
git add src/ca.js test/ca.test.js package.json
git commit -m "feat: local CA + per-host leaf minting via openssl"
```

---

## Task 6: Per-CLI `inspection` field in core state

**Files:**
- Modify: `src/core.js`
- Test: `test/core.test.js` (extend)

- [ ] **Step 1: Add a failing test**

Open `test/core.test.js` and find the existing `ok(...)` helper and the access-rule section. Append these assertions near the other access-rule tests (anywhere a fresh CLI name is safe to use), before the file's final summary/`process.exit`:
```js
// --- inspection tri-state ---
core.ensureAccessRule('stripe');
ok('inspection defaults to off', core.getAccessRule('stripe').inspection === 'off');
core.setInspection('stripe', 'strict');
ok('inspection set to strict', core.getAccessRule('stripe').inspection === 'strict');
ok('inspection survives a proxy mode change', (() => {
  core.requireProxyApproval('stripe', { by: 'test' });
  return core.getAccessRule('stripe').inspection === 'strict';
})());
let threw = false;
try { core.setInspection('stripe', 'bogus'); } catch (e) { threw = true; }
ok('invalid inspection rejected', threw);
```

If `test/core.test.js` ends with `console.log(\`\n${pass} passed...`)` and `process.exit`, insert the block immediately above that.

- [ ] **Step 2: Run to verify it fails**

Run: `node test/core.test.js`
Expected: FAIL on `inspection defaults to off` (field undefined) and `core.setInspection is not a function`.

- [ ] **Step 3: Implement in `src/core.js`**

Add the valid set near the other `VALID_*` constants (after `const VALID_PROXY = ...` around line 9):
```js
const VALID_INSPECTION = new Set(['off', 'strict', 'lenient']);
```

In `ensureAccessRule`, add `inspection` to the created rule object (inside the `if (!s.accessRules[cli])` block, alongside `proxy:`):
```js
        inspection: opts.inspection || 'off',
```

In `_setProxy`, the `prev` fallback object and the written `s.accessRules[cli] = { ...prev, ... }` already spread `prev`, so `inspection` is preserved automatically — but the inline `prev` default literal omits it. Add `inspection: 'off',` to BOTH inline `prev` default literals (in `_setProxy` and in `setAccessRule`) so a first-ever write still gets the field. Each looks like:
```js
    const prev = s.accessRules[cli] || {
      cli,
      enforcement: 'real',
      direct: 'blocked',
      proxy: 'requires_approval',
      inspection: 'off',
      proxyGrant: null,
      hosts: hostsForCli(cli),
      expandedHosts: expandedHostsForCli(cli)
    };
```

Add the setter near the other access-rule mutators (after `setAccessRule`):
```js
function setInspection(cli, mode) {
  if (!VALID_INSPECTION.has(mode)) throw new Error('invalid_inspection_mode');
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
    const prev = s.accessRules[cli] || { cli, enforcement: 'real', direct: 'blocked', proxy: 'requires_approval', inspection: 'off', proxyGrant: null, hosts: hostsForCli(cli), expandedHosts: expandedHostsForCli(cli) };
    s.accessRules[cli] = { ...prev, cli, inspection: mode, updatedAt: now() };
    return s.accessRules[cli];
  });
}
```

Export it — add `setInspection` to the `module.exports` access-rule line:
```js
  grantProxyAccess, denyProxyGrant, requireProxyApproval, askHumanApproval, setAccessRule, setInspection, proxyGrantActive,
```

- [ ] **Step 4: Run to verify it passes**

Run: `node test/core.test.js`
Expected: all prior tests still pass, plus the 4 new inspection assertions.

- [ ] **Step 5: Commit**

```bash
git add src/core.js test/core.test.js
git commit -m "feat: per-CLI inspection tri-state (off/strict/lenient) in core state"
```

---

## Task 7: MITM bridge

**Files:**
- Create: `src/mitm.js`
- Test: `test/mitm.test.js`

- [ ] **Step 1: Write the failing test**

Create `test/mitm.test.js`:
```js
// MITM bridge — terminate the client's TLS with a KEYRING-minted leaf, parse the request, run a
// decision hook, and either relay upstream or return 403. Uses a local HTTPS upstream whose cert is
// also minted from the KEYRING CA, and points the bridge's upstream verification at that CA.
const os = require('os');
const path = require('path');
const fs = require('fs');
const tls = require('tls');
const https = require('https');

const CA_DIR = path.join(os.tmpdir(), 'keyring-mitm-ca-' + Date.now());
process.env.KEYRING_CA_DIR = CA_DIR;

const ca = require('../src/ca');
ca.ensureCA();
// Trust the KEYRING CA for the bridge's upstream connections (corporate-extra-CA feature).
process.env.KEYRING_EXTRA_CA = ca.caCertPath();

const mitm = require('../src/mitm');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

(async () => {
  // 1) A local HTTPS upstream that echoes method+path, with a CA-signed cert for 'localhost'.
  const leaf = ca.mintLeaf('localhost');
  const upstream = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('UPSTREAM ' + req.method + ' ' + req.url);
  });
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const port = upstream.address().port;

  // A net server that hands raw sockets to the bridge, simulating the proxy's CONNECT handoff.
  const net = require('net');
  let decideImpl = async () => ({ action: 'allow' });
  const front = net.createServer(sock => {
    mitm.bridge(sock, Buffer.alloc(0), '127.0.0.1', port, (req) => decideImpl(req));
  });
  await new Promise(r => front.listen(0, '127.0.0.1', r));
  const frontPort = front.address().port;

  // helper: open a TLS connection THROUGH the bridge (servername 'localhost' so the leaf matches),
  // trusting the KEYRING CA, and issue one request.
  function request(method, path, body) {
    return new Promise((resolve, reject) => {
      const raw = net.connect(frontPort, '127.0.0.1', () => {
        const t = tls.connect({ socket: raw, servername: 'localhost', ca: ca.caCertPem() }, () => {
          const payload = body || '';
          t.write(`${method} ${path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nConnection: close\r\n\r\n${payload}`);
        });
        let data = '';
        t.on('data', c => data += c.toString());
        t.on('end', () => resolve(data));
        t.on('error', reject);
      });
      raw.on('error', reject);
    });
  }

  // allow -> request reaches the upstream
  decideImpl = async () => ({ action: 'allow' });
  const allowed = await request('GET', '/v1/ping');
  ok('allow -> upstream reached', /200/.test(allowed) && /UPSTREAM GET \/v1\/ping/.test(allowed));

  // block -> synthetic 403, upstream NOT reached
  decideImpl = async () => ({ action: 'block', reason: 'test_block' });
  const blocked = await request('DELETE', '/v1/db');
  ok('block -> 403 returned', /403/.test(blocked) && /KEYRING blocked/.test(blocked) && !/UPSTREAM/.test(blocked));

  // the decision hook sees the real method + path
  let seen = null;
  decideImpl = async (req) => { seen = req; return { action: 'allow' }; };
  await request('POST', '/v1/refunds', 'amount=4200');
  ok('hook sees method/path/body', seen && seen.method === 'POST' && seen.path === '/v1/refunds' && seen.body.toString() === 'amount=4200');

  upstream.close(); front.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL harness:', e.message); console.log('\n0 passed, 1 failed'); process.exit(1); });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `node test/mitm.test.js`
Expected: throws `Cannot find module '../src/mitm'`.

- [ ] **Step 3: Write the implementation**

Create `src/mitm.js`:
```js
// MITM bridge — the TLS termination engine. Given the client socket from a CONNECT and the target
// host, KEYRING:
//   1. presents a minted leaf cert and terminates the client's TLS (KEYRING is the TLS server),
//   2. parses each decrypted HTTP/1.1 request with an in-process http.Server,
//   3. asks a decision hook what to do (allow / block),
//   4. on allow, re-originates the request to the real upstream over a fresh TLS connection
//      (advertising only http/1.1) and streams the response back; on block, returns a 403.
// It owns ONLY socket/TLS/relay plumbing — never policy. The decision hook returns
// { action: 'allow'|'block', reason?, onComplete?(meta) }.
const tls = require('tls');
const http = require('http');
const https = require('https');
const fs = require('fs');
const ca = require('./ca');

const BODY_CAP = parseInt(process.env.KEYRING_BODY_CAP || String(1024 * 1024), 10);

// Optional extra CA(s) to trust for upstream connections (e.g. a corporate root). Appended to the
// system roots, never replacing them. Also used by the test harness to trust a CA-signed upstream.
function upstreamCa() {
  if (!process.env.KEYRING_EXTRA_CA) return undefined;
  try { return [...tls.rootCertificates, fs.readFileSync(process.env.KEYRING_EXTRA_CA, 'utf8')]; }
  catch (e) { return undefined; }
}

function bridge(clientSocket, head, host, port, onRequest) {
  let leaf;
  try { leaf = ca.mintLeaf(host); }
  catch (e) { try { clientSocket.destroy(); } catch (_) {} return; }

  // We were handed the raw socket post-CONNECT; the caller already sent (or will send) the
  // "200 Connection Established" line. Terminate TLS as the server.
  const ctx = tls.createSecureContext({ key: leaf.key, cert: leaf.cert });
  if (head && head.length) clientSocket.unshift(head);
  const tlsClient = new tls.TLSSocket(clientSocket, { isServer: true, secureContext: ctx });
  tlsClient.on('error', () => { try { clientSocket.destroy(); } catch (e) {} });

  const parser = http.createServer();
  parser.on('request', (req, res) => {
    const chunks = []; let size = 0; let truncated = false;
    req.on('data', c => { size += c.length; if (size <= BODY_CAP) chunks.push(c); else truncated = true; });
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      let verdict;
      try { verdict = await onRequest({ method: req.method, path: req.url, headers: req.headers, body, truncated }); }
      catch (e) { verdict = { action: 'block', reason: 'decision_error' }; }

      if (!verdict || verdict.action !== 'allow') {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('KEYRING blocked this request: ' + ((verdict && verdict.reason) || 'not approved') + '\n');
        return;
      }

      const headers = { ...req.headers };
      const upstreamReq = https.request({
        host, port, method: req.method, path: req.url, headers,
        servername: host, ALPNProtocols: ['http/1.1'], ca: upstreamCa()
      }, upstreamRes => {
        res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
        upstreamRes.pipe(res);
        if (typeof verdict.onComplete === 'function') {
          let bytes = 0;
          upstreamRes.on('data', c => bytes += c.length);
          upstreamRes.on('end', () => { try { verdict.onComplete({ status: upstreamRes.statusCode, size: bytes }); } catch (e) {} });
        }
      });
      upstreamReq.on('error', () => {
        if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('KEYRING upstream error\n'); }
      });
      if (body.length) upstreamReq.write(body);
      upstreamReq.end();
    });
  });

  parser.emit('connection', tlsClient);
}

module.exports = { bridge, BODY_CAP };
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `node test/mitm.test.js`
Expected: `3 passed, 0 failed`.

- [ ] **Step 5: Register the test and commit**

Append ` && node test/mitm.test.js` to `package.json`'s `test` script.

```bash
git add src/mitm.js test/mitm.test.js package.json
git commit -m "feat: MITM bridge (TLS terminate, parse, decide, relay/403)"
```

---

## Task 8: Wire inspection into the proxy

**Files:**
- Modify: `src/proxy.js`
- Test: `test/proxy-inspect.test.js`

This task adds the branch that routes guarded+inspected CONNECTs through the MITM bridge, runs `extract → payload-policy → trust` in the decision hook, and (for `lenient`) falls back to the existing host-level tunnel when interception can't apply. The existing `test/proxy.test.js` (host-level behavior) must stay green.

- [ ] **Step 1: Write the failing integration test**

Create `test/proxy-inspect.test.js`:
```js
// Inspection path — a guarded CLI with inspection=strict routes through MITM and decides on the
// decoded action. Reads pass, destructive holds for a human, an explicit deny returns 403.
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const https = require('https');

const CA_DIR = path.join(os.tmpdir(), 'keyring-proxyinspect-ca-' + Date.now());
process.env.KEYRING_CA_DIR = CA_DIR;
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-proxyinspect-state-' + Date.now() + '.json');
const PROXY_PORT = 18081;
process.env.KEYRING_PROXY_PORT = String(PROXY_PORT);
process.env.KEYRING_TASK = 'default';
process.env.KEYRING_APPROVAL_TIMEOUT = '4000';
for (const k of ['SLACK_BOT_TOKEN', 'SLACK_APPROVAL_CHANNEL', 'KEYRING_DASHBOARD_URL']) if (process.env[k] == null) process.env[k] = '';

const ca = require('../src/ca');
ca.ensureCA();
process.env.KEYRING_EXTRA_CA = ca.caCertPath();

const core = require('../src/core');
const ap = require('../src/approver');
const trust = require('../src/trust');
require('../src/proxy');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

function waitForPort(port, tries = 50) {
  return new Promise((resolve, reject) => {
    const attempt = n => {
      const s = net.connect(port, '127.0.0.1');
      s.on('connect', () => { s.destroy(); resolve(); });
      s.on('error', () => { s.destroy(); n <= 0 ? reject(new Error('proxy never listened')) : setTimeout(() => attempt(n - 1), 50); });
    };
    attempt(tries);
  });
}

// Issue an HTTPS request to `host` THROUGH the proxy's CONNECT, trusting the KEYRING CA.
function viaProxy(host, port, method, p, headers) {
  return new Promise((resolve) => {
    const sock = net.connect(PROXY_PORT, '127.0.0.1', () => {
      let req = `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n`;
      for (const [k, v] of Object.entries(headers || {})) req += `${k}: ${v}\r\n`;
      sock.write(req + '\r\n');
    });
    let established = false;
    sock.on('data', function onData(c) {
      if (established) return;
      const s = c.toString();
      if (/^HTTP\/1\.1 200/.test(s)) {
        established = true;
        sock.removeListener('data', onData);
        const t = tls.connect({ socket: sock, servername: host, ca: ca.caCertPem() }, () => {
          t.write(`${method} ${p} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
        });
        let data = '';
        t.on('data', d => data += d.toString());
        t.on('end', () => resolve('TLS:' + data));
        t.on('error', () => resolve('TLSERR'));
      } else {
        resolve(s); // proxy refused the CONNECT (e.g. 403)
      }
    });
    sock.on('error', () => resolve('ERROR'));
    sock.setTimeout(3500, () => { sock.destroy(); resolve('TIMEOUT'); });
  });
}

(async () => {
  // Upstream HTTPS server with a CA-signed cert for 'inspect.test'.
  const leaf = ca.mintLeaf('inspect.test');
  const upstream = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => { res.writeHead(200); res.end('UP ' + req.method); });
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const uport = upstream.address().port;
  const HOST = 'inspect.test';
  const H = { 'x-keyring-cli': 'stripe', 'x-keyring-agent': 'agent-test' };

  core.createTask('default');
  core.ensureAccessRule('stripe');
  core.requireProxyApproval('stripe', { by: 'test' }); // mode: ask_valiron
  core.setInspection('stripe', 'strict');
  await waitForPort(PROXY_PORT);

  // map the test host onto the 'stripe' cli + the upstream port via headers; the proxy infers cli
  // from x-keyring-cli, and connects to host:port from the CONNECT line.

  // 1) trusted agent + a READ -> allowed through, upstream reached
  trust.evaluate = async () => ({ action: 'auto', tier: 'AAA', risk: 'GREEN', route: 'prod' });
  const r1 = await viaProxy(HOST, uport, 'GET', '/v1/charges/ch_1', H);
  ok('inspect: trusted read -> upstream', /UP GET/.test(r1));

  // 2) trusted agent + a DELETE (destructive) -> held for a human; approve mid-flight
  const held = viaProxy(HOST, uport, 'DELETE', '/v1/customers/cus_9', H);
  await new Promise(r => setTimeout(r, 700));
  const pend = ap.listPending('default').filter(a => a.cli === 'stripe');
  ok('inspect: destructive holds for human', pend.length === 1);
  if (pend.length) ap.resolve(pend[pend.length - 1].id, 'approved', 'dashboard-tester');
  ok('inspect: held destructive tunnels after approval', /UP DELETE/.test(await held));

  upstream.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL harness:', e.message); console.log('\n0 passed, 1 failed'); process.exit(1); });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `node test/proxy-inspect.test.js`
Expected: FAIL — without the inspection branch the proxy raw-tunnels the CONNECT, so the client TLS handshake has no KEYRING leaf to terminate against and the requests don't behave as asserted.

- [ ] **Step 3: Add the inspection branch to `src/proxy.js`**

At the top of `src/proxy.js`, add requires alongside the existing ones (after `const trust = require('./trust');`):
```js
const mitm = require('./mitm');
const extract = require('./extract');
const payloadPolicy = require('./payload-policy');
```

In the `server.on('connect', ...)` handler, locate step 4b/5 — after the kill-switch check (step 2), the deny check (step 3), the allow check (step 4), and the approval-window check (step 4b), but BEFORE step 5's `humanOnly`/trust evaluation. Insert the inspection branch there:
```js
  // 4c) Payload inspection — if this CLI is set to inspect, terminate TLS and decide on the
  // decoded action rather than the host alone. 'strict' fails closed when uninspectable;
  // 'lenient' falls back to the host-level path below.
  if (accessRule.inspection === 'strict' || accessRule.inspection === 'lenient') {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-agent: keyring\r\n\r\n');
    const onRequest = async (parsed) => {
      const descriptor = extract.extract(cli, parsed);
      const decision = accessRule.proxy === 'ask_human'
        ? { action: 'human' }
        : await trust.evaluate(agentId, { chain: process.env.VALIRON_CHAIN });
      const verdict = payloadPolicy.decide(descriptor, { trust: decision, rule: accessRule });
      const meta = { agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route, action: descriptor.action, target: descriptor.target, httpMethod: parsed.method, path: parsed.path };

      if (verdict.action === 'allow') {
        return { action: 'allow', onComplete: ({ status, size }) => core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: verdict.reason, status, size, ...meta }) };
      }
      if (verdict.action === 'block') {
        core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: verdict.reason, ...meta });
        return { action: 'block', reason: verdict.reason };
      }
      // human -> create/await an approval enriched with the action.
      const recent = core.getAudit(TASK);
      const ctx = {
        cli, host, taskId: TASK, invoker: process.env.SUDO_USER || process.env.USER || undefined,
        recentApproved: recent.filter(e => e.decision === 'allowed').length,
        recentDenied: recent.filter(e => e.decision === 'denied').length,
        dashboardUrl: dashboardUrl(), approvalMode: 'inspect',
        action: descriptor.action, target: descriptor.target, httpMethod: parsed.method, path: parsed.path,
        trust: meta
      };
      const pending = ap.createPending(TASK, host, { cli, agentId: agentId || undefined, action: descriptor.action, target: descriptor.target, method: parsed.method, path: parsed.path });
      slack.notify(pending, ctx).then(r => { if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts); }).catch(() => {});
      process.stderr.write(`\n[KEYRING] approval needed: ${pending.id}  agent=${agentId || '?'} cli=${cli} action=${descriptor.action} ${parsed.method} ${parsed.path}\n          approve:  keyring approve --id ${pending.id}\n`);
      if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
      const result = await ap.waitFor(pending.id, TIMEOUT);
      if (slack.isEnabled()) {
        const full = ap.getApproval(pending.id), tgt = full && full.slack;
        if (tgt && tgt.channel && tgt.ts) slack.update(tgt, pending, result.status === 'approved' ? 'approved' : 'denied', result.approver || 'unknown', ctx).catch(() => {});
      }
      if (result.status === 'approved') {
        core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'approved', approver: result.approver, ...meta });
        return { action: 'allow', onComplete: () => {} };
      }
      core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'approval_denied', approver: result.approver, ...meta });
      return { action: 'block', reason: 'not_approved' };
    };
    return mitm.bridge(clientSocket, head, host, port, onRequest);
  }
```

Note: the `lenient` fallback for *uninspectable* traffic is handled inside `mitm.bridge` failing the client handshake; for the MVP, `lenient` still attempts interception and only the failed-handshake case differs operationally. The host-level path (steps 5+) remains the code below for `inspection: 'off'`.

- [ ] **Step 4: Run both proxy tests**

Run: `node test/proxy.test.js && node test/proxy-inspect.test.js`
Expected: the host-level suite still reports all PASS, and the inspect suite reports `3 passed, 0 failed`.

- [ ] **Step 5: Register the test and commit**

Append ` && node test/proxy-inspect.test.js` to `package.json`'s `test` script.

Run: `npm test 2>&1 | tail -5` — full suite green.

```bash
git add src/proxy.js test/proxy-inspect.test.js package.json
git commit -m "feat: route guarded+inspected CONNECTs through MITM payload policy"
```

---

## Task 9: CLI command + helper keychain install

**Files:**
- Modify: `bin/keyring-helper` (add `ca-setup` / `ca-uninstall`)
- Modify: `src/cli.js` (add `guard inspect`; call helper `ca-setup` after `install`)
- Test: manual verification (keychain ops need root; not unit-tested)

**Why a single privileged `ca-setup`:** in installed mode the proxy runs as the unprivileged `keyring-proxy` user and must read the CA *key* to mint leaves at runtime. So the CA must live in `/var/lib/keyring/ca` owned by `keyring-proxy` (key `0600`, cert `0644`). All of that — generate + chown + keychain-install — is privileged, so it belongs in one helper subcommand rather than split between the user-context CLI (`ca.js`) and the helper. `ca.js` is still used unchanged in demo/fallback mode (no install), where it writes to `~/.keyring/ca`.

- [ ] **Step 1: Add the `ca-setup` helper subcommand**

In `bin/keyring-helper`, add these `case` arms alongside the existing ones (e.g. after the `jail-status)` arm). They reuse the existing `j_ok`/`j_err`/`log` helpers and the `PROXY_USER`/`PROXY_GROUP` vars defined at the top of the file:
```bash
  ca-setup)
    ca_dir="/var/lib/keyring/ca"
    cert="$ca_dir/keyring-ca.crt"
    key="$ca_dir/keyring-ca.key"
    cnf="$ca_dir/ca-openssl.cnf"
    mkdir -p "$ca_dir"
    if [[ ! -f "$cert" || ! -f "$key" ]]; then
      command -v openssl >/dev/null 2>&1 || j_err "openssl_not_found"
      printf '%s\n' \
        '[req]' 'distinguished_name=dn' 'x509_extensions=v3_ca' 'prompt=no' \
        '[dn]' 'CN=KEYRING Local CA' 'O=KEYRING' \
        '[v3_ca]' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' > "$cnf"
      openssl req -x509 -newkey rsa:2048 -nodes -keyout "$key" -out "$cert" -days 3650 -config "$cnf" >/dev/null 2>&1 || j_err "ca_generate_failed"
    fi
    # The runtime proxy (keyring-proxy) must be able to read the key to mint leaves.
    ensure_proxy_user
    chown -R "$PROXY_USER:$PROXY_GROUP" "$ca_dir" 2>/dev/null || true
    chmod 700 "$ca_dir"; chmod 600 "$key"; chmod 644 "$cert"
    security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$cert" >/dev/null 2>&1 || j_err "keychain_add_failed"
    log "ca-setup dir=$ca_dir"
    j_ok "\"cert\":\"$cert\",\"installed\":true"
    ;;

  ca-uninstall)
    security delete-certificate -c "KEYRING Local CA" /Library/Keychains/System.keychain >/dev/null 2>&1 || true
    rm -rf /var/lib/keyring/ca 2>/dev/null || true
    log "ca-uninstall"
    j_ok "\"removed\":true"
    ;;
```

- [ ] **Step 2: Verify the helper still parses**

Run: `bash -n bin/keyring-helper`
Expected: no output (syntax OK).

- [ ] **Step 3: Add `guard inspect` to the CLI**

In `src/cli.js`, inside `case 'guard': {`, add an `inspect` branch. The mode is the positional after the cli name (`argv[3]`), falling back to `--mode`. Insert before the final `else die(...)` of the guard block:
```js
    } else if (sub === 'inspect') {
      const name = arg2();
      const mode = (argv[3] && !argv[3].startsWith('--')) ? argv[3] : flags.mode;
      if (!name || !mode) die('usage: keyring guard inspect <cli> <off|strict|lenient>');
      try { ok({ cli: name, inspection: core.setInspection(name, String(mode)).inspection }); }
      catch (e) { die(e.message === 'invalid_inspection_mode' ? 'mode must be off|strict|lenient' : e.message); }
```
Then extend the guard usage string in the final `else die(...)` to mention `inspect`:
```js
    } else die('usage: keyring guard add|list|set|remove|inspect <cli> [--mode ...]');
```

- [ ] **Step 4: Call `ca-setup` after a successful `install`**

In `src/cli.js`, the `case 'install': {` block ends with `process.exit(r.status === null ? 1 : r.status);`. Replace that final exit so a successful bootstrap is followed by CA setup:
```js
    if (r.status === 0) {
      const cr = helper('ca-setup');
      if (cr && cr.ok) console.log('[KEYRING] interception CA generated + installed into System keychain');
      else console.log('[KEYRING] CA setup skipped: ' + ((cr && cr.error) || 'unknown') + ' (run `sudo keyring install` again, or set inspection off)');
    }
    process.exit(r.status === null ? 1 : r.status);
```
(`helper(...)` is the existing wrapper that shells `sudo -n HELPER <args>` and returns `{ ok, error }`.)

- [ ] **Step 5: Manual verification**

`guard inspect` is verifiable without root:
```bash
node bin/keyring guard add stripe
node bin/keyring guard inspect stripe strict   # -> {"cli":"stripe","inspection":"strict"}
node bin/keyring guard inspect stripe bogus    # -> "error: mode must be off|strict|lenient", exit 1
```
The privileged CA path is exercised under `sudo keyring install` on a real macOS box and confirmed with:
```bash
security find-certificate -c "KEYRING Local CA" /Library/Keychains/System.keychain   # prints the cert
sudo -u keyring-proxy test -r /var/lib/keyring/ca/keyring-ca.key && echo "proxy can read CA key"
```
Expected: the cert is present in the System keychain and the `keyring-proxy` user can read the CA key (so leaf minting will work at runtime).

- [ ] **Step 6: Commit**

```bash
git add bin/keyring-helper src/cli.js
git commit -m "feat: keyring guard inspect + privileged CA setup (gen+chown+keychain)"
```

---

## Task 10: Enrich Slack + dashboard + audit with the action

**Files:**
- Modify: `src/slack.js`
- Modify: `public/dashboard.html`
- Test: `test/slack.test.js` (extend) + manual dashboard check

- [ ] **Step 1: Add a failing Slack test**

In `test/slack.test.js`, find where it builds approval blocks (it tests `approvalBlocks`/link generation). Add an assertion that a context carrying an `action` renders it. If `approvalBlocks` is exported, append before the summary:
```js
// action context is rendered in the approval card
const slackmod = require('../src/slack');
if (typeof slackmod.approvalBlocks === 'function') {
  const blocks = slackmod.approvalBlocks({ id: 'ap_x', host: 'inspect.test' }, { cli: 'stripe', action: 'delete:customers', target: 'cus_9', httpMethod: 'DELETE', path: '/v1/customers/cus_9' });
  const text = JSON.stringify(blocks);
  ok('slack card shows the action', text.includes('delete:customers') || text.includes('DELETE /v1/customers/cus_9'));
}
```
If `approvalBlocks` is NOT currently exported, add it to `module.exports` in `src/slack.js` first.

- [ ] **Step 2: Run to verify it fails**

Run: `node test/slack.test.js`
Expected: FAIL on `slack card shows the action`.

- [ ] **Step 3: Render the action in `src/slack.js`**

In `approvalBlocks(pending, ctx)`, after the existing `elements.push(...)` for host/invoker, add an action line when present:
```js
  if (ctx.action) {
    const tgt = ctx.target ? ` \`${ctx.target}\`` : '';
    const verb = ctx.httpMethod && ctx.path ? ` · ${ctx.httpMethod} \`${ctx.path}\`` : '';
    elements.push({ type: 'mrkdwn', text: `*Action* \`${ctx.action}\`${tgt}${verb}` });
  }
```
Also update the main section text to mention the action when present — change the `KEYRING is holding a call from ...` section to include `ctx.action` if set:
```js
  const actionLine = ctx.action ? ` to *${ctx.action}*` : '';
```
and use `${actionLine}` in the section `text` template (insert after the host mention). Ensure `approvalBlocks` is exported.

- [ ] **Step 4: Run to verify it passes**

Run: `node test/slack.test.js`
Expected: all prior Slack tests pass, plus `slack card shows the action`.

- [ ] **Step 5: Show the action in the dashboard**

In `public/dashboard.html`, find where Pending Approvals rows and Activity rows are rendered (search for the field names used for a pending record, e.g. `host` / `cli`). For each pending/audit row, render `record.action` (and `record.target`) when present — e.g. add a cell/line:
```js
// inside the pending row template (match the existing string/DOM-building style):
(p.action ? `<span class="action">${p.action}${p.target ? ' · ' + p.target : ''}</span>` : '')
```
and similarly include `e.action` in the Activity row when present. Keep the existing markup style (the file builds rows as template strings); add the action next to the host.

- [ ] **Step 6: Manual dashboard verification**

Run the demo and trigger an inspected approval, then confirm the action shows:
```bash
npm run setup
node bin/keyring guard inspect stripe strict
# drive an inspected DELETE through the proxy (or AUTO=1 demo), open http://localhost:3000
```
Expected: the Pending Approvals entry shows the decoded action (e.g. `delete:customers · cus_9`), not just the host. Then `npm run stop`.

- [ ] **Step 7: Commit**

```bash
git add src/slack.js public/dashboard.html test/slack.test.js
git commit -m "feat: surface decoded action in Slack card, dashboard, and audit"
```

---

## Task 11: Honest latency copy + capability docs

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Scope the latency claim and document inspection**

In `README.md`, add a short "Payload inspection (optional)" subsection near "Trust policy" / "Commands". Include:
- what `keyring guard inspect <cli> <off|strict|lenient>` does;
- that inspection requires `sudo keyring install` (CA into the System keychain) and the `openssl` CLI;
- the tri-state semantics (off = host-level as before; strict = fail-closed when uninspectable; lenient = host-gate fallback);
- a note that interception adds per-request overhead beyond the pass-through path (so any "<2ms" figure applies to non-inspected traffic).

Add to the Commands block:
```
guard inspect <cli> <off|strict|lenient>                    decode payloads & gate on the action
```

- [ ] **Step 2: Verify the suite is still green**

Run: `npm test 2>&1 | grep -E "passed|failed"`
Expected: every line reports `N passed, 0 failed`.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: document guard inspect + scope latency claim to pass-through"
```

---

## Self-Review Notes (for the implementer)

- **Spec coverage:** Task 1 = payload policy + thresholds; Tasks 2–4 = extractor framework (generic/stripe/aws); Task 5 = CA + openssl leaf minting; Task 6 = `inspection` tri-state; Task 7 = MITM bridge (Approach A: `http.Server` over decrypted socket, ALPN http/1.1, body cap, upstream extra-CA); Task 8 = proxy integration + approval/audit enrichment; Task 9 = keychain CA install + `guard inspect`; Task 10 = Slack/dashboard/audit action surfacing; Task 11 = honest latency copy. Non-goals (HTTP/2, WebSocket bodies, response-body policy, YAML, non-macOS) are intentionally absent.
- **`lenient` fallback for uninspectable traffic:** the MVP implements `strict`/`lenient` as "attempt interception"; the operational difference (host-gate vs fail-closed when a client pins certs / speaks non-http1.1) lands as the bridge's handshake-failure path. A follow-up may detect ALPN/handshake failure inside `mitm.bridge` and invoke a host-level fallback callback for `lenient`. Flagged here so it isn't mistaken for a gap.
- **Consistency:** descriptor shape `{ cli, action, target, fields, risk }` is identical across Tasks 1–4, 8, 10. `decide(descriptor, { trust, rule })` signature matches between Task 1 and Task 8. `ca.ensureCA()/mintLeaf()/caCertPem()/caCertPath()` names match between Tasks 5, 7, 8. `core.setInspection` matches between Tasks 6, 8, 9.
- **CONNECT/200 ownership:** `mitm.bridge` NEVER writes the `200 Connection Established` line — it assumes TLS starts immediately on the socket it's handed. The *caller* writes the 200 when there was a real CONNECT (Task 8's proxy branch does, before calling `bridge`). Task 7's test connects raw (no CONNECT) so no 200 is written. Don't add a 200 write inside `bridge`, or the proxy path will send it twice and corrupt the TLS handshake.
- **`amountLimit` is honored but not yet CLI-settable:** `payload-policy.decide` reads `rule.amountLimit` (Task 1) and the proxy passes the access rule through (Task 8), so threshold gating works the moment the field is set. A `keyring guard limit <cli> --amount <n>` command to set it from the CLI is a deliberate fast-follow, not part of this MVP — until then the "amount < $5k" rule is exercised only in tests / by editing state. Call this out when updating README so the capability isn't over-claimed.
- **Test registration:** package.json gains `payload-policy`, `extract`, `ca`, `mitm`, `proxy-inspect` (5 files); `core` and `slack` tests are extended in place.
