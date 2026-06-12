// KEYRING core state: tasks (agent binding + kill-switch), guarded CLIs (the access rules),
// registered agents, trust snapshots, behavioral ledger, audit, runtime config.
const crypto = require('crypto');
const { load, update } = require('./store');
const now = () => Date.now();
// How long a single human approval keeps letting a CLI's follow-up burst through (e.g. the
// poll loop railway/gh run during an interactive login) before the gate reasserts.
const DEFAULT_APPROVAL_WINDOW_MS = parseInt(process.env.KEYRING_APPROVAL_WINDOW_MS || '120000', 10);
const VALID_DIRECT = new Set(['blocked', 'unblocked']);
const VALID_PROXY = new Set(['requires_approval', 'ask_valiron', 'ask_human', 'allowed', 'denied']);
const VALID_INSPECTION = new Set(['off', 'strict', 'lenient']);
const VALID_MACHINE_MODES = new Set(['off', 'learning', 'observing', 'governing']);
const MACHINE_LEARNING_MS = parseInt(process.env.KEYRING_MACHINE_LEARNING_MS || String(30 * 60 * 1000), 10);
const MODE_ACCESS_PATCHES = {
  deny: { proxy: 'denied', direct: 'blocked' },
  block: { proxy: 'denied', direct: 'blocked' },
  ask: { proxy: 'requires_approval', direct: 'blocked' },
  ask_valiron: { proxy: 'requires_approval', direct: 'blocked' },
  ask_human: { proxy: 'ask_human', direct: 'blocked' },
  allow: { proxy: 'allowed', direct: 'unblocked' }
};

const SYSTEM_PROCESS_NAMES = new Set([
  'apsd', 'cfnetworkagent', 'mDNSResponder', 'nsurlsessiond', 'softwareupdated',
  'trustd', 'cloudd', 'bird', 'accountsd', 'rapportd', 'locationd'
]);
const MODEL_API_HOSTS = [
  'api.anthropic.com',
  'api.openai.com',
  'api.groq.com',
  'api.mistral.ai',
  'api.perplexity.ai',
  'api.cohere.ai',
  'api.x.ai',
  'api.openrouter.ai',
  'openrouter.ai',
  'generativelanguage.googleapis.com'
];

function basename(p) {
  const s = String(p || '').replace(/\/+$/, '');
  return s.split(/[\\/]/).filter(Boolean).pop() || '';
}
function sourceProcessName(ev = {}) {
  return String(ev.processName || ev.name || basename(ev.executablePath) || 'unattributed').trim();
}
function isSystemProcess(name) {
  return SYSTEM_PROCESS_NAMES.has(String(name || '').trim());
}
function modelApiHost(host) {
  return MODEL_API_HOSTS.some(p => coveredBy(p, host));
}
function sourceFingerprint(ev = {}) {
  const parent = Array.isArray(ev.parentChain) ? ev.parentChain.join('>') : String(ev.parentChain || '');
  return [
    String(ev.executablePath || ''),
    ev.signingIdentity ? String(ev.signingIdentity) : 'unsigned',
    String(ev.binaryHash || ''),
    parent
  ].join('\0');
}
function sourceIdFor(ev = {}) {
  return 'src_' + crypto.createHash('sha256').update(sourceFingerprint(ev)).digest('hex').slice(0, 8);
}
// Capture-plane heartbeat lives in memory, not the store: a beat is a liveness claim,
// and a liveness claim that survives a restart on disk would be a lie.
const CAPTURE_BEAT_TTL_MS = 15000;
let _captureBeat = null;
function recordCaptureBeat(method, ts) {
  _captureBeat = { method: String(method || 'watcher'), ts: ts == null ? now() : Number(ts) };
  return getMachineState();
}
function captureState(m = {}) {
  // strongest plane wins: system-proxy is configuration-attached (networksetup succeeded),
  // the watcher is liveness-attached (recent beat). Neither ⇒ none, and the UI says so.
  if (m.systemProxy && m.systemProxy.on) return { method: 'system-proxy', since: m.systemProxy.since || null };
  if (!_captureBeat || now() - _captureBeat.ts > CAPTURE_BEAT_TTL_MS) return null;
  return { method: _captureBeat.method, lastBeat: _captureBeat.ts };
}
function defaultMachineState(s = {}) {
  const m = s.machine || {};
  const until = m.learningUntil || null;
  return {
    mode: m.mode || 'off',
    learning: until ? { until } : null,
    suspended: m.suspended || null,
    route: m.route || 'pf',
    attributionMethod: m.attributionMethod || 'socket-lookup',
    systemProxy: m.systemProxy && m.systemProxy.on ? m.systemProxy : null,
    capture: captureState(m) // null ⇒ no capture plane attached; the UI must say so
  };
}
function normalizeMachineMode(mode) {
  const m = String(mode || '').trim().toLowerCase();
  if (!VALID_MACHINE_MODES.has(m)) throw new Error('invalid_machine_mode');
  return m;
}

// --- tasks (used to bind an agent identity to a proxy session + act as a kill-switch) ---
function createTask(id, ttlSec) {
  return update(s => {
    s.tasks[id] = { id, status: 'active', createdAt: now(), exp: ttlSec ? now() + ttlSec * 1000 : null };
    return s.tasks[id];
  });
}
function cancelTask(id) {
  return update(s => { if (s.tasks[id]) s.tasks[id].status = 'cancelled'; return s.tasks[id]; });
}
function getTask(id) {
  const t = load().tasks[id];
  if (t && t.status === 'active' && t.exp && now() > t.exp) return { ...t, status: 'expired' };
  return t;
}
function setTaskAgent(taskId, agentId) {
  return update(s => { if (s.tasks[taskId]) s.tasks[taskId].agentId = agentId; return s.tasks[taskId]; });
}

// --- host <-> CLI knowledge (lets the proxy attribute traffic to a CLI by destination host) ---
function coveredBy(parent, child) {
  if (parent === child) return true;
  if (parent.startsWith('*.')) {
    const base = parent.slice(2), suf = parent.slice(1);
    if (child === base) return true;
    if (child.endsWith(suf)) return true;
  }
  return false;
}
const DEFAULT_ALLOW_HOSTS = {
  railway: ['*.railway.com', '*.railway.app'],
  gh:      ['api.github.com', 'objects.githubusercontent.com', 'codeload.github.com'],
  aws:     ['*.amazonaws.com'],
  gcloud:  ['*.googleapis.com', '*.googleusercontent.com'],
  doctl:   ['api.digitalocean.com'],
  fly:     ['api.fly.io', '*.fly.dev'],
  heroku:  ['api.heroku.com'],
  vercel:  ['api.vercel.com', '*.vercel.app'],
  netlify: ['api.netlify.com'],
  stripe:  ['api.stripe.com'],
  npm:     ['registry.npmjs.org'],
  openai:  ['api.openai.com'],
  supabase:['*.supabase.co']
};
const DEFAULT_CONFIG_PATHS = {
  railway: ['.railway'],
  gh:      ['.config/gh'],
  aws:     ['.aws'],
  gcloud:  ['.config/gcloud'],
  doctl:   ['.config/doctl'],
  fly:     ['.fly'],
  heroku:  ['.netrc'],
  vercel:  ['.local/share/com.vercel.cli', '.vercel'],
  netlify: ['.config/netlify'],
  stripe:  ['.config/stripe'],
  npm:     ['.npmrc'],
  openai:  ['.config/openai'],
  supabase:['.config/supabase']
};
const DEFAULT_EXPANDED_HOSTS = {
  railway: ['backboard.railway.com', 'backboard.railway.app', 'api.railway.app'],
  gh:      ['api.github.com', 'objects.githubusercontent.com', 'codeload.github.com'],
  aws:     ['ec2.amazonaws.com', 's3.amazonaws.com', 'sts.amazonaws.com'],
  gcloud:  ['compute.googleapis.com', 'iam.googleapis.com', 'storage.googleapis.com', 'cloudresourcemanager.googleapis.com'],
  doctl:   ['api.digitalocean.com'],
  fly:     ['api.fly.io'],
  heroku:  ['api.heroku.com'],
  vercel:  ['api.vercel.com'],
  netlify: ['api.netlify.com'],
  stripe:  ['api.stripe.com'],
  npm:     ['registry.npmjs.org'],
  openai:  ['api.openai.com']
};
function cliForHost(host) {
  if (!host) return undefined;
  for (const [name, patterns] of Object.entries(DEFAULT_ALLOW_HOSTS)) {
    if (patterns.some(p => coveredBy(p, host))) return name;
  }
  return undefined;
}

// --- host -> rule resolution (host-first governance) ---
// A rule governs a host when any of its host patterns covers it. The MOST SPECIFIC pattern wins
// across all rules: an exact host beats a wildcard, a longer pattern beats a shorter one. This
// precedence is a security boundary (an `api.foo.com` rule must beat a `*.foo.com` rule), so it
// is deterministic and tested — never first-match-wins over object iteration order.
function patternScore(pattern, host) {
  if (!coveredBy(pattern, host)) return -1;
  return (pattern === host ? 1000 : 0) + pattern.length;
}
function ruleForHostFromRules(host, rules) {
  if (!host) return null;
  let best = null, bestScore = -1;
  for (const rule of Object.values(rules || {})) {
    for (const p of (rule.hosts || [])) {
      const score = patternScore(p, host);
      if (score > bestScore) { bestScore = score; best = rule; }
    }
  }
  return best;
}
function ruleForHost(host) {
  return ruleForHostFromRules(host, load().accessRules || {});
}
// Accepts bare hostnames, IPv4 literals, and single leading-wildcard patterns ("*.foo.com").
function validHostPattern(p) {
  const s = String(p || '').trim().toLowerCase();
  if (!s || s.length > 253 || s.includes('..')) return false;
  const body = s.startsWith('*.') ? s.slice(2) : s;
  if (!body || body.includes('*')) return false;
  return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(body);
}
// "api.sketchy-saas.com" -> "sketchy-saas": the registrable parent's first label, the name a
// human would call the service. IP literals keep the full address.
function guardNameForHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\*\./, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h.replace(/\./g, '-');
  const parts = h.split('.').filter(Boolean);
  const label = parts.length >= 2 ? parts[parts.length - 2] : parts[0] || '';
  return label.replace(/[^a-z0-9_-]/g, '-') || 'custom';
}
// Create (or extend) a guard. Preset names take their catalog hosts; anything else must bring
// explicit host patterns. Existing guards are extended, not replaced — their gate is untouched.
function addGuard(name, opts = {}) {
  const guard = String(name || '').trim().toLowerCase().replace(/[^a-z0-9_.-]/g, '-');
  if (!guard) throw new Error('invalid_guard_name');
  const hosts = (opts.hosts && opts.hosts.length ? opts.hosts : hostsForCli(guard)).map(h => String(h).trim().toLowerCase()).filter(Boolean);
  if (!hosts.length) throw new Error('hosts_required');
  for (const h of hosts) { if (!validHostPattern(h)) { const e = new Error('invalid_host_pattern'); e.pattern = h; throw e; } }
  const existing = getAccessRule(guard);
  let rule;
  if (existing) {
    rule = setAccessRule(guard, { hosts: [...new Set([...(existing.hosts || []), ...hosts])], by: opts.by, source: opts.source });
  } else {
    rule = ensureAccessRule(guard, {
      hosts, expandedHosts: hosts.filter(h => !h.startsWith('*.')),
      origin: DEFAULT_ALLOW_HOSTS[guard] ? 'preset' : 'custom',
      by: opts.by, source: opts.source
    });
  }
  if (opts.mode) {
    const patch = modeToAccessPatch(opts.mode);
    rule = _setProxy(guard, patch.proxy, { by: opts.by, source: opts.source, durationMs: opts.durationMs });
  }
  return rule;
}
function knownClis() { return Object.keys(DEFAULT_ALLOW_HOSTS); }
function hostsForCli(name) { return DEFAULT_ALLOW_HOSTS[name] || []; }
function expandedHostsForCli(name) { return DEFAULT_EXPANDED_HOSTS[name] || hostsForCli(name).filter(h => !h.startsWith('*.')); }
function defaultAllowHostsForGatedClis(gatedNames) {
  const out = new Set();
  for (const name of gatedNames) {
    for (const host of hostsForCli(name)) out.add(host);
  }
  return [...out];
}
function normalizeMode(mode) {
  const m = String(mode || '').trim().toLowerCase().replace(/-/g, '_');
  if (m === 'block') return 'deny';
  if (m === 'ask') return 'ask_valiron';
  return m;
}
function normalizeProxy(proxy) {
  return proxy === 'ask_valiron' ? 'requires_approval' : proxy;
}
function proxyToMode(proxy) {
  if (proxy === 'denied') return 'deny';
  if (proxy === 'allowed') return 'allow';
  if (proxy === 'ask_human') return 'ask_human';
  return 'ask_valiron';
}
function modeToAccessPatch(mode) {
  const patch = MODE_ACCESS_PATCHES[normalizeMode(mode)];
  if (!patch) throw new Error('invalid_mode');
  return { ...patch };
}

// --- strict CLI gates (macOS shim + jail metadata) ---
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
function listGates() { return Object.values(load().gatedClis || {}); }
function getGate(name) { return (load().gatedClis || {})[name] || null; }
function updateGate(name, patch = {}) {
  return update(s => {
    if (!s.gatedClis || !s.gatedClis[name]) throw new Error('gate_not_found');
    s.gatedClis[name] = { ...s.gatedClis[name], ...patch, updatedAt: now() };
    return s.gatedClis[name];
  });
}
function removeGate(name) {
  return update(s => {
    if (!s.gatedClis || !s.gatedClis[name]) throw new Error('gate_not_found');
    const removed = s.gatedClis[name];
    delete s.gatedClis[name];
    return removed;
  });
}

// --- guarded CLIs (a CLI's security setting: requires_approval | allowed | denied) ---
function ensureAccessRule(cli, opts = {}) {
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
    if (!s.accessRules[cli]) {
      s.accessRules[cli] = {
        cli,
        origin: opts.origin || (DEFAULT_ALLOW_HOSTS[cli] ? 'preset' : 'custom'),
        enforcement: opts.enforcement || 'real',
        direct: opts.direct || 'blocked',
        proxy: opts.proxy || 'requires_approval', // default = "Ask Valiron"
        inspection: opts.inspection || 'off',
        proxyGrant: opts.proxyGrant || null,
        hosts: opts.hosts || hostsForCli(cli),
        expandedHosts: opts.expandedHosts || expandedHostsForCli(cli),
        lastChangedBy: opts.by || 'system',
        lastChangedSource: opts.source || 'system',
        updatedAt: now()
      };
    }
    return s.accessRules[cli];
  });
}
function getAccessRule(cli) { return (load().accessRules || {})[cli] || null; }
function listAccessRules() { return Object.values(load().accessRules || {}); }
function removeAccessRule(cli) {
  return update(s => {
    if (s.accessRules && s.accessRules[cli]) { const r = s.accessRules[cli]; delete s.accessRules[cli]; return r; }
    return null;
  });
}
function _setProxy(cli, proxy, opts = {}) {
  proxy = normalizeProxy(proxy);
  if (!VALID_PROXY.has(proxy)) throw new Error('invalid_proxy_state');
  if (opts.direct && !VALID_DIRECT.has(opts.direct)) throw new Error('invalid_direct_access_state');
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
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
    const proxyGrant = proxy === 'allowed'
      ? {
          grantedBy: opts.by || 'unknown',
          grantedAt: now(),
          source: opts.source || 'unknown',
          exp: Object.prototype.hasOwnProperty.call(opts, 'durationMs') && opts.durationMs != null ? now() + Number(opts.durationMs) : null,
          // the gate this grant suspended — revoke/expiry restores it instead of a hardcoded mode
          revertTo: opts.revertTo || (prev.proxy !== 'allowed' ? prev.proxy : null) || 'requires_approval'
        }
      : null;
    s.accessRules[cli] = {
      ...prev, cli, proxy,
      // "revert now" means NOW: closing a grant can also close the approval window, so the
      // restored gate isn't silently bypassed for another two minutes by an earlier approval.
      approvalWindow: opts.clearWindow ? null : (prev.approvalWindow || null),
      direct: opts.direct || prev.direct || 'blocked',
      enforcement: opts.enforcement || prev.enforcement || 'real',
      hosts: opts.hosts || prev.hosts || hostsForCli(cli),
      expandedHosts: opts.expandedHosts || prev.expandedHosts || expandedHostsForCli(cli),
      proxyGrant,
      lastChangedBy: opts.by || 'unknown',
      lastChangedSource: opts.source || 'unknown',
      updatedAt: now()
    };
    if (!s.audit) s.audit = [];
    s.audit.push({ ts: now(), cli, host: null, decision: proxy === 'denied' ? 'denied' : 'allowed', reason: `set_${proxy}`, approver: opts.by || 'dashboard' });
    if (opts.direct && opts.direct !== prev.direct) {
      s.audit.push({
        ts: now(),
        taskId: opts.taskId || null,
        cli,
        host: null,
        decision: opts.direct === 'blocked' ? 'blocked' : 'unblocked',
        reason: opts.direct === 'blocked' ? 'direct_access_blocked' : 'direct_access_unblocked',
        approver: opts.by || 'unknown',
        source: opts.source || 'unknown'
      });
    }
    if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    return s.accessRules[cli];
  });
}
function grantProxyAccess(cli, opts = {})    { return _setProxy(cli, 'allowed', opts); }
function denyProxyGrant(cli, opts = {})      { return _setProxy(cli, 'denied', opts); }
// Revoke a standing grant: restore the gate it suspended (recorded on the grant itself).
function revokeProxyGrant(cli, opts = {}) {
  const rule = getAccessRule(cli);
  if (!rule || rule.proxy !== 'allowed' || !rule.proxyGrant) return null;
  const revertTo = rule.proxyGrant.revertTo || 'requires_approval';
  return _setProxy(cli, revertTo, { by: opts.by || 'unknown', source: opts.source || 'grant_revoked', clearWindow: true });
}
function requireProxyApproval(cli, opts = {}) { return _setProxy(cli, 'requires_approval', opts); }
function askHumanApproval(cli, opts = {}) { return _setProxy(cli, 'ask_human', opts); }
function setAccessRule(cli, patch = {}) {
  if (patch.direct && !VALID_DIRECT.has(patch.direct)) throw new Error('invalid_direct_access_state');
  if (patch.proxy && !VALID_PROXY.has(patch.proxy)) throw new Error('invalid_proxy_state');
  if (patch.proxy) return _setProxy(cli, normalizeProxy(patch.proxy), patch);
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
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
    const next = {
      ...prev,
      enforcement: patch.enforcement || prev.enforcement,
      direct: patch.direct || prev.direct,
      hosts: patch.hosts || prev.hosts || hostsForCli(cli),
      expandedHosts: patch.expandedHosts || prev.expandedHosts || expandedHostsForCli(cli),
      lastChangedBy: patch.by || prev.lastChangedBy || 'unknown',
      lastChangedSource: patch.source || prev.lastChangedSource || 'unknown',
      updatedAt: now()
    };
    s.accessRules[cli] = next;
    if (patch.direct && patch.direct !== prev.direct) {
      if (!s.audit) s.audit = [];
      s.audit.push({
        ts: now(),
        taskId: patch.taskId || null,
        cli,
        host: null,
        decision: patch.direct === 'blocked' ? 'blocked' : 'unblocked',
        reason: patch.direct === 'blocked' ? 'direct_access_blocked' : 'direct_access_unblocked',
        approver: patch.by || 'unknown',
        source: patch.source || 'unknown'
      });
      if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    }
    return next;
  });
}
function setInspection(cli, mode) {
  if (!VALID_INSPECTION.has(mode)) throw new Error('invalid_inspection_mode');
  return update(s => {
    if (!s.accessRules) s.accessRules = {};
    const prev = s.accessRules[cli] || { cli, enforcement: 'real', direct: 'blocked', proxy: 'requires_approval', inspection: 'off', proxyGrant: null, hosts: hostsForCli(cli), expandedHosts: expandedHostsForCli(cli) };
    s.accessRules[cli] = { ...prev, cli, inspection: mode, updatedAt: now() };
    return s.accessRules[cli];
  });
}
function proxyGrantActive(rule, at = now()) {
  if (!rule || rule.proxy !== 'allowed' || !rule.proxyGrant) return false;
  return rule.proxyGrant.exp == null || Number(rule.proxyGrant.exp) > at;
}

// --- approval windows (the "approve once, gate stays put" grace period) ---
// A human approving a held request opens a short window during which further calls to the same
// guarded CLI pass without re-prompting — so an interactive login's poll loop completes from a
// single approval. This is transient and additive: it never changes the rule's `proxy` mode, and
// once it expires the configured gate (ask_human / ask_valiron) governs again.
function openApprovalWindow(cli, opts = {}) {
  const durationMs = Object.prototype.hasOwnProperty.call(opts, 'durationMs') && opts.durationMs != null
    ? Number(opts.durationMs) : DEFAULT_APPROVAL_WINDOW_MS;
  return update(s => {
    const rule = s.accessRules && s.accessRules[cli];
    if (!rule) return null; // only meaningful for an already-guarded CLI
    rule.approvalWindow = { until: now() + durationMs, by: opts.by || 'human', openedAt: now() };
    rule.updatedAt = now();
    return rule;
  });
}
function approvalWindowActive(rule, at = now()) {
  return !!(rule && rule.approvalWindow && Number(rule.approvalWindow.until) > at);
}

// --- registered agents (the user's own agents) ---
function addAgent(agentId, meta = {}) {
  return update(s => {
    if (!s.agents) s.agents = {};
    const prev = s.agents[agentId] || {};
    s.agents[agentId] = { agentId, name: meta.name || prev.name || agentId, command: meta.command != null ? meta.command : (prev.command || null), addedAt: prev.addedAt || now() };
    return s.agents[agentId];
  });
}
function listAgents() { return Object.values(load().agents || {}); }
function getAgent(agentId) { return (load().agents || {})[agentId] || null; }
function removeAgent(agentId) {
  return update(s => { if (s.agents && s.agents[agentId]) { const a = s.agents[agentId]; delete s.agents[agentId]; return a; } return null; });
}

// --- agent trust snapshots + behavioral ledger (for monitoring) ---
function recordTrust(agentId, trust) {
  if (!agentId) return null;
  return update(s => { if (!s.trust) s.trust = {}; s.trust[agentId] = { ...trust, agentId, updatedAt: now() }; return s.trust[agentId]; });
}
function getTrust(agentId) { return (load().trust || {})[agentId] || null; }
function listTrust() { return Object.values(load().trust || {}); }
function recordBehavior(agentId, ev) {
  if (!agentId) return null;
  return update(s => {
    if (!s.behavior) s.behavior = {};
    if (!s.behavior[agentId]) s.behavior[agentId] = [];
    s.behavior[agentId].push({ ts: now(), ...ev });
    if (s.behavior[agentId].length > 500) s.behavior[agentId] = s.behavior[agentId].slice(-500);
    return ev;
  });
}
function getBehavior(agentId) { return (load().behavior || {})[agentId] || []; }

// --- runtime config + audit ---
function setRuntimeConfig(patch = {}) {
  return update(s => { if (!s.runtimeConfig) s.runtimeConfig = {}; s.runtimeConfig = { ...s.runtimeConfig, ...patch, updatedAt: now() }; return s.runtimeConfig; });
}
function getRuntimeConfig() { return load().runtimeConfig || {}; }
function addAudit(ev) {
  return update(s => { if (!s.audit) s.audit = []; s.audit.push({ ts: now(), ...ev }); if (s.audit.length > 500) s.audit = s.audit.slice(-500); return ev; });
}
function getAudit(taskId) {
  const a = load().audit || [];
  return taskId ? a.filter(e => e.taskId === taskId) : a;
}

// --- machine-wide egress observation (non-jail provenance + source adoption) ---
function getMachineState() { return defaultMachineState(load()); }
function setMachineMode(mode, opts = {}) {
  const m = normalizeMachineMode(mode);
  return update(s => {
    const prev = defaultMachineState(s);
    const learningUntil = m === 'learning'
      ? now() + (opts.durationMs == null ? MACHINE_LEARNING_MS : Number(opts.durationMs))
      : null;
    s.machine = {
      ...(s.machine || {}),
      mode: m,
      learningUntil,
      suspended: opts.suspended === undefined ? prev.suspended : opts.suspended,
      route: opts.route || prev.route || 'pf',
      attributionMethod: opts.attributionMethod || prev.attributionMethod || 'socket-lookup',
      lastChangedBy: opts.by || 'unknown',
      updatedAt: now()
    };
    if (!s.audit) s.audit = [];
    s.audit.push({ ts: now(), decision: 'machine_mode', reason: `machine_${m}`, approver: opts.by || 'unknown' });
    if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    return defaultMachineState(s);
  });
}
// System-proxy capture (step 2): macOS proxy settings point cooperative apps at the
// KEYRING proxy. State records what the CLI actually applied — including a snapshot of the
// settings it overwrote (`previous`) — so `machine proxy off` is an exact restore, not a wipe.
function setSystemProxy(opts = {}) {
  return update(s => {
    const on = !!opts.on;
    s.machine = {
      ...(s.machine || {}),
      systemProxy: on
        ? { on: true, port: opts.port || null, services: opts.services || [], previous: opts.previous || null, since: now(), by: opts.by || 'unknown' }
        : { on: false, services: (s.machine && s.machine.systemProxy && s.machine.systemProxy.services) || [] }
    };
    if (!s.audit) s.audit = [];
    s.audit.push({ ts: now(), decision: 'machine_mode', reason: on ? 'machine_system_proxy_on' : 'machine_system_proxy_off', approver: opts.by || 'unknown' });
    if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    return defaultMachineState(s);
  });
}
function classifyMachineFlow(ev = {}) {
  const p = String(ev.provenance || '').trim().toLowerCase();
  if (p === 'agent' || p === 'app' || p === 'system') return p;
  return isSystemProcess(sourceProcessName(ev)) ? 'system' : 'app';
}
function makeSourceRecord(ev, srcId, predecessor) {
  const proc = sourceProcessName(ev);
  const signed = !!ev.signingIdentity && String(ev.signingIdentity).toLowerCase() !== 'unsigned';
  return {
    srcId,
    provenance: 'app',
    name: ev.name || proc,
    processName: proc,
    executablePath: ev.executablePath || null,
    signingIdentity: ev.signingIdentity || null,
    signed,
    binaryHash: ev.binaryHash || null,
    parentChain: Array.isArray(ev.parentChain) ? ev.parentChain : (ev.parentChain ? [String(ev.parentChain)] : []),
    attributionMethod: ev.attributionMethod || 'socket-lookup',
    firstSeen: now(),
    lastSeen: now(),
    agentLike: false,
    trust: null,
    ledger: { hosts: 0, bytes: 0, guardedTouches: 0, firstSeen: now(), lastSeen: now(), destinations: {} },
    adopted: null,
    predecessor: predecessor || null
  };
}
function ensureSource(s, ev, srcId) {
  if (!s.sources) s.sources = {};
  let predecessor = null;
  if (!s.sources[srcId] && ev.executablePath) {
    const prev = Object.values(s.sources).filter(x => x.executablePath === ev.executablePath).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0))[0];
    if (prev) predecessor = { srcId: prev.srcId, reason: 'binary_changed' };
  }
  if (!s.sources[srcId]) s.sources[srcId] = makeSourceRecord(ev, srcId, predecessor);
  const src = s.sources[srcId];
  src.processName = sourceProcessName(ev) || src.processName;
  src.executablePath = ev.executablePath || src.executablePath || null;
  src.signingIdentity = ev.signingIdentity || src.signingIdentity || null;
  src.signed = !!src.signingIdentity && String(src.signingIdentity).toLowerCase() !== 'unsigned';
  src.binaryHash = ev.binaryHash || src.binaryHash || null;
  src.parentChain = Array.isArray(ev.parentChain) ? ev.parentChain : src.parentChain || [];
  src.attributionMethod = ev.attributionMethod || src.attributionMethod || 'socket-lookup';
  src.lastSeen = now();
  src.trust = null;
  return src;
}
// One machine flow applied to already-loaded state. Split out of recordMachineFlow so a
// batch of flows costs ONE lock + rewrite cycle instead of one per flow — see
// queueMachineFlow below for why that distinction is existential at machine volume.
function _applyMachineFlow(s, ev, pre) {
  const host = String(ev.host || '').trim().toLowerCase();
  if (!host) return null;
  const port = ev.port == null ? null : Number(ev.port);
  const provenance = (pre && pre.provenance) || classifyMachineFlow(ev);
  const rule = ruleForHost(host);
  const srcId = (pre && pre.srcId !== undefined) ? pre.srcId : (provenance === 'app' ? (ev.srcId || sourceIdFor(ev)) : null);
  const bytesUp = Number(ev.bytesUp || 0);
  const bytesDown = Number(ev.bytesDown || 0);
  const bytes = bytesUp + bytesDown;
  {
    if (!s.machineTraffic) s.machineTraffic = {};
    let source = null;
    if (srcId) {
      source = ensureSource(s, ev, srcId);
      const ledger = source.ledger || (source.ledger = { hosts: 0, bytes: 0, guardedTouches: 0, firstSeen: now(), lastSeen: now(), destinations: {} });
      const d = ledger.destinations[host] || { host, connects: 0, bytes: 0, firstSeen: now(), lastSeen: now(), guarded: !!rule, cli: rule ? rule.cli : null };
      if (!ledger.destinations[host]) ledger.hosts += 1;
      d.connects += ev.connects == null ? 1 : Number(ev.connects);
      d.bytes += bytes;
      d.lastSeen = now();
      d.guarded = d.guarded || !!rule;
      d.cli = d.cli || (rule ? rule.cli : null);
      ledger.destinations[host] = d;
      ledger.bytes = (ledger.bytes || 0) + bytes;
      ledger.lastSeen = now();
      ledger.firstSeen = Math.min(ledger.firstSeen || now(), d.firstSeen);
      if (rule) ledger.guardedTouches = (ledger.guardedTouches || 0) + (ev.connects == null ? 1 : Number(ev.connects));
      if (modelApiHost(host)) source.agentLike = true;
      if (source.adopted && source.adopted.awaitingRelaunch !== false) source.adopted.shimLost = true;
    }
    const key = [provenance, srcId || 'system', host].join('|');
    const row = s.machineTraffic[key] || {
      key, host, provenance, sourceId: srcId, firstSeen: now(), connects: 0, bytesUp: 0, bytesDown: 0,
      ports: {}, status: provenance === 'system' ? 'watching' : 'unguarded'
    };
    row.lastSeen = now();
    row.connects += ev.connects == null ? 1 : Number(ev.connects);
    row.bytesUp += bytesUp;
    row.bytesDown += bytesDown;
    if (port) _bump(row.ports, port, ev.connects == null ? 1 : Number(ev.connects));
    row.guarded = !!rule;
    row.cli = rule ? rule.cli : row.cli || cliForHost(host) || null;
    row.processName = source ? source.processName : sourceProcessName(ev);
    row.sourceName = source ? (source.name || source.processName || source.srcId) : 'macOS services';
    row.attributionMethod = ev.attributionMethod || (source && source.attributionMethod) || 'socket-lookup';
    s.machineTraffic[key] = row;
    if (rule && provenance !== 'agent') {
      if (!s.audit) s.audit = [];
      s.audit.push({
        ts: now(), host, cli: rule.cli, decision: 'observed', reason: 'guarded_host_non_agent',
        provenance, sourceId: srcId, processName: row.processName
      });
      if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    }
    return { provenance, source: source ? { ...source, ledger: { ...source.ledger, destinations: undefined } } : null, traffic: row };
  }
}
function recordMachineFlow(ev = {}) {
  return update(s => _applyMachineFlow(s, ev));
}
// The store serializes writers behind a file lock with a SYNCHRONOUS wait — every update()
// can freeze the calling process's event loop until the lock frees. One write per machine
// flow was fine for the watcher's trickle; with the system proxy routing the whole Mac, the
// proxy firehosed per-connection writes, starved the server's writes (guard creation timed
// out in the UI), and froze both event loops in lock waits. High-volume callers therefore
// queue flows in memory and flush them as ONE update per window ("aggregate, don't
// firehose" — docs/agent-egress-scope.md). Queue loss on crash costs observability rows,
// never a decision: governance reads guards directly, and decision audits write immediately.
const MACHINE_FLUSH_MS = parseInt(process.env.KEYRING_MACHINE_FLUSH_MS || '4000', 10);
const MACHINE_QUEUE_MAX = 2000; // a runaway queue flushes early rather than growing unbounded
let _mfQueue = [];
let _mfTimer = null;
function queueMachineFlow(ev = {}) {
  const provenance = classifyMachineFlow(ev);
  const srcId = provenance === 'app' ? (ev.srcId || sourceIdFor(ev)) : null;
  _mfQueue.push({ ev, pre: { provenance, srcId } });
  if (_mfQueue.length >= MACHINE_QUEUE_MAX) { try { flushMachineFlows(); } catch (e) {} }
  else if (!_mfTimer) {
    _mfTimer = setTimeout(() => { _mfTimer = null; try { flushMachineFlows(); } catch (e) {} }, MACHINE_FLUSH_MS);
    if (_mfTimer.unref) _mfTimer.unref();
  }
  return { provenance, srcId }; // callers get attribution facts now; the ledger catches up at flush
}
function flushMachineFlows() {
  if (_mfTimer) { clearTimeout(_mfTimer); _mfTimer = null; }
  if (!_mfQueue.length) return 0;
  const batch = _mfQueue; _mfQueue = [];
  update(s => { for (const item of batch) _applyMachineFlow(s, item.ev, item.pre); return batch.length; });
  return batch.length;
}
process.on('exit', () => { try { flushMachineFlows(); } catch (e) {} });
function listSources() {
  const s = load();
  return Object.values(s.sources || {})
    .map(src => ({ ...src, ledger: { ...(src.ledger || {}), destinations: Object.values((src.ledger && src.ledger.destinations) || {}).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0)) } }))
    .sort((a, b) => {
      const ax = (a.agentLike ? 2 : 0) + ((a.ledger && a.ledger.guardedTouches) ? 1 : 0);
      const bx = (b.agentLike ? 2 : 0) + ((b.ledger && b.ledger.guardedTouches) ? 1 : 0);
      if (ax !== bx) return bx - ax;
      return (b.lastSeen || 0) - (a.lastSeen || 0);
    });
}
function getSource(srcId) {
  return listSources().find(s => s.srcId === srcId) || null;
}
function renameSource(srcId, name) {
  const n = String(name || '').trim();
  if (!n) throw new Error('name_required');
  return update(s => {
    if (!s.sources || !s.sources[srcId]) return null;
    s.sources[srcId].name = n;
    s.sources[srcId].updatedAt = now();
    if (s.sources[srcId].adopted && s.agents && s.agents[srcId]) {
      s.agents[srcId].name = n;
    }
    return { ...s.sources[srcId], ledger: { ...(s.sources[srcId].ledger || {}), destinations: Object.values((s.sources[srcId].ledger && s.sources[srcId].ledger.destinations) || {}) } };
  });
}
function adoptSource(srcId, opts = {}) {
  return update(s => {
    if (!s.sources || !s.sources[srcId]) return null;
    const src = s.sources[srcId];
    if (!s.agents) s.agents = {};
    s.agents[srcId] = {
      agentId: srcId,
      name: opts.name || src.name || src.processName || srcId,
      command: src.executablePath || null,
      addedAt: (s.agents[srcId] && s.agents[srcId].addedAt) || now()
    };
    src.adopted = {
      agentId: srcId,
      adoptedAt: now(),
      adoptedBy: opts.by || 'unknown',
      awaitingRelaunch: true,
      shimLost: false,
      path: src.executablePath || null
    };
    src.updatedAt = now();
    if (!s.audit) s.audit = [];
    s.audit.push({ ts: now(), decision: 'adopted', reason: 'source_adopted', agentId: srcId, sourceId: srcId, approver: opts.by || 'unknown' });
    if (s.audit.length > 500) s.audit = s.audit.slice(-500);
    return { ...src, ledger: { ...(src.ledger || {}), destinations: Object.values((src.ledger && src.ledger.destinations) || {}) } };
  });
}

function trafficRowsFrom(observed, machineTraffic, accessRules) {
  const rows = Object.entries(observed || {}).map(([host, o]) => {
    const rule = ruleForHostFromRules(host, accessRules);
    return {
      ...o,
      key: 'agent|' + host,
      host,
      provenance: 'agent',
      guarded: !!rule,
      cli: rule ? rule.cli : (o.cli || cliForHost(host) || null),
      guardOrigin: rule ? rule.origin : undefined,
      guardMode: rule ? proxyToMode(rule.proxy) : undefined
    };
  });
  for (const row of Object.values(machineTraffic || {})) {
    const rule = ruleForHostFromRules(row.host, accessRules);
    rows.push({
      ...row,
      guarded: !!rule,
      cli: rule ? rule.cli : (row.cli || cliForHost(row.host) || null),
      guardOrigin: rule ? rule.origin : undefined,
      guardMode: rule ? proxyToMode(rule.proxy) : undefined
    });
  }
  return rows;
}
function groupTraffic(rows) {
  const order = ['agent', 'app', 'system'];
  return order.map(provenance => {
    const items = rows.filter(r => (r.provenance || 'agent') === provenance).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
    const bytes = items.reduce((n, r) => n + (r.bytesUp || 0) + (r.bytesDown || 0), 0);
    const connects = items.reduce((n, r) => n + (r.connects || 0), 0);
    const sources = new Set(items.map(r => r.sourceId || r.sourceName || r.host).filter(Boolean)).size;
    return { provenance, count: items.length, connects, bytes, sources, rows: items };
  });
}
function getTraffic(opts = {}) {
  const obs = opts.observations || getObservations();
  const s = load();
  let rows = trafficRowsFrom(obs.hosts || {}, s.machineTraffic || {}, s.accessRules || {});
  const q = String(opts.q || '').trim().toLowerCase();
  if (q) rows = rows.filter(r => [r.host, r.cli, r.sourceName, r.processName, r.sourceId, r.provenance].some(v => String(v || '').toLowerCase().includes(q)));
  rows.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  const feed = (obs.samples || []).slice(-50).reverse().map(x => ({ ...x, provenance: 'agent' }));
  return { hosts: rows, groups: groupTraffic(rows), sampleCount: (obs.samples || []).length, feed };
}

// --- egress observations (the traffic map) ---
// Every CONNECT the proxy sees — guarded or not — is recorded here as host-level connection
// metadata: destination, port, agent, task, byte counts. Never paths, headers, or bodies; this
// is the observe-everything map, and TLS decode stays opt-in per CLI (inspection modes).
// The store is a lock+rewrite JSON file, so per-connection writes would thrash it: the proxy
// aggregates in memory and flushes debounced (and on exit).
const OBS_FLUSH_MS = parseInt(process.env.KEYRING_OBS_FLUSH_MS || '5000', 10);
const OBS_MAX_HOSTS = parseInt(process.env.KEYRING_OBS_MAX_HOSTS || '500', 10);
const OBS_MAX_SAMPLES = parseInt(process.env.KEYRING_OBS_MAX_SAMPLES || '200', 10);
const OBS_STATUSES = new Set(['unguarded', 'watching', 'ignored']);
const _obs = { hosts: new Map(), samples: [], timer: null, exitHooked: false };

function _bump(counters, key, n) {
  const k = key == null || key === '' ? '_unattributed' : String(key);
  counters[k] = (counters[k] || 0) + n;
}
// ev: { host, port, agentId, taskId, cli, connects (default 1; 0 = byte-count delta), bytesUp, bytesDown }
function recordObservation(ev = {}) {
  const host = String(ev.host || '').trim();
  if (!host) return null;
  let o = _obs.hosts.get(host);
  if (!o) {
    o = { firstSeen: now(), lastSeen: now(), connects: 0, bytesUp: 0, bytesDown: 0, ports: {}, agents: {}, tasks: {}, cli: ev.cli || null };
    _obs.hosts.set(host, o);
  }
  o.lastSeen = now();
  if (ev.cli) o.cli = ev.cli;
  const connects = ev.connects == null ? 1 : ev.connects;
  o.connects += connects;
  o.bytesUp += ev.bytesUp || 0;
  o.bytesDown += ev.bytesDown || 0;
  if (connects > 0) {
    if (ev.port) _bump(o.ports, ev.port, connects);
    _bump(o.agents, ev.agentId, connects);
    if (ev.taskId) _bump(o.tasks, ev.taskId, connects);
    _obs.samples.push({ ts: now(), host, port: ev.port || null, agentId: ev.agentId || null, taskId: ev.taskId || null, cli: ev.cli || null });
    if (_obs.samples.length > OBS_MAX_SAMPLES) _obs.samples = _obs.samples.slice(-OBS_MAX_SAMPLES);
  }
  _scheduleObsFlush();
  return o;
}
function _scheduleObsFlush() {
  if (!_obs.exitHooked) {
    _obs.exitHooked = true;
    process.on('exit', () => { try { flushObservations(); } catch (e) {} });
  }
  if (_obs.timer) return;
  _obs.timer = setTimeout(() => { _obs.timer = null; try { flushObservations(); } catch (e) {} }, OBS_FLUSH_MS);
  if (_obs.timer.unref) _obs.timer.unref();
}
function flushObservations() {
  if (!_obs.hosts.size && !_obs.samples.length) return null;
  const hosts = _obs.hosts; _obs.hosts = new Map();
  const samples = _obs.samples; _obs.samples = [];
  return update(s => {
    if (!s.observations) s.observations = {};
    for (const [host, d] of hosts) {
      const o = s.observations[host] || { host, firstSeen: d.firstSeen, status: 'unguarded', connects: 0, bytesUp: 0, bytesDown: 0, ports: {}, agents: {}, tasks: {}, cli: null };
      o.firstSeen = Math.min(o.firstSeen || d.firstSeen, d.firstSeen);
      o.lastSeen = Math.max(o.lastSeen || 0, d.lastSeen);
      o.connects += d.connects; o.bytesUp += d.bytesUp; o.bytesDown += d.bytesDown;
      if (d.cli) o.cli = d.cli;
      for (const [k, n] of Object.entries(d.ports)) _bump(o.ports, k, n);
      for (const [k, n] of Object.entries(d.agents)) _bump(o.agents, k, n);
      for (const [k, n] of Object.entries(d.tasks)) _bump(o.tasks, k, n);
      if (s.sources) {
        for (const aid of Object.keys(d.agents || {})) {
          const src = s.sources[aid];
          if (src && src.adopted) {
            src.adopted.awaitingRelaunch = false;
            src.adopted.shimLost = false;
            src.adopted.relaunchedAt = src.adopted.relaunchedAt || now();
          }
        }
      }
      s.observations[host] = o;
    }
    if (samples.length) s.observationSamples = [...(s.observationSamples || []), ...samples].slice(-OBS_MAX_SAMPLES);
    // Cap the map: evict ignored hosts first, then the longest-quiet, never the newest.
    const keys = Object.keys(s.observations);
    if (keys.length > OBS_MAX_HOSTS) {
      keys.sort((a, b) => {
        const A = s.observations[a], B = s.observations[b];
        const ai = A.status === 'ignored' ? 0 : 1, bi = B.status === 'ignored' ? 0 : 1;
        if (ai !== bi) return ai - bi;
        return (A.lastSeen || 0) - (B.lastSeen || 0);
      });
      for (const k of keys.slice(0, keys.length - OBS_MAX_HOSTS)) delete s.observations[k];
    }
    return s.observations;
  });
}
function getObservations() {
  flushObservations();
  const s = load();
  return { hosts: s.observations || {}, samples: s.observationSamples || [] };
}
function setObservationStatus(host, status) {
  if (!OBS_STATUSES.has(status)) return { error: 'invalid_status' };
  flushObservations();
  return update(s => {
    if (!s.observations || !s.observations[host]) return null;
    s.observations[host].status = status;
    s.observations[host].statusChangedAt = now();
    return s.observations[host];
  });
}

module.exports = {
  createTask, cancelTask, getTask, setTaskAgent,
  coveredBy, cliForHost, knownClis, hostsForCli, expandedHostsForCli, defaultAllowHostsForGatedClis,
  ruleForHost, validHostPattern, guardNameForHost, addGuard,
  modeToAccessPatch, normalizeMode, proxyToMode,
  addGate, listGates, getGate, updateGate, removeGate,
  ensureAccessRule, getAccessRule, listAccessRules, removeAccessRule,
  grantProxyAccess, denyProxyGrant, revokeProxyGrant, requireProxyApproval, askHumanApproval, setAccessRule, setInspection, proxyGrantActive,
  openApprovalWindow, approvalWindowActive,
  addAgent, listAgents, getAgent, removeAgent,
  recordTrust, getTrust, listTrust, recordBehavior, getBehavior,
  setRuntimeConfig, getRuntimeConfig, addAudit, getAudit,
  getMachineState, setMachineMode, setSystemProxy, recordMachineFlow, queueMachineFlow, flushMachineFlows, recordCaptureBeat, listSources, getSource, renameSource, adoptSource, getTraffic,
  recordObservation, flushObservations, getObservations, setObservationStatus
};
