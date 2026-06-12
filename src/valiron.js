// Valiron trust client — the "who is this agent and can it be trusted" signal.
//
// KEYRING gates EGRESS (agent → your infra); Valiron rates the AGENT (on-chain identity +
// reputation + behavioral sandbox → Moody's-style tier AAA..C + risk GREEN/YELLOW/RED +
// route prod/prod_throttled/sandbox/sandbox_only). We read that signal here and let
// src/policy.js turn it into a KEYRING action (auto-tunnel / human-approve / block).
//
// Dependency-free on purpose: hits Valiron's documented HTTP API via built-in fetch,
// matching the rest of the codebase. Read endpoints need no key; Pro endpoints
// (webhooks, etc.) send the operator key.
require('./env').loadDotEnv();

const ENDPOINT = (process.env.VALIRON_ENDPOINT || 'https://valiron-edge-proxy.onrender.com').replace(/\/$/, '');
const CHAIN = process.env.VALIRON_CHAIN || 'ethereum';
const OPERATOR_KEY = process.env.VALIRON_OPERATOR_KEY || null;
const TIMEOUT = parseInt(process.env.VALIRON_TIMEOUT || '6000', 10);
// Sandbox tests run real evaluations and are slow; give them their own (longer) budget.
const SANDBOX_TIMEOUT = parseInt(process.env.VALIRON_SANDBOX_TIMEOUT || '30000', 10);
// How long to trust a cached gate result before re-asking Valiron (mirrors their 24h default).
const CACHE_TTL = parseInt(process.env.VALIRON_CACHE_TTL || String(24 * 60 * 60 * 1000), 10);

// in-memory trust cache, keyed by `${chain}:${agentId}`. Cleared on process restart.
const _cache = new Map();
function cacheKey(agentId, chain) { return `${chain || CHAIN}:${agentId}`; }
function cacheGet(agentId, chain) {
  const hit = _cache.get(cacheKey(agentId, chain));
  if (!hit) return null;
  if (Date.now() > hit.exp) { _cache.delete(cacheKey(agentId, chain)); return null; }
  return hit.value;
}
function cacheSet(agentId, chain, value, ttlMs) {
  _cache.set(cacheKey(agentId, chain), { value, exp: Date.now() + (ttlMs || CACHE_TTL) });
}
function clearCache(agentId, chain) {
  if (agentId) _cache.delete(cacheKey(agentId, chain));
  else _cache.clear();
}

function isConfigured() { return !!ENDPOINT; }
function hasOperatorKey() { return !!OPERATOR_KEY; }

async function _req(method, path, { query, body, timeout, auth } = {}) {
  const url = new URL(ENDPOINT + path);
  const q = { chain: CHAIN };
  for (const [k, v] of Object.entries(query || {})) if (v != null) q[k] = v;
  for (const [k, v] of Object.entries(q)) if (v != null) url.searchParams.set(k, String(v));

  const headers = { accept: 'application/json' };
  if (body != null) headers['content-type'] = 'application/json';
  if (auth && OPERATOR_KEY) headers['authorization'] = `Bearer ${OPERATOR_KEY}`;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout || TIMEOUT);
  try {
    const res = await fetch(url, {
      method,
      headers,
      body: body != null ? JSON.stringify(body) : undefined,
      signal: ctrl.signal
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch (e) { json = { raw: text }; }
    if (!res.ok) {
      const err = new Error(`valiron_http_${res.status}`);
      err.status = res.status;
      err.body = json;
      err.retryAfter = res.headers.get('retry-after');
      throw err;
    }
    return json;
  } finally {
    clearTimeout(timer);
  }
}

// --- read-side trust lookups (no key required) ---

// Quick route decision string: "prod" | "prod_throttled" | "sandbox" | "sandbox_only".
async function checkAgent(agentId, opts = {}) {
  const profile = await _req('GET', `/operator/agent/${encodeURIComponent(agentId)}`, { query: { chain: opts.chain } });
  return profile && profile.routing && profile.routing.finalRoute;
}

// Full trust profile: identity + on-chain reputation + routing (with behavioral signals).
async function getAgentProfile(agentId, opts = {}) {
  return _req('GET', `/operator/agent/${encodeURIComponent(agentId)}`, { query: { chain: opts.chain } });
}

// Guardian-side trust lookup (the path KEYRING actually uses): cached profile read for an
// arbitrary agent. Unlike `gate`, this doesn't require the caller to BE the agent — KEYRING
// is evaluating someone else's agent before letting it egress. Cached so the proxy hot-path
// never blocks on the network twice for the same agent.
async function trustLookup(agentId, opts = {}) {
  const { chain, force } = opts;
  if (!force) {
    const cached = cacheGet(agentId, chain);
    if (cached) return { ...cached, cached: true };
  }
  const profile = await getAgentProfile(agentId, { chain });
  cacheSet(agentId, chain, profile);
  return profile;
}

// Trust gate — combined reputation + sandbox → allow/deny + tier/risk/route. Valiron caches
// for ttlMs; we also cache locally so the proxy hot-path never blocks on the network twice.
async function gate(agentId, opts = {}) {
  const { ttlMs, chain, force } = opts;
  if (!force) {
    const cached = cacheGet(agentId, chain);
    if (cached) return { ...cached, cached: true };
  }
  const result = await _req('POST', `/operator/gate/${encodeURIComponent(agentId)}`, {
    query: { chain },
    body: { ttlMs: ttlMs || CACHE_TTL },
    auth: true
  });
  cacheSet(agentId, chain, result, ttlMs);
  return result;
}

// Run a real sandbox evaluation (slow). For on-chain agents.
async function triggerSandboxTest(agentId, opts = {}) {
  return _req('POST', `/operator/trigger-sandbox/${encodeURIComponent(agentId)}`, {
    query: { chain: opts.chain },
    timeout: SANDBOX_TIMEOUT,
    auth: true
  });
}

// Behavioral snapshot hash — the on-chain commitment KEYRING's feedback loop chains onto.
async function getAgentSnapshot(agentId, opts = {}) {
  return _req('GET', `/operator/agent/${encodeURIComponent(agentId)}/snapshot`, { query: { chain: opts.chain } });
}

// --- Pro: webhook registration (operator key) ---
async function registerWebhook(url, agentIds) {
  return _req('POST', '/operator/webhooks/register', {
    body: { event: 'evaluation_complete', url, ...(agentIds ? { agentIds } : {}) },
    auth: true
  });
}

async function health() {
  return _req('GET', '/operator/health');
}

module.exports = {
  isConfigured, hasOperatorKey,
  checkAgent, getAgentProfile, trustLookup, gate, triggerSandboxTest, getAgentSnapshot,
  registerWebhook, health,
  clearCache,
  CHAIN, ENDPOINT
};
