// KEYRING dashboard + approval API + Slack approval callbacks.
require('./env').loadDotEnv();
const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const querystring = require('querystring');
const { spawnSync, execFile } = require('child_process');
// State says "system proxy on" — but the OS is the authority. scutil --proxy is what apps
// actually obey; if it disagrees with our state (someone reverted settings, a VPN or
// location change cleared them), the operator must see the drift, not a comforting lie.
// Darwin-only; cached so the 1.2s dashboard poll doesn't fork scutil per tick.
let _osProxy = { ts: 0, value: null };
function osProxyEffective() {
  if (process.platform !== 'darwin') return null;
  if (Date.now() - _osProxy.ts < 5000) return _osProxy.value;
  _osProxy.ts = Date.now(); // set first: concurrent polls reuse the stale value instead of stampeding
  execFile('scutil', ['--proxy'], { timeout: 1500, maxBuffer: 1024 * 1024 }, (e, out) => {
    const txt = String(out || '');
    const on = /HTTPSEnable\s*:\s*1/.test(txt) && /HTTPSProxy\s*:\s*127\.0\.0\.1/.test(txt);
    _osProxy.value = { effective: on };
  });
  return _osProxy.value;
}
const core = require('./core');
const ap = require('./approver');
const slack = require('./slack');
const policy = require('./policy');
const { proxyEnvPayload } = require('./proxy-env');

const PORT = parseInt(process.env.PORT || process.env.KEYRING_SERVER_PORT || '3000', 10);
const PROXY_PORT = parseInt(process.env.KEYRING_PROXY_PORT || '8080', 10);
const MODE_OPTIONS = ['allow', 'ask_valiron', 'ask_human', 'deny'];
const proxyToMode = core.proxyToMode;
const HELPER = '/usr/local/libexec/keyring-helper';

function dashboardUrl() { return core.getRuntimeConfig().dashboardUrl || process.env.KEYRING_DASHBOARD_URL || undefined; }
// Freshest observations available: ask the proxy process for its live in-memory view first
// (one poll tick of latency), fall back to the store (one flush debounce) when it's down.
function liveObservations() {
  return new Promise(resolve => {
    const fallback = () => { try { resolve(core.getObservations()); } catch (e) { resolve({ hosts: {}, samples: [] }); } };
    try {
      const req = http.get({ host: '127.0.0.1', port: PROXY_PORT, path: '/__keyring/observations', timeout: 350 }, res => {
        if (res.statusCode !== 200) { res.resume(); return fallback(); }
        let b = ''; res.on('data', d => b += d); res.on('end', () => { try { resolve(JSON.parse(b)); } catch (e) { fallback(); } });
      });
      req.on('error', fallback);
      req.on('timeout', () => { try { req.destroy(); } catch (e) {} fallback(); });
    } catch (e) { fallback(); }
  });
}
if (process.env.KEYRING_DASHBOARD_URL) core.setRuntimeConfig({ dashboardUrl: process.env.KEYRING_DASHBOARD_URL });

// The proxy must IDENTIFY itself, not merely accept TCP. A dead KEYRING proxy plus any other
// process squatting its port used to read as healthy — the board said “governing” while every
// byte flowed through a stranger. The real proxy answers GET / with its CONNECT banner;
// anything else on the port is an imposter and reads as down, loudly.
function probeKeyringProxy(port) {
  return new Promise(resolve => {
    const req = http.request({ host: '127.0.0.1', port, path: '/', method: 'GET', timeout: 800 }, res => {
      let body = '';
      res.on('data', c => { if (body.length < 512) body += c; });
      res.on('end', () => { const real = body.includes('KEYRING'); resolve({ listening: real, imposter: !real }); });
    });
    req.on('error', () => resolve({ listening: false, imposter: false }));
    req.on('timeout', () => { req.destroy(); resolve({ listening: false, imposter: false }); });
    req.end();
  });
}
function send(res, code, body, type) { res.writeHead(code, { 'content-type': type || 'application/json' }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); }
function sendText(res, code, text) { send(res, code, text + '\n', 'text/plain; charset=utf-8'); }
const MAX_BODY_BYTES = parseInt(process.env.KEYRING_MAX_BODY || String(1024 * 1024), 10);
function readBody(req) {
  return new Promise((resolve, reject) => {
    let d = '', len = 0, done = false;
    req.on('data', c => {
      if (done) return;
      len += c.length;
      if (len > MAX_BODY_BYTES) { done = true; reject(Object.assign(new Error('body_too_large'), { httpStatus: 413 })); return; }
      d += c;
    });
    req.on('end', () => { if (!done) resolve(d); });
    req.on('error', e => { if (!done) { done = true; reject(e); } });
  });
}
function escapeHtml(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]); }
function parseHelperResult(r) {
  if (r.error) return { ok: false, error: 'helper_exec_failed', raw: r.error.message };
  if (r.status !== 0 && /a password is required/i.test(r.stderr || '')) return { ok: false, error: 'not_installed', raw: 'run: sudo keyring install' };
  const out = (r.stdout || '').trim();
  try {
    const parsed = JSON.parse(out);
    return { ok: !!parsed.ok, data: parsed, error: parsed.error, raw: out };
  } catch (e) {
    return { ok: false, error: 'helper_bad_output', raw: out + (r.stderr ? `\n${r.stderr}` : '') };
  }
}
function helper(...args) {
  const r = spawnSync('sudo', ['-n', HELPER, ...args], { encoding: 'utf8' });
  return parseHelperResult(r);
}
function helperWithInput(input, ...args) {
  const r = spawnSync('sudo', ['-n', HELPER, ...args], { encoding: 'utf8', input });
  return parseHelperResult(r);
}
function helperOrSend(res, ...args) {
  const r = helper(...args);
  if (!r.ok) {
    send(res, 409, { error: r.error || 'helper_failed', helper: r });
    return null;
  }
  return r.data;
}
function helperOrSendWithInput(res, input, ...args) {
  const r = helperWithInput(input, ...args);
  if (!r.ok) {
    send(res, 409, { error: r.error || 'helper_failed', helper: r });
    return null;
  }
  return r.data;
}
function helperStatus() {
  const jail = helper('jail-status');
  const proxy = helper('proxy-status');
  const blocks = helper('list-host-blocks');
  const blockedIps = blocks.ok && blocks.data && Array.isArray(blocks.data.ips) ? blocks.data.ips : [];
  return {
    helper: jail.ok || proxy.ok || blocks.ok,
    jail,
    proxy,
    proxyUser: proxy.ok && proxy.data ? proxy.data.user : null,
    blockedIpCount: blockedIps.length,
    blockedIps,
    shimsExist: core.listGates().some(g => g.enforcement === 'shimmed')
  };
}
function syncDestinationBlocksForMode(name, mode) {
  const verb = mode === 'allow' ? 'remove-host-block' : 'add-host-block';
  const results = [];
  for (const host of core.expandedHostsForCli(name)) {
    const r = helper(verb, host);
    if (!r.ok) {
      // No strict helper on this machine (plain demo mode, no `sudo keyring install`): destination
      // IP blocks are a strict-jail enhancement, not a prerequisite — the proxy gate still enforces
      // the mode. Skip the sync instead of failing the whole mode change with a 409.
      // "Absent" = the helper never ran: sudo/exec failed outright, sudo wants a password, or
      // nothing JSON-shaped came back (sudo error text, command not found, …). A helper that ran
      // and answered with structured output still fails loudly below.
      const helperAbsent = r.error === 'not_installed' || r.error === 'helper_exec_failed'
        || (r.error === 'helper_bad_output' && !/\{/.test(r.raw || ''));
      if (helperAbsent) return { ok: true, skipped: 'helper_not_installed', mode, verb, results };
      return { ok: false, error: r.error || 'helper_failed', helper: r, results };
    }
    results.push(r.data);
  }
  return { ok: true, mode, verb, results };
}
function approvalMatchesCli(approval, name) {
  if (approval.cli === name) return true;
  return !!approval.host && core.hostsForCli(name).some(pattern => core.coveredBy(pattern, approval.host));
}
function settlePendingForRule(name, rule, actor) {
  const mode = proxyToMode(rule.proxy);
  if (mode !== 'allow' && mode !== 'deny') return [];
  const status = mode === 'allow' ? 'approved' : 'denied';
  const resolved = ap.resolveMatching(a => approvalMatchesCli(a, name), status, actor);
  for (const item of resolved) {
    if (item.slack && slack.isEnabled()) {
      slack.update(item.slack, item, status, actor, { cli: item.cli || name, dashboardUrl: dashboardUrl() }).catch(() => {});
    }
  }
  return resolved;
}

function slackDecisionConfirmPage(params) {
  const safe = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, escapeHtml(v)]));
  const label = params.decision === 'allow' ? 'Allow' : 'Deny';
  const hidden = ['decision', 'id', 'token'].filter(k => params[k]).map(k => `<input type="hidden" name="${k}" value="${safe[k]}">`).join('\n');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Confirm</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.45 -apple-system,sans-serif;background:#101418;color:#eef2f5}
button{border:0;border-radius:8px;padding:12px 18px;font-weight:700;cursor:pointer;background:${params.decision === 'allow' ? '#2f9e44' : '#e03131'};color:#fff}</style></head>
<body><form method="post" action="/api/slack/decision"><div style="text-align:center"><h1>${escapeHtml(label)} this request?</h1>${hidden}<button type="submit">${escapeHtml(label)}</button></div></form></body></html>`;
}
async function handleSlackDecision(params, res) {
  const { decision, id, token } = params;
  if (!id || !slack.verifyDecisionToken(id, decision, token)) return sendText(res, 403, 'KEYRING rejected this link: bad or expired signature.');
  const before = ap.getApproval(id);
  if (!before) return sendText(res, 404, 'KEYRING could not find that approval (stale link).');
  if (before.status !== 'pending') return sendText(res, 409, `KEYRING already ${before.status} this request by ${before.approver || 'unknown'}.`);
  const status = decision === 'allow' ? 'approved' : 'denied';
  const resolved = ap.resolve(id, status, 'slack-link');
  if (resolved && before.slack && slack.isEnabled()) slack.update(before.slack, resolved, status, 'slack-link', { cli: before.cli, dashboardUrl: dashboardUrl() }).catch(() => {});
  return sendText(res, 200, status === 'approved' ? 'Approved — you can close this tab.' : 'Denied — you can close this tab.');
}

// --- jail bypass watcher ---
// pf refuses direct egress from jailed processes *silently*. Poll the block-rule packet
// counters and surface every delta as a decision — a bypass attempt is the single most
// interesting event this product can show. Counters reset when the anchor reloads; the
// Math.max guard keeps a reload from looking like a negative attempt.
let JAIL_SEEN = null;
const jailWatch = setInterval(() => {
  try {
    const r = helper('jail-counters');
    if (!r.ok || !r.data) return;
    const cur = { tcp: Number(r.data.tcp_blocked) || 0, udp: Number(r.data.udp_blocked) || 0 };
    if (JAIL_SEEN) {
      const delta = Math.max(0, cur.tcp - JAIL_SEEN.tcp) + Math.max(0, cur.udp - JAIL_SEEN.udp);
      if (delta > 0) {
        core.addAudit({
          host: 'direct egress', decision: 'denied', reason: 'jail_direct_attempt', count: delta,
          action: `direct network attempt — ${delta} packet${delta === 1 ? '' : 's'} refused by the jail`
        });
      }
    }
    JAIL_SEEN = cur;
  } catch (e) { /* helper absent on this machine — nothing to watch */ }
}, 5000);
if (jailWatch.unref) jailWatch.unref();

const server = http.createServer(async (req, res) => {
 try {
  const u = new URL(req.url, 'http://localhost');
  const p = u.pathname;

  if (req.method === 'GET' && p === '/') return send(res, 200, fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.html'), 'utf8'), 'text/html');
  if (req.method === 'GET' && p === '/api/audit') return send(res, 200, core.getAudit(u.searchParams.get('taskId') || undefined));
  if (req.method === 'GET' && p === '/api/pending') return send(res, 200, ap.listPending(u.searchParams.get('taskId') || undefined));

  // proxy health: TCP probe plus helper status when the strict macOS helper is installed.
  if (req.method === 'GET' && p === '/api/proxy/health') return send(res, 200, { ...(await probeKeyringProxy(PROXY_PORT)), port: PROXY_PORT, ...helperStatus() });

  // --- machine-wide egress observation + recognized sources ---
  if (req.method === 'GET' && p === '/api/machine') return send(res, 200, { ...core.getMachineState(), osProxy: osProxyEffective() });
  if (req.method === 'POST' && p === '/api/machine') {
    const body = JSON.parse((await readBody(req)) || '{}');
    try {
      return send(res, 200, core.setMachineMode(body.mode, {
        durationMs: body.durationMs,
        route: body.route,
        attributionMethod: body.attributionMethod,
        suspended: body.suspended,
        by: body.by || 'dashboard'
      }));
    } catch (e) {
      return send(res, 400, { error: e.message, options: ['off', 'learning', 'observing', 'governing'] });
    }
  }
  if (req.method === 'POST' && p === '/api/machine/flows') {
    const body = JSON.parse((await readBody(req)) || '{}');
    if (!String(body.host || '').trim()) return send(res, 400, { error: 'host_required' });
    const out = core.queueMachineFlow(body);
    return send(res, 200, { ...out, queued: true, source: out.srcId ? { srcId: out.srcId } : null });
  }
  // capture-plane liveness: the watcher beats here every poll; missing beats ⇒ capture:none.
  if (req.method === 'POST' && p === '/api/machine/capture-beat') {
    const body = JSON.parse((await readBody(req)) || '{}');
    return send(res, 200, core.recordCaptureBeat(body.method || 'watcher'));
  }
  if (req.method === 'GET' && p === '/api/sources') return send(res, 200, { sources: core.listSources() });
  if (req.method === 'POST' && p.match(/^\/api\/sources\/[^/]+$/)) {
    const srcId = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    try {
      const out = core.renameSource(srcId, body.name);
      if (!out) return send(res, 404, { error: 'unknown_source' });
      return send(res, 200, out);
    } catch (e) {
      return send(res, 400, { error: e.message });
    }
  }
  if (req.method === 'POST' && p.match(/^\/api\/sources\/[^/]+\/adopt$/)) {
    const srcId = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    const out = core.adoptSource(srcId, { by: body.by || 'dashboard', name: body.name });
    if (!out) return send(res, 404, { error: 'unknown_source' });
    return send(res, 200, { agentId: out.adopted.agentId, source: out });
  }

  // --- strict macOS helper controls ---
  if (req.method === 'GET' && p === '/api/jail') return send(res, 200, helperStatus());
  if (req.method === 'POST' && p === '/api/jail/up') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const port = String(body.port || PROXY_PORT);
    const out = helperOrSend(res, 'jail-up', port);
    if (!out) return;
    return send(res, 200, out);
  }
  if (req.method === 'POST' && p === '/api/jail/down') {
    const out = helperOrSend(res, 'jail-down');
    if (!out) return;
    return send(res, 200, out);
  }
  if (req.method === 'POST' && p === '/api/proxy/start') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const taskId = String(body.task || process.env.KEYRING_TASK || core.getRuntimeConfig().proxyTask || 'default');
    const port = String(body.port || PROXY_PORT);
    const task = core.getTask(taskId);
    if (!task || task.status !== 'active') core.createTask(taskId);
    const out = helperOrSendWithInput(res, proxyEnvPayload(), 'proxy-start', taskId, port);
    if (!out) return;
    return send(res, 200, out);
  }
  if (req.method === 'POST' && p === '/api/proxy/stop') {
    const out = helperOrSend(res, 'proxy-stop');
    if (!out) return;
    return send(res, 200, out);
  }
  if (req.method === 'POST' && p === '/api/proxy/refresh-blocks') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const names = body.cli ? [String(body.cli)] : core.listGates().map(g => g.name);
    const refreshed = [];
    for (const name of names) {
      const rule = core.getAccessRule(name) || core.ensureAccessRule(name);
      const mode = rule.direct === 'unblocked' ? 'allow' : 'block';
      const synced = syncDestinationBlocksForMode(name, mode);
      if (!synced.ok) return send(res, 409, { error: synced.error, helper: synced.helper, refreshed });
      refreshed.push({ cli: name, mode, results: synced.results });
    }
    return send(res, 200, { refreshed });
  }

  // --- strict native CLI gates ---
  if (req.method === 'GET' && p === '/api/gates') return send(res, 200, core.listGates());
  if (req.method === 'POST' && p === '/api/gates') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const name = String(body.name || '').trim();
    if (!name) return send(res, 400, { error: 'name_required' });
    const existing = core.getGate(name);
    if (existing) return send(res, 200, core.updateGate(name, { binPath: body.binPath || body.path || existing.binPath, configPaths: body.configPaths || existing.configPaths }));
    return send(res, 200, core.addGate(name, { binPath: body.binPath || body.path || null, configPaths: body.configPaths }));
  }
  if (req.method === 'POST' && p.match(/^\/api\/gates\/[^/]+\/install$/)) {
    const body = JSON.parse((await readBody(req)) || '{}');
    const name = decodeURIComponent(p.split('/')[3]);
    let gate = core.getGate(name);
    const binPath = String(body.binPath || body.path || (gate && gate.binPath) || '').trim();
    if (!binPath) return send(res, 400, { error: 'binPath_required' });
    if (!gate) gate = core.addGate(name, { binPath });
    const port = String(body.port || PROXY_PORT);
    const invoker = String(body.invoker || process.env.SUDO_USER || process.env.USER || 'dashboard');
    const installed = helperOrSend(res, 'shim-install', name, binPath, port, invoker);
    if (!installed) return;
    const rule = core.getAccessRule(name) || core.ensureAccessRule(name);
    const blockSyncMode = rule.direct === 'unblocked' ? 'allow' : 'block';
    const synced = syncDestinationBlocksForMode(name, blockSyncMode);
    if (!synced.ok) return send(res, 409, { error: synced.error, helper: synced.helper });
    return send(res, 200, { gate: core.updateGate(name, { binPath, realPath: installed.real, enforcement: 'shimmed', installedAt: Date.now() }), helper: installed, refreshed: synced.results });
  }
  if (req.method === 'POST' && p.match(/^\/api\/gates\/[^/]+\/uninstall$/)) {
    const body = JSON.parse((await readBody(req)) || '{}');
    const name = decodeURIComponent(p.split('/')[3]);
    const gate = core.getGate(name);
    const binPath = String(body.binPath || body.path || (gate && gate.binPath) || '').trim();
    if (!binPath) return send(res, 400, { error: 'binPath_required' });
    const removed = helperOrSend(res, 'shim-uninstall', name, binPath);
    if (!removed) return;
    for (const host of core.expandedHostsForCli(name)) helper('remove-host-block', host);
    return send(res, 200, { gate: gate ? core.updateGate(name, { enforcement: 'registered', realPath: null, uninstalledAt: Date.now() }) : null, helper: removed });
  }
  if (req.method === 'DELETE' && p.match(/^\/api\/gates\/[^/]+$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const gate = core.getGate(name);
    if (gate && gate.enforcement === 'shimmed') return send(res, 409, { error: 'gate_is_shimmed' });
    return send(res, 200, { cli: name, removed: !!core.removeGate(name) });
  }

  // --- guarded CLIs ---
  if (req.method === 'GET' && p === '/api/clis') {
    const rules = core.listAccessRules();
    const have = new Set(rules.map(r => r.cli));
    // Suggestions are evidence-based: only destinations the agents actually contacted, grouped
    // under their catalog preset when one exists, or offered as a single-host custom guard.
    // The catalog stops pretending to be detection.
    const { hosts: observed } = core.getObservations();
    const byName = new Map();
    for (const [host, o] of Object.entries(observed)) {
      if (o.status === 'ignored' || core.ruleForHost(host)) continue;
      const preset = core.cliForHost(host);
      const name = preset || core.guardNameForHost(host);
      const s = byName.get(name) || { cli: name, custom: !preset, gate: preset ? core.getGate(preset) : null,
        hosts: preset ? core.hostsForCli(preset) : [], evidence: { connects: 0, agents: new Set(), firstSeen: Infinity, bytes: 0 } };
      if (!preset && !s.hosts.includes(host)) s.hosts.push(host);
      s.evidence.connects += o.connects || 0;
      s.evidence.bytes += (o.bytesUp || 0) + (o.bytesDown || 0);
      s.evidence.firstSeen = Math.min(s.evidence.firstSeen, o.firstSeen || Infinity);
      for (const a of Object.keys(o.agents || {})) s.evidence.agents.add(a);
      byName.set(name, s);
    }
    const suggestions = [...byName.values()]
      .filter(s => !have.has(s.cli))
      .map(s => ({ ...s, evidence: { ...s.evidence, agents: s.evidence.agents.size, firstSeen: s.evidence.firstSeen === Infinity ? null : s.evidence.firstSeen } }))
      .sort((a, b) => b.evidence.connects - a.evidence.connects);
    // The preset library stays browsable even with zero traffic — operators must always be able
    // to guard a known CLI up front, before its first call.
    const suggestedNames = new Set(suggestions.map(s => s.cli));
    const presets = core.knownClis().filter(n => !have.has(n) && !suggestedNames.has(n)).map(n => ({ cli: n, preset: true, gate: core.getGate(n), hosts: core.hostsForCli(n) }));
    return send(res, 200, {
      protected: rules.map(r => ({
        cli: r.cli, mode: proxyToMode(r.proxy), inspection: r.inspection || 'off', direct: r.direct, enforcement: r.enforcement, gate: core.getGate(r.cli),
        hosts: (r.hosts && r.hosts.length ? r.hosts : core.hostsForCli(r.cli)), origin: r.origin || (core.hostsForCli(r.cli).length ? 'preset' : 'custom'),
        grant: core.proxyGrantActive(r) ? { by: r.proxyGrant.grantedBy, at: r.proxyGrant.grantedAt, exp: r.proxyGrant.exp, revertTo: proxyToMode(r.proxyGrant.revertTo || 'requires_approval') } : null,
        window: core.approvalWindowActive(r) ? { by: r.approvalWindow.by, until: r.approvalWindow.until } : null
      })),
      suggestions, presets
    });
  }
  if (req.method === 'POST' && p === '/api/clis') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const hosts = Array.isArray(body.hosts) ? body.hosts : null;
    const name = String(body.name || (hosts && hosts.length ? core.guardNameForHost(hosts[0]) : '')).trim();
    if (!name) return send(res, 400, { error: 'name_required' });
    try {
      const rule = (hosts && hosts.length) || body.mode
        ? core.addGuard(name, { hosts: hosts || undefined, mode: body.mode, by: 'dashboard', source: 'dashboard' })
        : core.ensureAccessRule(name);
      return send(res, 200, { cli: rule.cli, mode: proxyToMode(rule.proxy), hosts: rule.hosts, origin: rule.origin });
    } catch (e) { return send(res, 400, { error: e.message, pattern: e.pattern }); }
  }
  if (req.method === 'POST' && p.match(/^\/api\/clis\/[^/]+\/hosts$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    const hosts = (Array.isArray(body.hosts) ? body.hosts : []).map(h => String(h).trim().toLowerCase()).filter(Boolean);
    if (!hosts.length) return send(res, 400, { error: 'hosts_required' });
    for (const h of hosts) { if (!core.validHostPattern(h)) return send(res, 400, { error: 'invalid_host_pattern', pattern: h }); }
    if (!core.getAccessRule(name)) return send(res, 404, { error: 'unknown_guard' });
    const rule = core.setAccessRule(name, { hosts, expandedHosts: hosts.filter(h => !h.startsWith('*.')), by: 'dashboard', source: 'dashboard_hosts' });
    return send(res, 200, { cli: rule.cli, hosts: rule.hosts });
  }
  if (req.method === 'POST' && p.match(/^\/api\/clis\/[^/]+\/mode$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    let patch;
    try { patch = core.modeToAccessPatch(body.mode); }
    catch (e) { return send(res, 400, { error: 'invalid_mode', options: MODE_OPTIONS }); }
    const synced = syncDestinationBlocksForMode(name, body.mode);
    if (!synced.ok) return send(res, 409, { error: synced.error, helper: synced.helper });
    const rule = core.setAccessRule(name, { ...patch, by: 'dashboard', source: 'dashboard' });
    const resolvedPending = settlePendingForRule(name, rule, 'dashboard-policy');
    return send(res, 200, { cli: name, mode: proxyToMode(rule.proxy), direct: rule.direct, blockSync: synced, resolvedPending: resolvedPending.length });
  }
  if (req.method === 'POST' && p.match(/^\/api\/clis\/[^/]+\/inspect$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    try {
      const rule = core.setInspection(name, String(body.inspection));
      return send(res, 200, { cli: name, inspection: rule.inspection });
    } catch (e) {
      return send(res, 400, { error: 'invalid_inspection', options: ['off', 'strict', 'lenient'] });
    }
  }
  if (req.method === 'DELETE' && p.match(/^\/api\/clis\/[^/]+$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    return send(res, 200, { cli: name, removed: !!core.removeAccessRule(name) });
  }

  // --- egress observations (the traffic map) ---
  if (req.method === 'GET' && p === '/api/traffic') {
    const observations = await liveObservations();
    return send(res, 200, core.getTraffic({ observations, group: u.searchParams.get('group'), q: u.searchParams.get('q') }));
  }
  if (req.method === 'GET' && p.match(/^\/api\/traffic\/[^/]+$/)) {
    const host = decodeURIComponent(p.split('/')[3]);
    const { hosts, samples } = await liveObservations();
    const o = hosts[host];
    if (!o) return send(res, 404, { error: 'unknown_host' });
    const rule = core.ruleForHost(host);
    return send(res, 200, { ...o, host, guarded: !!rule, cli: rule ? rule.cli : (o.cli || core.cliForHost(host) || null), samples: samples.filter(x => x.host === host).slice(-50) });
  }
  if (req.method === 'POST' && p.match(/^\/api\/traffic\/[^/]+\/status$/)) {
    const host = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    const status = String(body.status || '');
    if (!['unguarded', 'watching', 'ignored'].includes(status)) return send(res, 400, { error: 'invalid_status', options: ['unguarded', 'watching', 'ignored'] });
    const out = core.setObservationStatus(host, status);
    if (!out) return send(res, 404, { error: 'unknown_host' });
    return send(res, 200, out);
  }

  // --- agents: the live roster (firewall-style) ---
  // Union of every identity observed in traffic, registered agents, and Valiron-rated agents.
  // Activity comes from the observation samples ring; per-agent drill-in via ?id=.
  if (req.method === 'GET' && p === '/api/agents') {
    const { hosts: observed, samples } = await liveObservations();
    const wantId = u.searchParams.get('id');
    const roster = new Map();
    const entry = (id) => { const k = id || '_unattributed'; if (!roster.has(k)) roster.set(k, { agentId: k, connects: 0, bytes: 0, destinations: 0, lastSeen: 0, hosts: [] }); return roster.get(k); };
    for (const [host, o] of Object.entries(observed)) {
      for (const [aid, n] of Object.entries(o.agents || {})) {
        const e = entry(aid);
        e.connects += n; e.destinations += 1; e.hosts.push({ host, connects: n, lastSeen: o.lastSeen, guarded: !!core.ruleForHost(host) });
      }
    }
    for (const sm of samples) { const e = entry(sm.agentId); e.lastSeen = Math.max(e.lastSeen, sm.ts || 0); }
    for (const a of core.listAgents()) { const e = entry(a.agentId); e.name = a.name; e.registered = true; }
    for (const t of core.listTrust()) { const e = entry(t.agentId); e.trust = { tier: t.tier, risk: t.risk, route: t.route, action: t.action, score: t.score }; }
    const NOW = Date.now();
    const agents = [...roster.values()].map(a => ({ ...a, hosts: undefined, active: !!a.lastSeen && (NOW - a.lastSeen) < 120000 }))
      .sort((x, y) => (y.lastSeen || 0) - (x.lastSeen || 0));
    if (wantId) {
      const a = roster.get(wantId);
      if (!a) return send(res, 404, { error: 'unknown_agent' });
      const decisions = core.getAudit().filter(e => e.agentId === (wantId === '_unattributed' ? undefined : wantId) && e.host).slice(-20).reverse();
      const feed = samples.filter(sm => (sm.agentId || '_unattributed') === wantId).slice(-30).reverse();
      return send(res, 200, { ...a, active: !!a.lastSeen && (NOW - a.lastSeen) < 120000, hosts: a.hosts.sort((x, y) => (y.lastSeen || 0) - (x.lastSeen || 0)), decisions, feed });
    }
    return send(res, 200, { agents });
  }
  if (req.method === 'POST' && p === '/api/agents') {
    const body = JSON.parse((await readBody(req)) || '{}');
    const agentId = String(body.agentId || body.id || '').trim();
    if (!agentId) return send(res, 400, { error: 'agentId_required' });
    return send(res, 200, core.addAgent(agentId, { name: body.name, command: body.command }));
  }
  if (req.method === 'DELETE' && p.match(/^\/api\/agents\/[^/]+$/)) {
    const agentId = decodeURIComponent(p.split('/')[3]);
    return send(res, 200, { agentId, removed: !!core.removeAgent(agentId) });
  }

  // --- trust + policy ---
  if (req.method === 'GET' && p === '/api/trust') {
    const agents = core.listTrust().map(t => {
      const behavior = (core.getBehavior(t.agentId) || []).reduce((m, e) => { m[e.event] = (m[e.event] || 0) + 1; return m; }, {});
      return { agentId: t.agentId, tier: t.tier, risk: t.risk, route: t.route, score: t.score, action: t.action, reason: t.reason, behavior };
    });
    return send(res, 200, { policy: policy.loadPolicy(), agents });
  }
  if (req.method === 'POST' && p === '/api/policy') {
    const body = JSON.parse((await readBody(req)) || '{}');
    if (body.reset) { core.setRuntimeConfig({ valironPolicy: {} }); return send(res, 200, policy.loadPolicy()); }
    if (!body.profile || !policy.PROFILES[body.profile]) return send(res, 400, { error: 'unknown_profile', options: Object.keys(policy.PROFILES) });
    core.setRuntimeConfig({ valironPolicy: { ...(core.getRuntimeConfig().valironPolicy || {}), profile: body.profile } });
    return send(res, 200, policy.loadPolicy());
  }

  // --- approvals (dashboard) ---
  if (req.method === 'POST' && (p === '/api/approve' || p === '/api/deny')) {
    const body = JSON.parse((await readBody(req)) || '{}');
    const status = p.endsWith('approve') ? 'approved' : 'denied';
    const before = ap.getApproval(body.id);
    const resolved = ap.resolve(body.id, status, body.approver || 'dashboard');
    if (resolved && before && before.slack && slack.isEnabled()) slack.update(before.slack, resolved, status, resolved.approver, { cli: before.cli, dashboardUrl: dashboardUrl() }).catch(() => {});
    // Optional standing grant alongside the approval: "allow this CLI for 10 minutes / until
    // reverted". Records what gate it suspends, syncs destination blocks, settles other holds.
    let grant = null;
    if (status === 'approved' && body.grant && before && !before.cli && before.host) {
      // First-contact approval with a grant: "Always allow this host" / "Allow for 10 minutes"
      // creates (or extends) a guard covering the host — the moment the system learns a rule.
      const durationMs = body.grant.durationMs == null ? null : Number(body.grant.durationMs);
      if (durationMs != null && !(durationMs > 0)) return send(res, 400, { error: 'invalid_grant_duration' });
      const hosts = (Array.isArray(body.grant.hosts) && body.grant.hosts.length ? body.grant.hosts : [before.host]);
      try {
        const rule = core.addGuard(body.grant.name || core.guardNameForHost(hosts[0]), {
          hosts, mode: 'allow', durationMs, by: body.approver || 'dashboard', source: 'decision_grant'
        });
        return send(res, 200, { ...resolved, grant: rule.proxyGrant, cli: rule.cli, hosts: rule.hosts });
      } catch (e) { return send(res, 400, { error: e.message, pattern: e.pattern, resolved }); }
    }
    if (status === 'approved' && body.grant) {
      const durationMs = body.grant.durationMs == null ? null : Number(body.grant.durationMs);
      if (durationMs != null && !(durationMs > 0)) return send(res, 400, { error: 'invalid_grant_duration' });
      if (!before || !before.cli) return send(res, 404, { error: 'unknown_approval_for_grant', resolved });
      const prevRule = core.getAccessRule(before.cli) || core.ensureAccessRule(before.cli);
      const synced = syncDestinationBlocksForMode(before.cli, 'allow');
      if (!synced.ok) return send(res, 409, { error: synced.error, helper: synced.helper, resolved });
      const rule = core.grantProxyAccess(before.cli, {
        by: body.approver || 'dashboard', source: 'decision_grant', durationMs,
        revertTo: prevRule.proxy !== 'allowed' ? prevRule.proxy : undefined
      });
      settlePendingForRule(before.cli, rule, body.approver || 'dashboard');
      grant = rule.proxyGrant;
    }
    // Denying a first contact can make it stick: "Block this host always" writes a deny guard.
    if (status === 'denied' && body.block && before && !before.cli && before.host) {
      const hosts = (Array.isArray(body.block.hosts) && body.block.hosts.length ? body.block.hosts : [before.host]);
      try {
        const rule = core.addGuard(core.guardNameForHost(hosts[0]), { hosts, mode: 'deny', by: body.approver || 'dashboard', source: 'decision_block' });
        return send(res, 200, { ...resolved, blocked: rule.cli, hosts: rule.hosts });
      } catch (e) { return send(res, 400, { error: e.message, pattern: e.pattern, resolved }); }
    }
    return send(res, 200, { ...resolved, grant });
  }
  if (req.method === 'POST' && p.match(/^\/api\/clis\/[^/]+\/revoke-grant$/)) {
    const name = decodeURIComponent(p.split('/')[3]);
    const body = JSON.parse((await readBody(req)) || '{}');
    const rule = core.revokeProxyGrant(name, { by: body.by || 'dashboard', source: 'dashboard_revoke' });
    if (!rule) return send(res, 404, { error: 'no_active_grant' });
    const synced = syncDestinationBlocksForMode(name, proxyToMode(rule.proxy));
    return send(res, 200, { cli: name, mode: proxyToMode(rule.proxy), blockSync: synced });
  }

  // --- Slack approval callbacks ---
  if (req.method === 'GET' && p === '/api/slack/decision') return send(res, 200, slackDecisionConfirmPage(Object.fromEntries(u.searchParams.entries())), 'text/html; charset=utf-8');
  if (req.method === 'POST' && p === '/api/slack/decision') {
    const raw = await readBody(req);
    const params = (req.headers['content-type'] || '').includes('application/json') ? JSON.parse(raw || '{}') : querystring.parse(raw);
    return handleSlackDecision(params, res);
  }
  if (req.method === 'POST' && p === '/api/slack/interactivity') {
    const raw = await readBody(req);
    if (!slack.verifySignature(raw, req.headers['x-slack-request-timestamp'], req.headers['x-slack-signature'])) return send(res, 401, { error: 'bad_signature' });
    const payload = JSON.parse(querystring.parse(raw).payload || '{}');
    const action = (payload.actions || [])[0] || {};
    const status = (action.action_id === 'allow') ? 'approved' : 'denied';
    const before = ap.getApproval(action.value);
    if (before && before.status !== 'pending') return send(res, 200, { text: `Already ${before.status} by ${before.approver}` });
    const who = '@' + ((payload.user && payload.user.username) || 'slack');
    const resolved = ap.resolve(action.value, status, who);
    const target = payload.response_url ? { responseUrl: payload.response_url } : (before && before.slack) || {};
    if (resolved && (target.responseUrl || target.channel)) slack.update(target, resolved, status, who, { cli: before && before.cli }).catch(() => {});
    return send(res, 200, '');
  }

  send(res, 404, { error: 'not_found' });
 } catch (err) {
  // A malformed/oversized body or any unexpected throw must become an HTTP error response,
  // never an unhandled rejection (which would crash the whole server process on Node 15+).
  const status = err && err.httpStatus ? err.httpStatus : 400;
  if (!res.headersSent) {
    const error = status === 413 ? 'body_too_large' : 'bad_request';
    try { send(res, status, { error, detail: err && err.message }); } catch (e) { try { res.destroy(); } catch (e2) {} }
  } else {
    try { res.destroy(); } catch (e) {}
  }
 }
});
server.listen(PORT, () => process.stderr.write(`[KEYRING] dashboard + approval server on :${PORT}\n`));
module.exports = server;
