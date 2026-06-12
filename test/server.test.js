// Dashboard/approval HTTP server robustness: a malformed or oversized request body
// must produce an error response, not crash the process or hang the socket.
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const net = require('net');

process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-server-test-' + Date.now() + '.json');
const PORT = 13571;
process.env.KEYRING_SERVER_PORT = String(PORT);
// Keep the server hermetic: empty (non-null) values stop .env real secrets from loading
// and keep Slack disabled.
for (const k of ['SLACK_BOT_TOKEN', 'SLACK_APPROVAL_CHANNEL', 'SLACK_SIGNING_SECRET', 'KEYRING_DASHBOARD_URL']) {
  if (process.env[k] == null) process.env[k] = '';
}

const core = require('../src/core');
require('../src/server');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

function waitForPort(port, tries = 50) {
  return new Promise((resolve, reject) => {
    const attempt = n => {
      const s = net.connect(port, '127.0.0.1');
      s.on('connect', () => { s.destroy(); resolve(); });
      s.on('error', () => { s.destroy(); n <= 0 ? reject(new Error('server never listened')) : setTimeout(() => attempt(n - 1), 50); });
    };
    attempt(tries);
  });
}

function request(method, p, body, headers, timeoutMs = 4000) {
  return new Promise(resolve => {
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: p, headers: headers || {} }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d }));
    });
    req.on('error', () => resolve({ status: 0, body: '' }));
    req.setTimeout(timeoutMs, () => { req.destroy(); resolve({ status: -1, body: 'TIMEOUT' }); });
    if (body != null) req.write(body);
    req.end();
  });
}

(async () => {
  await waitForPort(PORT);

  // Fix 1: malformed JSON must not crash or hang — it returns a 4xx and the server stays up.
  const bad = await request('POST', '/api/clis', 'this-is-not-json', { 'content-type': 'application/json' });
  ok('malformed JSON body -> 400 (no crash, no hang)', bad.status === 400);

  // Server still serving after the bad request (proves it didn't crash).
  const good = await request('POST', '/api/clis', JSON.stringify({ name: 'gh' }), { 'content-type': 'application/json' });
  ok('valid request still served after malformed one', good.status === 200 && /"gh"/.test(good.body));

  // Fix 4: an oversized body is rejected with 413 rather than buffered unbounded.
  const big = 'x'.repeat(2 * 1024 * 1024);
  const oversize = await request('POST', '/api/clis', big, { 'content-type': 'application/json' });
  ok('oversized body -> 413 (bounded)', oversize.status === 413);

  // Dashboard still renders.
  const home = await request('GET', '/');
  ok('GET / serves the dashboard', home.status === 200 && /<!doctype html>/i.test(home.body));

  // Machine scope API: local helper/proxy can report non-jail process egress, and the
  // dashboard can see, name, and adopt the resulting source.
  const mode = await request('POST', '/api/machine', JSON.stringify({ mode: 'learning', durationMs: 60000 }), { 'content-type': 'application/json' });
  ok('POST /api/machine enters learning mode', mode.status === 200 && /"mode":"learning"/.test(mode.body) && /"until":/.test(mode.body));

  const flow1 = await request('POST', '/api/machine/flows', JSON.stringify({
    processName: 'spawned-agent',
    executablePath: '/tmp/spawned-agent',
    binaryHash: 'sha256:server',
    parentChain: ['node'],
    host: 'api.openai.com',
    port: 443
  }), { 'content-type': 'application/json' });
  const flow2 = await request('POST', '/api/machine/flows', JSON.stringify({
    processName: 'spawned-agent',
    executablePath: '/tmp/spawned-agent',
    binaryHash: 'sha256:server',
    parentChain: ['node'],
    host: 'api.github.com',
    port: 443
  }), { 'content-type': 'application/json' });
  const flowBody = JSON.parse(flow2.body || '{}');
  core.flushMachineFlows();
  const recognized = core.getSource(flowBody.source && flowBody.source.srcId);
  ok('POST /api/machine/flows recognizes spawned agent source', flow1.status === 200 && flow2.status === 200 && recognized && recognized.agentLike === true);

  const named = await request('POST', `/api/sources/${encodeURIComponent(flowBody.source.srcId)}`, JSON.stringify({ name: 'Spawned agent' }), { 'content-type': 'application/json' });
  ok('POST /api/sources/:id renames source', named.status === 200 && /Spawned agent/.test(named.body));

  const adopt = await request('POST', `/api/sources/${encodeURIComponent(flowBody.source.srcId)}/adopt`, JSON.stringify({ by: 'server-test' }), { 'content-type': 'application/json' });
  ok('POST /api/sources/:id/adopt creates an agent identity', adopt.status === 200 && /"agentId"/.test(adopt.body));

  const sources = await request('GET', '/api/sources');
  ok('GET /api/sources includes agent-like source', sources.status === 200 && /"agentLike":true/.test(sources.body));

  // Watcher startup can report hundreds of sockets at once. The ingestion endpoint must
  // enqueue those rows instead of forcing one synchronous state rewrite per flow and starving
  // the dashboard event loop.
  const flood = [];
  for (let i = 0; i < 220; i++) {
    flood.push(request('POST', '/api/machine/flows', JSON.stringify({
      processName: 'watcher-flood',
      executablePath: '/tmp/watcher-flood',
      binaryHash: 'sha256:flood',
      host: `203.0.113.${i % 250}`,
      port: 443
    }), { 'content-type': 'application/json' }));
  }
  await new Promise(r => setTimeout(r, 20));
  const t0 = Date.now();
  const responsive = await request('GET', '/api/machine', null, null, 750);
  ok('machine status stays responsive while watcher flow ingestion bursts', responsive.status === 200 && Date.now() - t0 < 900);
  await Promise.all(flood);
  core.flushMachineFlows();

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL harness:', e.message); console.log('\n0 passed, 1 failed'); process.exit(1); });
