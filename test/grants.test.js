// Standing grants: approve-with-grant from the decision card, revertTo capture,
// revoke restoring the suspended gate, timed expiry, and the API surface.
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const net = require('net');
const http = require('http');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-grants-test-' + Date.now() + '.json');
const core = require('../src/core');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// --- core: revertTo capture + revoke ---
core.ensureAccessRule('railway');
core.askHumanApproval('railway', { by: 'op' });
let rule = core.grantProxyAccess('railway', { by: 'op', durationMs: 600000 });
ok('grant activates', core.proxyGrantActive(rule));
ok('grant remembers the suspended gate', rule.proxyGrant.revertTo === 'ask_human');
ok('grant carries expiry', rule.proxyGrant.exp > Date.now());
rule = core.revokeProxyGrant('railway', { by: 'op' });
ok('revoke restores ask_human', rule.proxy === 'ask_human' && !rule.proxyGrant);
ok('revoke without grant is null', core.revokeProxyGrant('railway') === null);

// forever grant: no expiry, explicit revertTo wins
core.grantProxyAccess('railway', { by: 'op', revertTo: 'requires_approval' });
rule = core.getAccessRule('railway');
ok('forever grant has no expiry and stays active', rule.proxyGrant.exp === null && core.proxyGrantActive(rule));
ok('explicit revertTo wins', rule.proxyGrant.revertTo === 'requires_approval');
core.revokeProxyGrant('railway', { by: 'op' });

// --- e2e: approve-with-grant via the API, enforcement via the proxy ---
const REPO = path.join(__dirname, '..');
const ENV = { ...process.env, KEYRING_PROXY_PORT: '18090', PORT: '13090', KEYRING_SERVER_PORT: '13090', KEYRING_TASK: 'demo', KEYRING_APPROVAL_TIMEOUT: '8000', KEYRING_APPROVAL_WINDOW_MS: '500', KEYRING_TRUST_CLI_HEADER: '1', KEYRING_UNKNOWN_HOST: 'log' };
core.createTask('demo');
const upstream = net.createServer(s => s.on('data', () => s.end('pong'))).listen(19090);
const dash = spawn('node', [path.join(REPO, 'src/server.js')], { env: ENV, stdio: 'ignore' });
const proxy = spawn('node', [path.join(REPO, 'src/proxy.js')], { env: ENV, stdio: 'ignore' });
const api = (m, p, b) => new Promise((res, rej) => { const r = http.request({ host: '127.0.0.1', port: 13090, path: p, method: m, headers: { 'content-type': 'application/json' } }, rr => { let d = ''; rr.on('data', c => d += c); rr.on('end', () => res({ code: rr.statusCode, body: JSON.parse(d || '{}') })); }); r.on('error', rej); if (b) r.write(JSON.stringify(b)); r.end(); });
const call = (wait = true) => new Promise(res => { const c = net.connect(18090, '127.0.0.1', () => c.write('CONNECT 127.0.0.1:19090 HTTP/1.1\r\nHost: x\r\nx-keyring-cli: railway\r\n\r\n')); let b = '', s = false; c.on('data', d => { b += d; if (b.includes('200') && !s) { s = true; c.write('ping'); } if (b.includes('pong')) c.end(); }); c.on('close', () => res(b.includes('pong'))); c.on('error', () => res(false)); if (!wait) setTimeout(() => res('held'), 400); setTimeout(() => { try { c.destroy(); } catch (e) {} }, 9000); });
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  await sleep(900);
  core.askHumanApproval('railway', { by: 'test' });

  // a held call, approved WITH a 10-minute grant
  const held = call();
  let pend = []; for (let i = 0; i < 20 && !pend.length; i++) { await sleep(250); pend = (await api('GET', '/api/pending')).body; }
  ok('call held', pend.length === 1);
  const ap1 = await api('POST', '/api/approve', { id: pend[0].id, approver: 'tester', grant: { durationMs: 600000 } });
  ok('approve+grant returns the grant', ap1.code === 200 && ap1.body.grant && ap1.body.grant.exp > Date.now());
  ok('held call completes', await held);
  ok('next call rides the grant (no hold)', (await call()) === true && (await api('GET', '/api/pending')).body.length === 0);

  // /api/clis exposes it; revoke restores the gate
  let clis = (await api('GET', '/api/clis')).body.protected;
  let rw = clis.find(c => c.cli === 'railway');
  ok('grant visible on /api/clis', rw && rw.grant && rw.grant.by === 'tester' && rw.grant.revertTo === 'ask_human');
  const rv = await api('POST', '/api/clis/railway/revoke-grant', { by: 'tester' });
  ok('revoke restores Ask Human', rv.code === 200 && rv.body.mode === 'ask_human');
  ok('call holds again after revoke', (await call(false)) === 'held');
  await sleep(300); pend = (await api('GET', '/api/pending')).body;
  if (pend.length) await api('POST', '/api/deny', { id: pend[0].id, approver: 'tester' });

  // timed expiry: grant lapses, the gate it suspended comes back on the next call
  await sleep(400);
  core.grantProxyAccess('railway', { by: 'tester', durationMs: 600, revertTo: 'ask_human' });
  ok('short grant passes while live', (await call()) === true);
  await sleep(800);
  ok('expired grant holds again', (await call(false)) === 'held');
  await sleep(300);
  ok('expiry restored ask_human (not a hardcoded mode)', (core.getAccessRule('railway')).proxy === 'ask_human');
  pend = (await api('GET', '/api/pending')).body;
  if (pend.length) await api('POST', '/api/deny', { id: pend[0].id, approver: 'tester' });

  // validation
  ok('zero duration rejected', (await api('POST', '/api/approve', { id: 'x', approver: 't', grant: { durationMs: 0 } })).code !== 200);
  ok('revoke without grant 404s', (await api('POST', '/api/clis/railway/revoke-grant', {})).code === 404);

  proxy.kill(); dash.kill(); upstream.close();
  try { require('fs').unlinkSync(process.env.KEYRING_STATE); } catch (e) {}
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
