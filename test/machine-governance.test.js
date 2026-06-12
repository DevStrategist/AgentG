// Machine-path governance — step 2's second half. Drives the CONNECT proxy as a *cooperative
// app* (system proxy on, no identity headers, attribution stubbed via the test seam) and
// asserts the mode contract: learning/observing pass everything and only record; governing
// applies the guards — Deny refuses immediately (the live-smoke regression: it used to tunnel
// and hang), Allow passes while granted, Ask holds for a human. Unguarded hosts pass under
// governing even when the *agent* unknown-host posture is block: machine scope enforces the
// guards you set, it never inherits agent posture onto your browser.
const os = require('os');
const path = require('path');
const net = require('net');

process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-machine-gov-test-' + Date.now() + '.json');
const PROXY_PORT = 18086;
process.env.KEYRING_PROXY_PORT = String(PROXY_PORT);
process.env.KEYRING_TASK = 'default';
process.env.KEYRING_APPROVAL_TIMEOUT = '4000';
process.env.KEYRING_UNKNOWN_HOST = 'block'; // strict agent posture — must NOT leak onto machine flows
process.env.KEYRING_MACHINE_FLUSH_MS = '50'; // flows are queued + batch-flushed; keep the test snappy
process.env.KEYRING_TEST_MACHINE_ATT = JSON.stringify({
  pid: 4242, jail: false, processName: 'Safari',
  executablePath: '/Applications/Safari.app/Contents/MacOS/Safari', parentChain: ['launchd']
});
for (const k of ['SLACK_BOT_TOKEN', 'SLACK_APPROVAL_CHANNEL', 'KEYRING_DASHBOARD_URL']) {
  if (process.env[k] == null) process.env[k] = '';
}

const core = require('../src/core');
const ap = require('../src/approver');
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

// A machine-flow CONNECT: no identity headers — exactly what Safari sends.
function connect(target, timeoutMs = 6000) {
  return new Promise(resolve => {
    const sock = net.connect(PROXY_PORT, '127.0.0.1', () => {
      sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`);
    });
    let data = '';
    sock.on('data', c => { data += c.toString(); if (data.includes('\r\n\r\n')) { sock.destroy(); resolve(data); } });
    sock.on('error', () => resolve(data || 'ERROR'));
    sock.setTimeout(timeoutMs, () => { sock.destroy(); resolve(data || 'TIMEOUT'); });
  });
}

(async () => {
  const upstream = net.createServer(s => s.on('error', () => {}));
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${upstream.address().port}`;

  await waitForPort(PROXY_PORT);
  core.setSystemProxy({ on: true, port: PROXY_PORT, services: ['Wi-Fi'], by: 'test' });

  // 1) Observing: everything passes, guarded or not — observe-only is a contract.
  core.setMachineMode('observing', { by: 'test' });
  core.addGuard('loopback', { hosts: ['127.0.0.1'], mode: 'deny', by: 'test' });
  ok('observing + denied guard -> still tunnels (observe-only)', /200 Connection Established/.test(await connect(target)));

  // 2) Governing + Deny -> immediate 403, never a hanging tunnel (the live-smoke regression).
  core.setMachineMode('governing', { by: 'test' });
  const t0 = Date.now();
  const denied = await connect(target);
  ok('governing + denied guard -> 403 Access Disabled', /403/.test(denied) && /Access Disabled/.test(denied));
  ok('the refusal is immediate, not a timeout', Date.now() - t0 < 1500);
  const aud = core.getAudit().filter(e => e.decision === 'denied' && e.reason === 'access_disabled' && e.provenance === 'app');
  ok('the denial lands in the audit with app provenance + process name', aud.length >= 1 && aud[aud.length - 1].processName === 'Safari');

  // 3) Governing + Allow (active grant) -> tunnel.
  core.grantProxyAccess('loopback', { by: 'test', durationMs: null });
  ok('governing + allowed guard -> 200 tunnel established', /200 Connection Established/.test(await connect(target)));

  // 4) Governing + Ask -> held for a human; approval releases it, with the app named on the hold.
  core.requireProxyApproval('loopback', { by: 'test' });
  const held = connect(target);
  let pending = null;
  for (let i = 0; i < 40 && !pending; i++) { await new Promise(r => setTimeout(r, 100)); pending = ap.listPending().find(p => p.host === '127.0.0.1'); }
  ok('governing + ask -> a hold is created', !!pending);
  ok('the hold names the app and its provenance', !!pending && pending.processName === 'Safari' && pending.provenance === 'app');
  if (pending) ap.resolve(pending.id, 'approved', 'test-human');
  ok('approving the hold releases the tunnel', /200 Connection Established/.test(await held));

  // 5) Governing + Ask, denied by the human -> refused.
  const held2 = connect(target);
  let pending2 = null;
  for (let i = 0; i < 40 && !pending2; i++) { await new Promise(r => setTimeout(r, 100)); pending2 = ap.listPending().find(p => p.host === '127.0.0.1'); }
  if (pending2) ap.resolve(pending2.id, 'denied', 'test-human');
  ok('denying the hold refuses the tunnel', /403/.test(await held2));

  // 6) Governing + unguarded host -> passes even though the agent posture is block.
  const upstream2 = net.createServer(s => s.on('error', () => {}));
  await new Promise(r => upstream2.listen(0, '127.0.0.1', r));
  // a second loopback port would still match the loopback guard by host — use a distinct guard-free host
  // pattern instead: remove the guard, prove pass-through, restore nothing (state file is throwaway).
  core.removeAccessRule('loopback');
  ok('governing + unguarded host -> tunnels (no invented guards, agent posture stays agent-only)',
    /200 Connection Established/.test(await connect(target)));
  upstream2.close();

  // 7) Learning: observe-only, like observing — even with a denied guard back in place.
  core.addGuard('loopback', { hosts: ['127.0.0.1'], mode: 'deny', by: 'test' });
  core.setMachineMode('learning', { by: 'test' });
  ok('learning + denied guard -> still tunnels (observe-only)', /200 Connection Established/.test(await connect(target)));

  // 8) Machine off / jail-descended attribution -> the agent pipeline judges it (fail closed).
  core.setMachineMode('governing', { by: 'test' });
  process.env.KEYRING_TEST_MACHINE_ATT = JSON.stringify({ pid: 4243, jail: true, processName: 'node' });
  const asAgent = await connect(target);
  ok('jail-descended client falls through to the agent pipeline', !/200 Connection Established/.test(asAgent) && /403/.test(asAgent));

  // 9) The capture record is intact: machine traffic rows carry the real hostname + method.
  // Flows are queued and batch-flushed (one store write per window — per-flow writes froze
  // event loops in lock waits at machine volume); force the flush before reading the ledger.
  await new Promise(r => setTimeout(r, 120));
  core.flushMachineFlows();
  const rows = core.getTraffic().hosts || [];
  const mrow = rows.find(r => r.host === '127.0.0.1' && r.attributionMethod === 'system-proxy' && r.provenance === 'app');
  ok('machine flows are recorded with system-proxy attribution', !!mrow && mrow.processName === 'Safari');

  upstream.close();
  console.log(`\nmachine-governance: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
