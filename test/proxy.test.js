// Egress proxy enforcement — the actual security boundary. Drives the CONNECT proxy with
// raw sockets and a stubbed trust evaluation + fake upstream, asserting that each access
// state produces the right outcome: deny/untrusted/kill-switch refuse; allow/auto tunnel.
const os = require('os');
const path = require('path');
const net = require('net');

process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-proxy-test-' + Date.now() + '.json');
const PROXY_PORT = 18080;
process.env.KEYRING_PROXY_PORT = String(PROXY_PORT);
process.env.KEYRING_TASK = 'default';
process.env.KEYRING_APPROVAL_TIMEOUT = '5000'; // generous: scenario 7 approves a held request mid-wait
process.env.KEYRING_TRUST_CLI_HEADER = '1'; // tests route loopback targets through named gates
process.env.KEYRING_UNKNOWN_HOST = 'log'; // scenario 6 asserts the log posture; hold/block live in unknown-host.test.js
for (const k of ['SLACK_BOT_TOKEN', 'SLACK_APPROVAL_CHANNEL', 'KEYRING_DASHBOARD_URL']) {
  if (process.env[k] == null) process.env[k] = ''; // keep Slack disabled / hermetic
}

const core = require('../src/core');
const ap = require('../src/approver');
const trust = require('../src/trust');
require('../src/proxy'); // starts listening on PROXY_PORT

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

// Issue a CONNECT through the proxy and return the proxy's response head.
function connect(target, headers) {
  return new Promise(resolve => {
    const sock = net.connect(PROXY_PORT, '127.0.0.1', () => {
      let req = `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n`;
      for (const [k, v] of Object.entries(headers || {})) req += `${k}: ${v}\r\n`;
      sock.write(req + '\r\n');
    });
    let data = '';
    sock.on('data', c => { data += c.toString(); if (data.includes('\r\n\r\n')) { sock.destroy(); resolve(data); } });
    sock.on('error', () => resolve(data || 'ERROR'));
    sock.setTimeout(3000, () => { sock.destroy(); resolve(data || 'TIMEOUT'); });
  });
}

(async () => {
  // Fake upstream the proxy tunnels to when it allows a request.
  const upstream = net.createServer(s => s.on('error', () => {}));
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${upstream.address().port}`;
  const H = { 'x-keyring-cli': 'gh', 'x-keyring-agent': 'agent-test' };

  core.createTask('default');
  await waitForPort(PROXY_PORT);

  // 1) Block (deny) -> refuse outright, no trust evaluation.
  core.denyProxyGrant('gh', { by: 'test' });
  ok('denied CLI -> 403 Access Disabled', /403/.test(await connect(target, H)));

  // 2) Allow with an active grant -> tunnel through.
  core.grantProxyAccess('gh', { by: 'test', durationMs: null });
  ok('allowed CLI -> 200 tunnel established', /200 Connection Established/.test(await connect(target, H)));

  // 3) Ask-Valiron + trusted agent (auto) -> tunnel through.
  core.requireProxyApproval('gh', { by: 'test' });
  trust.evaluate = async () => ({ action: 'auto', tier: 'AAA', risk: 'GREEN', route: 'prod', score: 98, reason: 'trusted_auto_approved' });
  ok('ask-valiron + trusted -> 200 tunnel established', /200 Connection Established/.test(await connect(target, H)));

  // 4) Ask-Valiron + untrusted agent (block) -> refuse.
  trust.evaluate = async () => ({ action: 'block', tier: 'C', risk: 'RED', route: 'sandbox_only', score: 10, reason: 'agent_untrusted' });
  ok('ask-valiron + untrusted -> 403 Agent Untrusted', /403/.test(await connect(target, H)));

  // 5) Kill-switch: cancel the bound task -> refuse even an otherwise-allowed CLI.
  core.grantProxyAccess('gh', { by: 'test', durationMs: null });
  core.cancelTask('default');
  ok('cancelled task (kill-switch) -> 403 Task Not Active', /403/.test(await connect(target, H)));

  // 6) Unguarded host passes straight through (KEYRING governs only guarded CLIs).
  core.createTask('default');
  ok('unguarded host -> 200 pass-through', /200 Connection Established/.test(await connect(target, {})));

  // 7) Ask-Human + a SINGLE human approval opens a short window: the held request tunnels, and
  //    the next request (e.g. railway login's next poll) also passes within the window without a
  //    fresh prompt. This is the "approve once -> login completes" fix.
  core.askHumanApproval('gh', { by: 'test' });
  const held = connect(target, H);                 // holds, waiting for a human
  await new Promise(r => setTimeout(r, 600));
  const ghPending = ap.listPending('default').filter(a => a.cli === 'gh');
  ok('ask-human created exactly one pending for the held request', ghPending.length === 1);
  ap.resolve(ghPending[ghPending.length - 1].id, 'approved', 'dashboard-tester'); // simulate dashboard approval
  ok('held request tunnels after the human approves', /200 Connection Established/.test(await held));
  const beforeNext = ap.listPending('default').filter(a => a.cli === 'gh').length;
  ok('next poll within the window tunnels (approve once)', /200 Connection Established/.test(await connect(target, H)));
  const afterNext = ap.listPending('default').filter(a => a.cli === 'gh').length;
  ok('next poll did NOT create a new prompt', afterNext === beforeNext);

  upstream.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL harness:', e.message); console.log('\n0 passed, 1 failed'); process.exit(1); });
