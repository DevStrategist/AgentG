// Govern-all-egress: what happens when a destination matches no guard. The policy profile's
// unknownHost posture decides — log (pass + audit), hold (ask a human), block (refuse) — and
// host-first rule resolution governs anything a guard's patterns cover, custom or preset.
const os = require('os');
const path = require('path');
const net = require('net');

process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-unknown-test-' + Date.now() + '.json');
const PROXY_PORT = 18085;
process.env.KEYRING_PROXY_PORT = String(PROXY_PORT);
process.env.KEYRING_TASK = 'default';
process.env.KEYRING_APPROVAL_TIMEOUT = '3000';
for (const k of ['SLACK_BOT_TOKEN', 'SLACK_APPROVAL_CHANNEL', 'KEYRING_DASHBOARD_URL']) {
  if (process.env[k] == null) process.env[k] = '';
}

const core = require('../src/core');
const ap = require('../src/approver');
require('../src/proxy');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };
const setPosture = (unknownHost) => core.setRuntimeConfig({ valironPolicy: { unknownHost } });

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
    sock.setTimeout(5000, () => { sock.destroy(); resolve(data || 'TIMEOUT'); });
  });
}

(async () => {
  const upstream = net.createServer(s => s.on('error', () => {}));
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const target = `127.0.0.1:${upstream.address().port}`;
  await waitForPort(PROXY_PORT);
  core.createTask('default');

  console.log('unknown-destination postures:');

  ok('default posture tunnels unknown destinations',
    /200 Connection Established/.test(await connect(target)) &&
    core.getAudit().some(e => e.reason === 'unknown_host_logged' && e.host === '127.0.0.1'));

  // log -> pass through, but nothing passes silently: it lands in the audit stream.
  setPosture('log');
  ok('log posture tunnels', /200 Connection Established/.test(await connect(target)));
  ok('log posture audits', core.getAudit().some(e => e.reason === 'unknown_host_logged' && e.host === '127.0.0.1'));

  // block -> refused outright with its own reason.
  setPosture('block');
  ok('block posture refuses', /403/.test(await connect(target)));
  ok('block posture audits', core.getAudit().some(e => e.reason === 'unknown_destination_blocked'));

  // hold -> first contact waits for a human; approval lets exactly that call through.
  setPosture('hold');
  const heldApprove = connect(target);
  await new Promise(r => setTimeout(r, 600));
  let pending = ap.listPending().find(a => a.host === '127.0.0.1');
  ok('hold posture creates a first-contact pending', !!pending && pending.unknown === true);
  ap.resolve(pending.id, 'approved', 'test');
  ok('approved first contact tunnels', /200 Connection Established/.test(await heldApprove));

  // hold -> denial refuses.
  const heldDeny = connect(target);
  await new Promise(r => setTimeout(r, 600));
  pending = ap.listPending().find(a => a.host === '127.0.0.1');
  ok('next contact holds again (approve once is once)', !!pending);
  ap.resolve(pending.id, 'denied', 'test');
  ok('denied first contact refuses', /403/.test(await heldDeny));

  console.log('host-first rule resolution through the proxy:');

  // A custom guard's deny rule beats every posture: the host is governed now.
  core.addGuard('loopback', { hosts: ['127.0.0.1'], mode: 'deny', by: 'test' });
  setPosture('log');
  ok('custom deny guard refuses even under log posture', /403/.test(await connect(target)));

  // Allow grant on the custom guard tunnels.
  core.addGuard('loopback', { hosts: ['127.0.0.1'], mode: 'allow', by: 'test' });
  ok('custom allow guard tunnels', /200 Connection Established/.test(await connect(target)));

  // Exact-host rule must beat a wildcard rule from another guard (precedence is the boundary).
  core.addGuard('wild', { hosts: ['*.precedence.test'], mode: 'deny', by: 'test' });
  core.addGuard('precise', { hosts: ['api.precedence.test'], mode: 'allow', by: 'test' });
  ok('exact beats wildcard', core.ruleForHost('api.precedence.test').cli === 'precise');
  ok('wildcard governs the rest', core.ruleForHost('other.precedence.test').cli === 'wild');

  console.log('plain-HTTP governance (port 80 path):');
  const httpVia = (url) => new Promise(resolve => {
    const u = new URL(url);
    const rq = require('http').request({ host: '127.0.0.1', port: PROXY_PORT, method: 'GET', path: url, headers: { host: u.host } }, r => {
      let b = ''; r.on('data', d => b += d); r.on('end', () => resolve({ code: r.statusCode, body: b }));
    });
    rq.on('error', () => resolve({ code: 0, body: '' })); rq.end();
  });
  const plainUp = require('http').createServer((q, r) => { r.writeHead(200); r.end('pong'); });
  await new Promise(r => plainUp.listen(0, '127.0.0.1', r));
  const PP = plainUp.address().port;

  // 'loopback' guard is allow with an active grant -> absolute-URI request forwards.
  const r1 = await httpVia(`http://127.0.0.1:${PP}/ok`);
  ok('allowed guard forwards plain HTTP', r1.code === 200 && r1.body === 'pong');
  ok('forwarded plain HTTP audited', core.getAudit().some(e => e.reason === 'cli_allowed' && e.httpMethod === 'GET' && e.host === '127.0.0.1'));

  // No guard covers 127.0.0.2; hold posture refuses plain HTTP loudly (approvals stay TLS-only).
  setPosture('hold');
  const r2 = await httpVia(`http://127.0.0.2:${PP}/x`);
  ok('ungoverned plain HTTP refuses under hold', r2.code === 403);
  ok('plain-HTTP refusal audited', core.getAudit().some(e => e.reason === 'plain_http_refused' && e.host === '127.0.0.2'));

  // log posture forwards the same ungoverned request — and still audits it.
  setPosture('log');
  const r4 = await httpVia(`http://127.0.0.2:${PP}/y`);
  ok('log posture forwards ungoverned plain HTTP', r4.code === 502 || r4.code === 200);
  ok('log posture audits it', core.getAudit().some(e => e.reason === 'unknown_host_logged' && e.host === '127.0.0.2'));

  plainUp.close();
  upstream.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
