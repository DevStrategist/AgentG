// Inspection path — a guarded CLI with inspection=strict routes through MITM and decides on the
// decoded action. Reads pass; destructive holds for a human.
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
process.env.KEYRING_TRUST_CLI_HEADER = '1'; // tests route loopback targets through named gates
process.env.KEYRING_UNKNOWN_HOST = 'log';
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
function viaProxy(host, port, method, p, headers, body) {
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
          const extra = body ? `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\n` : '';
          t.write(`${method} ${p} HTTP/1.1\r\nHost: ${host}\r\n${extra}Connection: close\r\n\r\n${body || ''}`);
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
  // Upstream HTTPS server with a CA-signed cert for 'localhost'.
  const leaf = ca.mintLeaf('localhost');
  const upstream = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => { res.writeHead(200); res.end('UP ' + req.method); });
  await new Promise(r => upstream.listen(0, '127.0.0.1', r));
  const uport = upstream.address().port;
  const HOST = 'localhost';
  const H = { 'x-keyring-cli': 'stripe', 'x-keyring-agent': 'agent-test' };

  core.createTask('default');
  core.ensureAccessRule('stripe');
  core.requireProxyApproval('stripe', { by: 'test' }); // mode: ask_valiron
  core.setInspection('stripe', 'strict');
  await waitForPort(PROXY_PORT);

  // 1) trusted agent + a READ -> allowed through, upstream reached
  trust.evaluate = async () => ({ action: 'auto', tier: 'AAA', risk: 'GREEN', route: 'prod' });
  const r1 = await viaProxy(HOST, uport, 'GET', '/v1/charges/ch_1', H);
  ok('inspect: trusted read -> upstream', /UP GET/.test(r1));

  // 2) trusted agent + a DELETE (destructive) -> held for a human; approve mid-flight
  const held = viaProxy(HOST, uport, 'DELETE', '/v1/customers/cus_9', H, '{"confirm":"cus_9"}');
  await new Promise(r => setTimeout(r, 700));
  const pend = ap.listPending('default').filter(a => a.cli === 'stripe');
  ok('inspect: destructive holds for human', pend.length === 1);
  // The dashboard needs the deadline (countdown) and the evidence (raw body) behind the decode.
  ok('inspect: hold carries its expiry deadline', pend.length === 1 && pend[0].expiresAt > Date.now() && pend[0].expiresAt <= Date.now() + 4001);
  ok('inspect: hold carries a raw body preview', pend.length === 1 && /confirm/.test(pend[0].bodyPreview || ''));
  if (pend.length) ap.resolve(pend[pend.length - 1].id, 'approved', 'dashboard-tester');
  ok('inspect: held destructive tunnels after approval', /UP DELETE/.test(await held));

  // 3) untrusted agent + a mutating POST -> blocked with a 403 over the decrypted channel
  //    (also proves the post-approval window from scenario 2 did not bypass inspection)
  trust.evaluate = async () => ({ action: 'block', tier: 'C', risk: 'RED', route: 'sandbox_only' });
  const blocked = await viaProxy(HOST, uport, 'POST', '/v1/refunds', H);
  ok('inspect: untrusted mutating -> 403 over TLS', /403/.test(blocked) && /KEYRING blocked/.test(blocked));

  upstream.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('  FAIL harness:', e.message); console.log('\n0 passed, 1 failed'); process.exit(1); });
