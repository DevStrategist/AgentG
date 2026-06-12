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
    mitm.bridge(sock, Buffer.alloc(0), 'localhost', port, (req) => decideImpl(req));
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
