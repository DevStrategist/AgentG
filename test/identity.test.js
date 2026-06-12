// Per-connection agent identity: minted proxy credentials, HMAC verification, header parsing,
// and end-to-end attribution through a live proxy (valid token attributes, forged is ignored).
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const net = require('net');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-identity-test-' + Date.now() + '.json');
const id = require('../src/identity');
const core = require('../src/core');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// --- mint / verify ---
const SECRET = 'test-secret';
const tok = id.mintAgentToken('25459', SECRET);
ok('token minted deterministically', tok === id.mintAgentToken('25459', SECRET) && tok.length === 32);
ok('verify accepts the real token', id.verifyAgentToken('25459', tok, SECRET));
ok('verify rejects a forged token', !id.verifyAgentToken('25459', 'f'.repeat(32), SECRET));
ok('verify rejects a swapped identity', !id.verifyAgentToken('25464', tok, SECRET));
ok('unsigned mode accepts a claim', id.verifyAgentToken('25459', id.UNSIGNED, null));

// --- parse ---
const b64 = s => Buffer.from(s).toString('base64');
ok('parses Basic credentials', JSON.stringify(id.parseProxyAuth('Basic ' + b64('25459:' + tok))) === JSON.stringify({ agentId: '25459', token: tok }));
ok('url-encoded ids decode', id.parseProxyAuth('Basic ' + b64('agent%20one:x')).agentId === 'agent one');
ok('rejects non-Basic schemes', id.parseProxyAuth('Bearer abc') === null);
ok('rejects missing colon', id.parseProxyAuth('Basic ' + b64('no-colon-here')) === null);
ok('rejects garbage', id.parseProxyAuth('Basic %%%%') === null);
ok('userinfo round-trips through mint', id.mintProxyUserinfo('25459', SECRET) === `25459:${tok}`);

// --- e2e: the proxy attributes per connection ---
const REPO = path.join(__dirname, '..');
const ENV = { ...process.env, KEYRING_PROXY_PORT: '18095', KEYRING_TASK: 'demo', KEYRING_SIGNING_SECRET: SECRET, KEYRING_OBS_FLUSH_MS: '100', KEYRING_UNKNOWN_HOST: 'log' };
core.createTask('demo');
const upstream = net.createServer(s => s.on('data', () => s.end('pong'))).listen(19095);
const proxy = spawn('node', [path.join(REPO, 'src/proxy.js')], { env: ENV, stdio: 'ignore' });
const call = (auth) => new Promise(res => {
  const c = net.connect(18095, '127.0.0.1', () => { let h = 'CONNECT 127.0.0.1:19095 HTTP/1.1\r\nHost: x\r\n'; if (auth) h += `Proxy-Authorization: Basic ${b64(auth)}\r\n`; c.write(h + '\r\n'); });
  let b = '', s = false;
  c.on('data', d => { b += d; if (b.includes('200') && !s) { s = true; c.write('ping'); } if (b.includes('pong')) c.end(); });
  c.on('close', () => res(b.includes('pong'))); c.on('error', () => res(false));
  setTimeout(() => { try { c.destroy(); } catch (e) {} }, 6000);
});
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  await sleep(900);
  ok('signed identity tunnels', await call('25459:' + tok));
  ok('forged identity still tunnels (unguarded) but is not believed', await call('25459:' + 'f'.repeat(32)));
  ok('anonymous call tunnels', await call(null));
  await sleep(400);
  const o = core.getObservations().hosts['127.0.0.1'];
  ok('verified agent attributed on the map', o && o.agents['25459'] === 1);
  ok('forged + anonymous land in _unattributed', o && o.agents._unattributed === 2);
  proxy.kill(); upstream.close();
  try { require('fs').unlinkSync(process.env.KEYRING_STATE); } catch (e) {}
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
