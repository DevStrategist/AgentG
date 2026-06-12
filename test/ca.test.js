// CA + leaf minting via openssl. Verifies a minted leaf chains to the CA and carries the host SAN.
const os = require('os');
const path = require('path');
const fs = require('fs');
const { execFileSync } = require('child_process');

const CA_DIR = path.join(os.tmpdir(), 'keyring-ca-test-' + Date.now());
process.env.KEYRING_CA_DIR = CA_DIR;

const ca = require('../src/ca');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

try {
  const root = ca.ensureCA();
  ok('CA cert + key written', fs.existsSync(root.caCertPath) && fs.existsSync(root.caKeyPath));

  const leaf = ca.mintLeaf('api.example.com');
  ok('leaf has key + cert PEM', /BEGIN/.test(leaf.key) && /BEGIN CERTIFICATE/.test(leaf.cert));

  // write the leaf to disk and verify it against the CA
  const leafPath = path.join(CA_DIR, 'leaf.crt');
  fs.writeFileSync(leafPath, leaf.cert);
  const verify = execFileSync('openssl', ['verify', '-CAfile', root.caCertPath, leafPath], { encoding: 'utf8' });
  ok('leaf verifies against CA', /OK/.test(verify));

  // SAN contains the host
  const text = execFileSync('openssl', ['x509', '-in', leafPath, '-noout', '-text'], { encoding: 'utf8' });
  ok('leaf SAN contains host', text.includes('api.example.com'));

  // cache returns the same cert for the same host
  ok('leaf cached per host', ca.mintLeaf('api.example.com').cert === leaf.cert);
} catch (e) {
  ok('ca test harness (openssl present?)', false);
  console.log('  ', e.message);
}

// host validation: a newline-injection host is rejected before any openssl call
let rejected = false;
try { ca.mintLeaf('evil.com\nsubjectAltName=DNS:attacker.example'); } catch (e) { rejected = /invalid_hostname/.test(e.message); }
ok('malicious host rejected', rejected);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
