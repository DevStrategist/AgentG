// KEYRING certificate authority. Generates a local root CA and mints per-host leaf certs on demand,
// both via the system `openssl` binary (keeps KEYRING dependency-free). Leaf certs are cached in
// memory per host. The CA cert is what gets installed into the system trust store by the helper;
// the CA key is what signs leaves and must stay private (mode 0600).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const SHARED_CA_DIR = '/var/lib/keyring/ca';
function caDir() {
  if (process.env.KEYRING_CA_DIR) return process.env.KEYRING_CA_DIR;
  try { fs.accessSync('/var/lib/keyring', fs.constants.W_OK); return SHARED_CA_DIR; }
  catch (e) { return path.join(os.homedir(), '.keyring', 'ca'); }
}
function caCertPath() { return path.join(caDir(), 'keyring-ca.crt'); }
function caKeyPath() { return path.join(caDir(), 'keyring-ca.key'); }

function openssl(args, opts = {}) {
  try { return execFileSync('openssl', args, { encoding: 'utf8', ...opts }); }
  catch (e) { if (e.code === 'ENOENT') throw new Error('openssl not found on PATH — install OpenSSL or LibreSSL'); throw e; }
}

// Generate the root CA if it does not already exist. Idempotent.
function ensureCA() {
  const dir = caDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const certPath = caCertPath(), keyPath = caKeyPath();
  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) return { caCertPath: certPath, caKeyPath: keyPath };

  const cnf = path.join(dir, 'ca-openssl.cnf');
  fs.writeFileSync(cnf, [
    '[req]', 'distinguished_name=dn', 'x509_extensions=v3_ca', 'prompt=no',
    '[dn]', 'CN=KEYRING Local CA', 'O=KEYRING',
    '[v3_ca]', 'basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign,cRLSign'
  ].join('\n') + '\n');

  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '3650', '-config', cnf]);
  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o644);
  return { caCertPath: certPath, caKeyPath: keyPath };
}

const _leafCache = new Map(); // host -> { key, cert }

// Mint (or return a cached) leaf cert for `host`, signed by the CA.
function mintLeaf(host) {
  // Host flows into openssl config files (CN / subjectAltName) and originates from an untrusted
  // CONNECT line / SNI. Validate strictly before any file I/O: a newline could smuggle extra
  // openssl directives (e.g. an attacker-chosen SAN) into a CA-signed cert. Allow only DNS chars.
  if (!/^[a-zA-Z0-9.\-]{1,253}$/.test(host) || host.includes('..')) throw new Error('invalid_hostname: ' + host);
  if (_leafCache.has(host)) return _leafCache.get(host);
  const { caCertPath: cc, caKeyPath: ck } = ensureCA();

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keyring-leaf-'));
  const keyPath = path.join(tmp, 'leaf.key');
  const csrPath = path.join(tmp, 'leaf.csr');
  const crtPath = path.join(tmp, 'leaf.crt');
  const extPath = path.join(tmp, 'leaf.ext');
  const cnfPath = path.join(tmp, 'leaf.cnf');
  try {
    fs.writeFileSync(cnfPath, ['[req]', 'distinguished_name=dn', 'prompt=no', '[dn]', `CN=${host}`].join('\n') + '\n');
    fs.writeFileSync(extPath, [
      'subjectAltName=DNS:' + host,
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth'
    ].join('\n') + '\n');

    openssl(['genrsa', '-out', keyPath, '2048']);
    fs.chmodSync(keyPath, 0o600); // defense in depth; mkdtemp dir is already 0700
    openssl(['req', '-new', '-key', keyPath, '-out', csrPath, '-config', cnfPath]);
    openssl(['x509', '-req', '-in', csrPath, '-CA', cc, '-CAkey', ck, '-CAcreateserial',
      '-out', crtPath, '-days', '825', '-extfile', extPath]);

    const leaf = { key: fs.readFileSync(keyPath, 'utf8'), cert: fs.readFileSync(crtPath, 'utf8') };
    _leafCache.set(host, leaf);
    return leaf;
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) {}
  }
}

function caCertPem() { return fs.readFileSync(caCertPath(), 'utf8'); }
function clearCache() { _leafCache.clear(); }

module.exports = { ensureCA, mintLeaf, caCertPem, caDir, caCertPath, caKeyPath, clearCache };
