// Cross-process state store: concurrent read-modify-write must not lose updates.
// The proxy and the dashboard server run as separate processes against one shared
// state.json; without locking, racing writers clobber each other's changes.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const STATE = path.join(os.tmpdir(), 'keyring-store-test-' + Date.now() + '.json');
const STORE = path.join(__dirname, '..', 'src', 'store.js');
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

const CHILDREN = 5;
const BUMPS = 40;          // 5 * 40 = 200 increments, under the 500-entry audit cap
const EXPECTED = CHILDREN * BUMPS;

// Each child opens the shared store and increments a counter BUMPS times.
const childCode = `
  const { update } = require(process.env.STORE);
  for (let i = 0; i < ${BUMPS}; i++) update(s => { s.counter = (s.counter || 0) + 1; return s.counter; });
`;

function runChild() {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, KEYRING_STATE: STATE, STORE };
    const c = spawn(process.execPath, ['-e', childCode], { env, stdio: 'ignore' });
    c.on('exit', code => code === 0 ? resolve() : reject(new Error('child exited ' + code)));
    c.on('error', reject);
  });
}

(async () => {
  fs.writeFileSync(STATE, JSON.stringify({ counter: 0, tasks: {}, approvals: {}, audit: [], accessRules: {} }));
  try {
    await Promise.all(Array.from({ length: CHILDREN }, runChild));
    const final = JSON.parse(fs.readFileSync(STATE, 'utf8')).counter;
    ok(`concurrent writers lose no updates (${final}/${EXPECTED})`, final === EXPECTED);
  } catch (e) {
    ok('concurrent writers complete without error', false);
    console.log('   ', e.message);
  } finally {
    fs.rmSync(STATE, { force: true });
    fs.rmSync(STATE + '.lock', { force: true });
    fs.rmSync(STATE + '.tmp', { force: true });
  }
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
