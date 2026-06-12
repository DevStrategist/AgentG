// Tiny JSON-file state store with cross-process locking (atomic writes, no external deps).
const fs = require('fs');
const path = require('path');
// Default location: /var/lib/keyring/state.json (shared between all KEYRING processes
// regardless of which uid runs them). Falls back to ./.keyring-state.json if the shared
// dir doesn't exist (i.e. the user hasn't run `sudo keyring install` yet — keeps demos
// runnable without root).
const SHARED_STATE = '/var/lib/keyring/state.json';
function pickStatePath() {
  if (process.env.KEYRING_STATE) return process.env.KEYRING_STATE;
  // If the shared dir exists at all, KEYRING is installed — always use the shared state, even if
  // this process can't yet write it (e.g. the operator hasn't opened a new session to pick up the
  // keyring-state group). Failing loudly on the eventual write beats silently diverging to a
  // per-cwd shadow state file that the proxy never sees.
  try { fs.accessSync('/var/lib/keyring', fs.constants.F_OK); return SHARED_STATE; }
  catch (e) { return path.join(process.cwd(), '.keyring-state.json'); }
}
const STATE = pickStatePath();
const LOCK = STATE + '.lock';
const LOCK_TIMEOUT_MS = parseInt(process.env.KEYRING_LOCK_TIMEOUT || '5000', 10);
const LOCK_STALE_MS = parseInt(process.env.KEYRING_LOCK_STALE || '10000', 10);

function load() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); }
  catch (e) { return { tasks: {}, grants: {}, approvals: {}, audit: [], gatedClis: {}, accessRules: {} }; }
}
function save(s) {
  // Per-process unique temp name so two writers never clobber each other's temp file even if
  // they momentarily overlap; the lock below already serializes them, this is belt-and-braces.
  const tmp = `${STATE}.${process.pid}.tmp`;
  fs.mkdirSync(path.dirname(STATE), { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2));
  // The atomic rename makes the new state file inherit the temp file's mode, so a default-umask
  // write (0644) would leave it non-group-writable and lock the *other* legitimate writer out
  // (proxy vs. operator share the file via the keyring-proxy group). Force 0660 so both can write;
  // on macOS the temp file already inherits the dir's group, so group + mode together are enough.
  try { fs.chmodSync(tmp, 0o660); } catch (e) { /* best-effort; demo/cwd mode doesn't need it */ }
  fs.renameSync(tmp, STATE);
}

// Block this synchronous call for ms without spinning the CPU hot.
function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Cross-process advisory lock. The proxy and the dashboard server run as separate processes
// against one shared state file; without this, two concurrent read-modify-write cycles race and
// the slower writer's change (often an appended audit/behavior entry) is silently lost — or, if
// their atomic renames overlap, one process errors outright. We serialize the whole
// load→mutate→save cycle behind an exclusive lockfile.
function withLock(fn) {
  fs.mkdirSync(path.dirname(STATE), { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd = null;
  for (;;) {
    try { fd = fs.openSync(LOCK, 'wx'); break; }
    catch (e) {
      if (e.code !== 'EEXIST') throw e;
      // Reclaim a lock orphaned by a crashed process.
      try {
        const st = fs.statSync(LOCK);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) { fs.unlinkSync(LOCK); continue; }
      } catch (e2) { continue; } // lock vanished between open and stat -> retry immediately
      if (Date.now() > deadline) throw new Error('keyring_state_lock_timeout');
      sleepSync(10);
    }
  }
  try { return fn(); }
  finally {
    try { fs.closeSync(fd); } catch (e) {}
    try { fs.unlinkSync(LOCK); } catch (e) {}
  }
}

function update(fn) {
  return withLock(() => { const s = load(); const r = fn(s); save(s); return r; });
}
module.exports = { load, save, update, withLock, STATE };
