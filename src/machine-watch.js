// machine-watch — step-1 capture plane: a best-effort socket watcher.
//
// Polls the kernel's connection table (`netstat -anv` on macOS — fast, pid included;
// `lsof` elsewhere and as fallback) for established outbound TCP connections, attributes
// them to a process via `ps` (pid → ppid → executable path), and feeds each *new* flow into
// the machine-observation seam (`POST /api/machine/flows`). Nothing is intercepted,
// nothing can be held — this is observation only, and the dashboard says so: every
// tick also beats `POST /api/machine/capture-beat` so `/api/machine` can report
// `capture: { method: 'watcher' }` honestly (and report `none` when the watcher dies).
//
// Known limits (by design, documented in docs/machine-egress-backend.md §2.2):
//   - hosts are IPs, not names — no interception means no SNI, and reverse DNS lies;
//   - short-lived flows between polls are missed (best-effort attribution, never guessed);
//   - flows from KEYRING's own processes and the jail are skipped: they are already
//     observed by the proxy, and double-counting would be its own kind of dishonesty.
//
// Zero dependencies: lsof + ps + node http, same ethos as everything else here.
const { execFileSync } = require('child_process');
const http = require('http');

const SERVER_PORT = parseInt(process.env.PORT || process.env.KEYRING_SERVER_PORT || '3000', 10);
const INTERVAL_MS = 2000;
const SEEN_TTL_MS = 10 * 60 * 1000; // re-report a long-lived flow at most every 10 min

// --- pure parsers (unit-tested) ---

// lsof -nP -iTCP -sTCP:ESTABLISHED -Fpcn → [{pid, command, ip, port}]
// Field format: one item per line, first char is the field tag (p=pid, c=command, n=name).
function parseLsof(text) {
  const flows = []; let pid = null, command = null;
  for (const line of String(text || '').split('\n')) {
    if (!line) continue;
    const tag = line[0], rest = line.slice(1);
    if (tag === 'p') { pid = Number(rest); command = null; }
    else if (tag === 'c') { command = rest; }
    else if (tag === 'n' && rest.includes('->')) {
      const dst = parseAddr(rest.split('->')[1]);
      if (pid && dst) flows.push({ pid, command, ip: dst.ip, port: dst.port });
    }
  }
  return flows;
}

// "1.2.3.4:443" or "[2607:f8b0::5]:443" → {ip, port}
function parseAddr(s) {
  const m = String(s || '').trim().match(/^\[?([^\]]+?)\]?:(\d+)$/);
  return m ? { ip: m[1], port: Number(m[2]) } : null;
}

// ps -axo pid=,ppid=,comm= → Map(pid → {ppid, comm})  (comm is the executable path on macOS)
function parsePs(text) {
  const map = new Map();
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^\s*(\d+)\s+(\d+)\s+(.+?)\s*$/);
    if (m) map.set(Number(m[1]), { ppid: Number(m[2]), comm: m[3] });
  }
  return map;
}

function basename(p) { const s = String(p || ''); const i = s.lastIndexOf('/'); return i === -1 ? s : s.slice(i + 1); }

// Walk ppid links toward launchd, collecting process names (most-immediate first).
function parentChain(pid, psMap, max = 4) {
  const chain = []; let entry = psMap.get(pid);
  let p = entry ? entry.ppid : null;
  while (p && p > 1 && chain.length < max) {
    const e = psMap.get(p); if (!e) break;
    chain.push(basename(e.comm)); p = e.ppid;
  }
  return chain;
}

function isLoopback(ip) { const s = String(ip || ''); return s.startsWith('127.') || s === '::1' || s === 'localhost'; }

// macOS `netstat -anv -p tcp` → [{pid, processName, local:{ip,port}, foreign:{ip,port}, state}].
// netstat reads the kernel's socket tables directly and includes the owning pid — no
// per-process fd walk, so it answers in milliseconds where lsof can wedge for seconds.
// Addresses are dot-suffixed ("127.0.0.1.443", "fe80::1%lo0.49152", truncated IPv6 included);
// the port is whatever follows the LAST dot.
//
// The verbose layout is NOT stable across macOS releases: older ones carry bare
// `rhiwat shiwat pid epid` columns after the state; newer ones add columns and embed the
// owner later as a `name:pid` token (e.g. `codex:59197`). Trusting a fixed offset broke
// live — a rhiwat of 131072 parsed as a pid. The pid is now extracted in order of
// confidence: (1) an explicit name:pid token anywhere after the state (also yields the
// process name), (2) the header's own `pid` column (each "X Address" header pair collapses
// to one data token, so the data index shifts left by the number of Address columns),
// (3) the classic fixed offset, last. Consumers must still verify the pid against ps
// before using it for anything that gates — a pid the process table can't confirm is
// unattributed, never guessed.
const TCP_STATES = new Set(['ESTABLISHED', 'LISTEN', 'SYN_SENT', 'SYN_RCVD', 'FIN_WAIT_1', 'FIN_WAIT_2', 'TIME_WAIT', 'CLOSED', 'CLOSE_WAIT', 'LAST_ACK', 'CLOSING']);
function parseDotAddr(s) {
  const str = String(s || '').trim();
  const i = str.lastIndexOf('.');
  if (i <= 0) return null;
  const ip = str.slice(0, i), port = Number(str.slice(i + 1));
  if (!ip || ip === '*' || !Number.isFinite(port)) return null;
  return { ip, port };
}
function parseNetstat(text) {
  const lines = String(text || '').split('\n');
  const header = (lines.find(l => /\bLocal Address\b/.test(l)) || '').trim().split(/\s+/);
  const hpid = header.indexOf('pid');
  // "Local Address" / "Foreign Address" are two header tokens but one data token each
  const headerPidIdx = hpid === -1 ? -1 : hpid - header.filter((t, i) => t === 'Address' && i < hpid).length;
  const out = [];
  for (const line of lines) {
    if (!/^tcp/.test(line)) continue;
    const t = line.trim().split(/\s+/);
    const stateIdx = t.findIndex(x => TCP_STATES.has(x));
    if (stateIdx < 5) continue; // Proto Recv-Q Send-Q Local Foreign precede the state
    let pid = null, processName = null;
    for (let i = stateIdx + 1; i < t.length; i++) {
      // name:pid — the name part must contain something other than digits/colons, so
      // addresses ("fe80::5.443") and flag words ("0x0102") can never match
      const m = /^(.*[^0-9:].*):(\d+)$/.exec(t[i]);
      if (m) { processName = m[1]; pid = Number(m[2]); break; }
    }
    if (pid == null && headerPidIdx >= 0 && /^\d+$/.test(t[headerPidIdx] || '')) pid = Number(t[headerPidIdx]);
    if (pid == null && /^\d+$/.test(t[stateIdx + 3] || '')) pid = Number(t[stateIdx + 3]); // classic: (state) rhiwat shiwat pid
    if (!Number.isFinite(pid) || pid == null || pid <= 0) continue;
    out.push({ pid, processName, local: parseDotAddr(t[3]), foreign: parseDotAddr(t[4]), state: t[stateIdx] });
  }
  return out;
}

// nettop -x -L 1 -J bytes_in,bytes_out → per-connection cumulative byte counters.
// CSV: process rows ("firefox.395") interleaved with their connection rows
// ("tcp4 10.0.1.7:55387<->151.101.1.69:443"); bytes are cumulative per connection,
// so the watcher reports deltas. lsof proves a connection exists; nettop says how much
// crossed it — together they make the Traffic volume column honest.
function parseNettop(text) {
  const lines = String(text || '').split('\n');
  let iName = 1, iIn = 2, iOut = 3;
  const header = lines.find(l => l.startsWith('time,'));
  if (header) {
    const cols = header.split(',');
    iIn = cols.indexOf('bytes_in'); iOut = cols.indexOf('bytes_out');
    if (iIn === -1 || iOut === -1) { iIn = 2; iOut = 3; }
  }
  const out = []; let pid = null, processName = null;
  for (const line of lines) {
    if (!line || line.startsWith('time,')) continue;
    const f = line.split(',');
    const name = f[iName] || '';
    if (name.includes('<->')) {
      const dst = parseAddr(name.split('<->')[1]);
      const bytesIn = Number(f[iIn]), bytesOut = Number(f[iOut]);
      if (pid && dst && (Number.isFinite(bytesIn) || Number.isFinite(bytesOut))) {
        out.push({ pid, processName, ip: dst.ip, port: dst.port, bytesIn: bytesIn || 0, bytesOut: bytesOut || 0 });
      }
    } else {
      const m = name.match(/^(.*)\.(\d+)$/); // "firefox.395" → name + pid
      if (m) { processName = m[1]; pid = Number(m[2]); }
    }
  }
  return out;
}

// Diff cumulative counters against the previous sample. First sight reports the full
// total (those bytes were never reported); a counter that shrank means a new connection
// instance reused the tuple, so its current total is the delta.
function nettopDeltas(prev, samples) {
  const next = new Map(); const deltas = [];
  for (const s of samples) {
    const key = s.pid + '|' + s.ip + ':' + s.port;
    const p = prev.get(key);
    const dIn = p && s.bytesIn >= p.in ? s.bytesIn - p.in : s.bytesIn;
    const dOut = p && s.bytesOut >= p.out ? s.bytesOut - p.out : s.bytesOut;
    next.set(key, { in: s.bytesIn, out: s.bytesOut });
    if (dIn || dOut) deltas.push({ ...s, key, dIn, dOut });
  }
  return { deltas, prev: next };
}

// ps -axo pid=,command= → Map(pid → full command line with args)
function parseCmdline(text) {
  const map = new Map();
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^\s*(\d+)\s+(.+?)\s*$/);
    if (m) map.set(Number(m[1]), m[2]);
  }
  return map;
}

// A *real* KEYRING process is one whose argv actually executes the entrypoint:
// `node [flags] …bin/keyring …` or a direct `keyring …` invocation. Wrappers whose
// command line merely *contains* the string (shells, tmux, timeout, an init that embeds
// the whole launch command) must not match — treating an ancestor wrapper as a root
// would make every process on the box its "descendant" and blind the watcher entirely.
function isKeyringCommand(cmd) {
  const tok = String(cmd || '').trim().split(/\s+/);
  const first = basename(tok[0] || '');
  if (/^node\d*$/.test(first)) {
    const arg = tok.slice(1).find(t => !t.startsWith('-'));
    return !!arg && /(^|\/)bin\/keyring$/.test(arg);
  }
  return first === 'keyring';
}

// pids belonging to KEYRING itself (serve/proxy/run) plus anything descended from them —
// that traffic is the proxy's own egress or jail traffic the proxy already observes.
function keyringPidSet(psMap, cmdMap, selfPid) {
  const skip = new Set([selfPid]);
  for (const [pid, cmd] of cmdMap) if (isKeyringCommand(cmd)) skip.add(pid);
  let grew = true;
  while (grew) { // descendants, to a fixpoint
    grew = false;
    for (const [pid, e] of psMap) if (!skip.has(pid) && skip.has(e.ppid)) { skip.add(pid); grew = true; }
  }
  return skip;
}

// --- plumbing ---

// Every scan is bounded: a tool that outlives its budget is SIGKILLed and the call returns
// null — the tick skips and the loop stays alive. An unbounded execFileSync here once meant a
// wedged lsof/nettop could hang `keyring machine watch` outright; never again.
function run(cmd, args, timeoutMs = 4000) {
  try { return execFileSync(cmd, args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: timeoutMs, killSignal: 'SIGKILL' }); }
  catch (e) {
    if (e && (e.code === 'ETIMEDOUT' || e.signal)) return null; // hung or killed — caller decides
    return (e && e.stdout) ? String(e.stdout) : ''; // lsof exits 1 on warnings; keep its stdout
  }
}

// Connection snapshot: netstat first on macOS (kernel tables + pid, answers in ms), lsof as
// the portable fallback. A header-bearing netstat result is trusted even when empty — an idle
// machine is not a reason to fall back to the slower tool.
function establishedFlows() {
  if (process.platform === 'darwin') {
    const out = run('netstat', ['-anv', '-p', 'tcp'], 4000);
    if (out && /Local Address/.test(out)) {
      return parseNetstat(out)
        .filter(f => f.state === 'ESTABLISHED' && f.foreign)
        .map(f => ({ pid: f.pid, command: f.processName || null, ip: f.foreign.ip, port: f.foreign.port }));
    }
  }
  const out = run('lsof', ['-nP', '-iTCP', '-sTCP:ESTABLISHED', '-Fpcn'], 5000);
  return out == null ? null : parseLsof(out);
}

function post(path, body) {
  return new Promise((resolve) => {
    const data = JSON.stringify(body || {});
    const req = http.request({ host: '127.0.0.1', port: SERVER_PORT, path, method: 'POST', timeout: 1500,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } }, res => {
      let out = ''; res.on('data', c => out += c);
      res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(out || '{}') }); } catch { resolve({ status: res.statusCode, body: {} }); } });
    });
    req.on('error', () => resolve(null)); req.on('timeout', () => { req.destroy(); resolve(null); });
    req.end(data);
  });
}

// --- the loop ---

async function tick(state) {
  const beat = await post('/api/machine/capture-beat', { method: 'watcher' });
  if (!beat) { warnOnce(state, 'server', `dashboard server not reachable on :${SERVER_PORT} — start it with \`keyring serve\`; retrying`); return; }
  if (beat.status === 404) { warnOnce(state, 'stale', 'server is running old code (no /api/machine/capture-beat) — restart it: npm run stop && npm run serve'); return; }
  delete state.warned.server; delete state.warned.stale; // sticky warnings (nettop) stay said-once
  const mode = beat.body && beat.body.mode;
  if (!mode || mode === 'off') return; // honesty: off means off — observe nothing

  const psOut = run('ps', ['-axo', 'pid=,ppid=,comm=']);
  const cmdOut = run('ps', ['-axo', 'pid=,command=']);
  const flows = (psOut == null || cmdOut == null) ? null : establishedFlows();
  if (flows == null) { warnOnce(state, 'slow', 'ps/lsof did not return within their budget — tick skipped, watcher stays up'); return; }
  delete state.warned.slow;
  const psMap = parsePs(psOut);
  const skip = keyringPidSet(psMap, parseCmdline(cmdOut), process.pid);
  const nowTs = Date.now();
  for (const f of flows) {
    if (isLoopback(f.ip) || skip.has(f.pid)) continue;
    const key = f.pid + '|' + f.ip + ':' + f.port;
    const last = state.seen.get(key);
    if (last && nowTs - last < SEEN_TTL_MS) continue;
    state.seen.set(key, nowTs);
    const entry = psMap.get(f.pid) || {};
    await post('/api/machine/flows', {
      host: f.ip, port: f.port,
      processName: basename(entry.comm || f.command || '') || null,
      executablePath: entry.comm || null,
      parentChain: parentChain(f.pid, psMap)
    });
    state.reported++;
    process.stderr.write(`[machine-watch] ${basename(entry.comm || f.command || '') || 'unknown'} (pid ${f.pid}) → ${f.ip}:${f.port}\n`);
  }
  for (const [k, ts] of state.seen) if (nowTs - ts > SEEN_TTL_MS) state.seen.delete(k);

  // byte volumes: nettop deltas, posted as connects:0 updates so counts stay truthful
  const ntRaw = run('nettop', ['-x', '-L', '1', '-J', 'bytes_in,bytes_out'], 4000);
  if (!ntRaw) { warnOnce(state, 'nettop', 'nettop unavailable or over budget — byte volumes will stay 0 (connection counts only)'); return; }
  const { deltas, prev } = nettopDeltas(state.bytes || new Map(), parseNettop(ntRaw));
  state.bytes = prev;
  for (const d of deltas) {
    if (isLoopback(d.ip) || skip.has(d.pid)) continue;
    const entry = psMap.get(d.pid) || {};
    await post('/api/machine/flows', {
      host: d.ip, port: d.port, connects: 0, bytesUp: d.dOut, bytesDown: d.dIn,
      processName: basename(entry.comm || d.processName || '') || null,
      executablePath: entry.comm || null,
      parentChain: parentChain(d.pid, psMap)
    });
  }
}

function warnOnce(state, key, msg) {
  if (state.warned[key]) return; state.warned[key] = true;
  process.stderr.write(`[machine-watch] ${msg}\n`);
}

function watch(opts = {}) {
  const interval = opts.intervalMs || INTERVAL_MS;
  const state = { seen: new Map(), warned: {}, reported: 0 };
  let running = false;
  process.stderr.write(`[machine-watch] socket watcher up — polling every ${interval / 1000}s, feeding :${SERVER_PORT} (observation only; hosts are IPs, no interception)\n`);
  const timer = setInterval(async () => {
    if (running) return; running = true;
    try { await tick(state); } catch (e) { process.stderr.write(`[machine-watch] ${e.message}\n`); }
    running = false;
  }, interval);
  const bye = () => { clearInterval(timer); process.stderr.write(`[machine-watch] stopped — ${state.reported} flow${state.reported === 1 ? '' : 's'} reported\n`); process.exit(0); };
  process.on('SIGINT', bye); process.on('SIGTERM', bye);
  tick(state).catch(() => {});
}

module.exports = { watch, parseLsof, parseAddr, parsePs, parseCmdline, isKeyringCommand, parentChain, basename, isLoopback, keyringPidSet, parseNettop, nettopDeltas, parseNetstat, parseDotAddr };
