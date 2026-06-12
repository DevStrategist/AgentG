// Machine-wide egress observe/adopt contract: non-jail process traffic gets
// provenance, stable source identity, agent-like evidence, and an explicit
// adoption path. This is the testable M1/M2 surface behind the thought experiment.
const os = require('os');
const path = require('path');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-machine-test-' + Date.now() + '.json');
const core = require('../src/core');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

console.log('machine-egress.test.js');

// --- machine mode ---
let m = core.setMachineMode('learning', { durationMs: 60_000, by: 'unit' });
ok('learning mode records a deadline', m.mode === 'learning' && m.learning && m.learning.until > Date.now());
m = core.setMachineMode('observing', { by: 'unit' });
ok('observing mode clears learning deadline', m.mode === 'observing' && m.learning === null);
ok('invalid machine mode rejected', (() => { try { core.setMachineMode('armed'); return false; } catch (e) { return e.message === 'invalid_machine_mode'; } })());

// --- recognized app source + agent tell ---
core.addGuard('railway', { hosts: ['*.railway.app'], mode: 'ask_human', by: 'unit' });
const base = {
  processName: 'scraper',
  executablePath: '/usr/local/bin/scraper',
  signingIdentity: null,
  binaryHash: 'sha256:aaa',
  parentChain: ['zsh', 'node']
};
const s1 = core.recordMachineFlow({ ...base, host: 'api.anthropic.com', port: 443, bytesUp: 400, bytesDown: 900 });
const s2 = core.recordMachineFlow({ ...base, host: 'backboard.railway.app', port: 443, bytesUp: 100, bytesDown: 200 });
ok('same executable evidence produces a stable source id', s1.source.srcId === s2.source.srcId && s1.source.srcId.startsWith('src_'));

const src = core.getSource(s1.source.srcId);
ok('model API contact marks source as agent-like', src.agentLike === true);
ok('guarded host touches are counted', src.ledger.guardedTouches === 1 && src.ledger.hosts === 2);
ok('apps never receive Valiron trust grades', src.trust === null);

const renamed = core.renameSource(src.srcId, 'Dave scraper');
ok('source names are operator-controlled', renamed.name === 'Dave scraper');
const adopted = core.adoptSource(src.srcId, { by: 'unit' });
ok('adoption registers the source as a real agent id', !!adopted.adopted && core.getAgent(src.srcId).agentId === src.srcId);
ok('adoption starts awaiting relaunch', adopted.adopted.awaitingRelaunch === true);
core.renameSource(src.srcId, 'Renamed adopted agent');
ok('renaming an adopted source updates its agent label', core.getAgent(src.srcId).name === 'Renamed adopted agent');

const lost = core.recordMachineFlow({ ...base, host: 'backboard.railway.app', port: 443 });
ok('post-adoption unjailed flow is caught as shim lost', lost.source.adopted && lost.source.adopted.shimLost === true);

// --- system provenance stays quiet ---
const sys = core.recordMachineFlow({ processName: 'trustd', executablePath: '/usr/libexec/trustd', host: 'valid.apple.com', port: 443 });
ok('system-noise catalog classifies system provenance', sys.provenance === 'system' && sys.source === null);

// --- traffic grouping ---
core.recordObservation({ host: 'api.openai.com', port: 443, agentId: 'registered-agent' });
const traffic = core.getTraffic({ group: 'provenance' });
ok('traffic grouping keeps agents first', traffic.groups[0].provenance === 'agent');
ok('traffic grouping includes app and system lanes', traffic.groups.some(g => g.provenance === 'app') && traffic.groups.some(g => g.provenance === 'system'));
ok('source list exposes adopt suggestions for spawned agents', core.listSources().some(s => s.srcId === src.srcId && s.agentLike && s.ledger.guardedTouches > 0));

// --- capture-plane honesty (step-1 watcher) ---
ok('capture defaults to none — no plane, no claim', core.getMachineState().capture === null);
const beat = core.recordCaptureBeat('watcher');
ok('a capture beat attaches the watcher', beat.capture && beat.capture.method === 'watcher');
ok('a stale beat expires back to none', core.recordCaptureBeat('watcher', Date.now() - 60_000).capture === null);

// --- watcher parsers (pure, no lsof needed) ---
const mw = require('../src/machine-watch');
const lsofSample = ['p543', 'cSafari', 'n192.168.1.5:53412->17.253.144.10:443', 'n*:443', 'p612', 'cnode', 'n127.0.0.1:60000->127.0.0.1:8080'].join('\n');
const flows = mw.parseLsof(lsofSample);
ok('lsof parser extracts outbound flows with pid + command', flows.length === 2 && flows[0].pid === 543 && flows[0].command === 'Safari' && flows[0].ip === '17.253.144.10' && flows[0].port === 443);
ok('lsof parser handles ipv6 brackets', mw.parseLsof('p9\ncx\nn[fe80::1]:50->[2607:f8b0::5]:443')[0].ip === '2607:f8b0::5');
ok('loopback destinations are recognized for skipping', mw.isLoopback('127.0.0.1') && mw.isLoopback('::1') && !mw.isLoopback('17.253.144.10'));
const psMap = mw.parsePs(' 543 1 /Applications/Safari.app/Contents/MacOS/Safari\n 612 543 /usr/local/bin/node\n 700 612 /bin/zsh\n');
ok('ps parser maps pid to ppid and executable path', psMap.get(612).ppid === 543 && psMap.get(543).comm.endsWith('Safari'));
ok('parent chain walks toward launchd, immediate first', JSON.stringify(mw.parentChain(700, psMap)) === JSON.stringify(['node', 'Safari']));
const cmdMap = new Map([[543, 'node /repo/bin/keyring serve'], [612, '/usr/local/bin/node /repo/bin/keyring run -- ./agent'], [700, '/bin/zsh -c something'], [800, 'bash -c "node bin/keyring serve & node probe.js"']]);
ok('keyring pid set includes descendants (jail children skipped)', (() => { const s = mw.keyringPidSet(psMap, cmdMap, 99999); return s.has(543) && s.has(612) && s.has(700); })());
ok('a shell merely mentioning bin/keyring is not treated as keyring', !mw.isKeyringCommand('bash -c "node bin/keyring serve & node probe.js"') && mw.isKeyringCommand('node bin/keyring serve'));
ok('wrappers embedding the launch command are not roots either', !mw.isKeyringCommand('/sbin/docker-init -- bash -c "node bin/keyring serve"') && !mw.isKeyringCommand('timeout 5 node bin/keyring machine watch') && mw.isKeyringCommand('/usr/local/bin/node --trace-warnings /repo/bin/keyring serve') && mw.isKeyringCommand('keyring serve'));

// --- nettop byte enrichment (pure parsers; volume column honesty) ---
const nettopSample = [
  'time,,bytes_in,bytes_out,',
  '12:00:00.000000,firefox.395,123456,789012,',
  '12:00:00.000000,tcp4 192.168.1.7:55387<->151.101.1.69:443,1234,5678,',
  '12:00:00.000000,udp4 192.168.1.7:60000<->17.1.2.3:443,42,7,',
  '12:00:00.000000,Safari.612,1,2,',
  '12:00:00.000000,tcp4 192.168.1.7:55400<->17.253.144.10:443,90,10,'
].join('\n');
const ns = mw.parseNettop(nettopSample);
ok('nettop parser binds connections to the owning pid', ns.length === 3 && ns[0].pid === 395 && ns[0].processName === 'firefox' && ns[0].ip === '151.101.1.69' && ns[0].bytesIn === 1234 && ns[2].pid === 612);
const d1 = mw.nettopDeltas(new Map(), ns);
ok('first nettop sample reports full totals as deltas', d1.deltas.find(x => x.ip === '151.101.1.69').dIn === 1234 && d1.deltas.length === 3);
const d2 = mw.nettopDeltas(d1.prev, ns.map(x => ({ ...x, bytesIn: x.bytesIn + 100 })));
ok('subsequent samples report increments only', d2.deltas.every(x => x.dIn === 100 && x.dOut === 0));
const d3 = mw.nettopDeltas(d2.prev, ns.map(x => ({ ...x, bytesIn: 5, bytesOut: 0 })));
ok('a shrunken counter is treated as a fresh connection instance', d3.deltas.find(x => x.ip === '151.101.1.69').dIn === 5);
const upd = core.recordMachineFlow({ ...base, host: 'api.anthropic.com', port: 443, connects: 0, bytesUp: 700, bytesDown: 300 });
ok('connects:0 byte updates grow volume without inflating counts', (() => { const led = core.getSource(src.srcId).ledger; const dst = led.destinations.find(d => d.host === 'api.anthropic.com'); return dst.bytes >= 1000 + 1300 && dst.connects === 1; })());

// --- system-proxy capture (step 2) ---
const spOn = core.setSystemProxy({ on: true, port: 8080, services: ['Wi-Fi'], by: 'unit' });
ok('system proxy state records what was applied', spOn.systemProxy && spOn.systemProxy.on && spOn.systemProxy.services.includes('Wi-Fi'));
ok('system-proxy outranks the watcher as capture method', spOn.capture && spOn.capture.method === 'system-proxy');
const spFlow = core.recordMachineFlow({ host: 'api.example-saas.com', port: 443, processName: 'Safari', executablePath: '/Applications/Safari.app/Contents/MacOS/Safari', attributionMethod: 'system-proxy' });
ok('system-proxy flows carry real hostnames into the app lane', spFlow.provenance === 'app' && spFlow.traffic.host === 'api.example-saas.com' && spFlow.traffic.attributionMethod === 'system-proxy');
const spOff = core.setSystemProxy({ on: false, by: 'unit' });
ok('turning system proxy off falls back to beat-based capture', !spOff.systemProxy && (spOff.capture === null || spOff.capture.method === 'watcher'));

// system proxy `on` snapshots what it overwrote, so `off` can restore instead of wipe
const spSnap = core.setSystemProxy({ on: true, port: 8080, services: ['Wi-Fi'], by: 'unit',
  previous: { 'Wi-Fi': { web: { enabled: true, host: 'corp-proxy.local', port: 3128 }, secure: { enabled: false, host: '', port: null }, bypass: ['*.corp.local'] } } });
ok('system proxy on records the prior settings snapshot',
  spSnap.systemProxy && spSnap.systemProxy.previous && spSnap.systemProxy.previous['Wi-Fi'].web.host === 'corp-proxy.local' && spSnap.systemProxy.previous['Wi-Fi'].bypass[0] === '*.corp.local');
core.setSystemProxy({ on: false, by: 'unit' });

// A live watcher can surface hundreds of app rows. Rendering the traffic map must not parse
// the JSON store once per row while resolving guards.
for (let i = 0; i < 430; i++) {
  core.recordMachineFlow({ host: `203.0.113.${i}`, port: 443, processName: 'watcher-volume', executablePath: '/tmp/watcher-volume', attributionMethod: 'socket-lookup' });
}
const trafficStart = Date.now();
const volumeTraffic = core.getTraffic();
ok('traffic map renders watcher-volume rows without reparsing state per row', volumeTraffic.hosts.length >= 430 && Date.now() - trafficStart < 120);

// --- netstat parsing (macOS attribution without lsof's fd walk) ---
const NETSTAT_FIXTURE = [
  'Active Internet connections (including servers)',
  'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat  shiwat    pid   epid state    options',
  'tcp4       0      0  127.0.0.1.52344        127.0.0.1.18099        ESTABLISHED 408300  146988    861      0 0x0102 0x00000004',
  'tcp4       0      0  127.0.0.1.18099        127.0.0.1.52344        ESTABLISHED 408300  146988  74231      0 0x0102 0x00000104',
  'tcp4       0      0  *.18099                *.*                    LISTEN      131072  131072  74231      0 0x0100 0x00000106',
  'tcp6       0      0  fe80::aede:48ff:.49216 fe80::aede:48ff:.49217 ESTABLISHED 131072  131072    695      0 0x0102 0x00000020',
  'udp4       0      0  *.5353                 *.*                                 786896    9216    409      0 0x0100 0x00000020'
].join('\n');
const nrows = mw.parseNetstat(NETSTAT_FIXTURE);
ok('netstat: parses tcp rows with owning pid', nrows.length === 4 && nrows.every(r => Number.isFinite(r.pid) && r.pid > 0));
const client = nrows.find(r => r.state === 'ESTABLISHED' && r.foreign && r.foreign.port === 18099);
ok('netstat: finds the client socket of a proxy port', !!client && client.pid === 861 && client.local.port === 52344);
ok('netstat: listener rows carry null foreign addr (filterable)', nrows.find(r => r.state === 'LISTEN').foreign === null);
ok('netstat: truncated IPv6 addresses still yield a port', nrows.find(r => r.pid === 695).local.port === 49216);
ok('netstat: dot-addr parser splits at the last dot', (() => { const a = mw.parseDotAddr('fe80::1%lo0.49152'); return a && a.ip === 'fe80::1%lo0' && a.port === 49152; })());

// the newer macOS layout: extra columns after the state, owner embedded as name:pid —
// the live regression had rhiwat (131072) at the classic pid offset and parsed it as a pid
const NETSTAT_MODERN = [
  'Active Internet connections (including servers)',
  'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rxbytes  txbytes  rhiwat  shiwat',
  'tcp4       0      0  127.0.0.1.53006        127.0.0.1.18099        ESTABLISHED    4096     2048  131072  131072  codex:59197 00100 0x0102',
  'tcp4       0      0  127.0.0.1.18099        127.0.0.1.53006        ESTABLISHED    4096     2048  131072  131072  node:74231 00100 0x0102',
  'tcp4       0      0  *.18099                *.*                    LISTEN            0        0  131072  131072  node:74231 00100 0x0106'
].join('\n');
const modern = mw.parseNetstat(NETSTAT_MODERN);
ok('netstat: name:pid token beats positional guessing', (() => {
  const c = modern.find(r => r.state === 'ESTABLISHED' && r.foreign && r.foreign.port === 18099);
  return !!c && c.pid === 59197 && c.processName === 'codex';
})());
ok('netstat: never mistakes rhiwat for a pid', modern.every(r => r.pid !== 131072));
ok('netstat: embedded process names survive for all rows', modern.every(r => r.processName === 'codex' || r.processName === 'node'));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
