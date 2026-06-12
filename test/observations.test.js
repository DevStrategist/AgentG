// Egress observations: the proxy's traffic map. Rollups, byte deltas, attribution,
// triage status, sample ring, and the host cap (ignored evicted first).
const os = require('os');
const path = require('path');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-obs-test-' + Date.now() + '.json');
process.env.KEYRING_OBS_MAX_HOSTS = '5';
process.env.KEYRING_OBS_MAX_SAMPLES = '10';
const core = require('../src/core');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// --- rollup of repeat connects ---
core.recordObservation({ host: 'api.example.com', port: 443, agentId: '25459', taskId: 'default' });
core.recordObservation({ host: 'api.example.com', port: 443, agentId: '25459', taskId: 'default' });
core.recordObservation({ host: 'api.example.com', port: 8443, agentId: '25464', taskId: 'default' });
let { hosts, samples } = core.getObservations(); // getObservations flushes pending first
let o = hosts['api.example.com'];
ok('host rolled up', !!o && o.connects === 3);
ok('per-agent counters', o.agents['25459'] === 2 && o.agents['25464'] === 1);
ok('per-port counters', o.ports['443'] === 2 && o.ports['8443'] === 1);
ok('first/last seen set', o.firstSeen > 0 && o.lastSeen >= o.firstSeen);
ok('defaults to unguarded', o.status === 'unguarded');
ok('samples recorded', samples.filter(s => s.host === 'api.example.com').length === 3);

// --- byte-count deltas don't add connects ---
core.recordObservation({ host: 'api.example.com', connects: 0, bytesUp: 1000, bytesDown: 5000 });
o = core.getObservations().hosts['api.example.com'];
ok('bytes merged', o.bytesUp === 1000 && o.bytesDown === 5000);
ok('byte delta adds no connect', o.connects === 3);

// --- merge across flushes (store entry + new in-memory delta) ---
core.recordObservation({ host: 'api.example.com', port: 443, agentId: '25459', taskId: 'default' });
o = core.getObservations().hosts['api.example.com'];
ok('merges across flushes', o.connects === 4 && o.agents['25459'] === 3);

// --- attribution honesty ---
core.recordObservation({ host: 'unattributed.example.com', port: 443 });
o = core.getObservations().hosts['unattributed.example.com'];
ok('missing agent lands in _unattributed', o.agents._unattributed === 1);

// --- guarded traffic carries its CLI ---
core.recordObservation({ host: 'api.github.com', port: 443, agentId: '25459', cli: 'gh' });
o = core.getObservations().hosts['api.github.com'];
ok('cli attribution kept', o.cli === 'gh');

// --- triage status ---
ok('watch a host', core.setObservationStatus('api.example.com', 'watching').status === 'watching');
ok('ignore a host', core.setObservationStatus('api.example.com', 'ignored').status === 'ignored');
ok('invalid status rejected', (core.setObservationStatus('api.example.com', 'nope') || {}).error === 'invalid_status');
ok('unknown host is null', core.setObservationStatus('never-seen.example.com', 'watching') === null);

// --- sample ring stays capped ---
for (let i = 0; i < 25; i++) core.recordObservation({ host: 'ring.example.com', port: 443, agentId: 'a' });
ok('samples capped', core.getObservations().samples.length <= 10);

// --- host cap: ignored evicted first, newest survive ---
// state currently holds: api.example.com (ignored), unattributed.example.com, api.github.com, ring.example.com
for (let i = 0; i < 4; i++) core.recordObservation({ host: `h${i}.example.com`, port: 443, agentId: 'a' });
hosts = core.getObservations().hosts;
ok('host map capped', Object.keys(hosts).length <= 5);
ok('ignored host evicted first', !hosts['api.example.com']);
ok('newest hosts survive', !!hosts['h3.example.com']);

// --- empty host never recorded ---
ok('empty host ignored', core.recordObservation({ host: '' }) === null);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
