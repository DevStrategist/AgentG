// Trust-tier routing: Valiron rating -> KEYRING action (auto / human / block / pending),
// plus fail-closed behavior and behavioral-ledger persistence.
const os = require('os');
const path = require('path');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-trust-test-' + Date.now() + '.json');
delete process.env.VALIRON_FAIL_OPEN; // ensure default fail-closed

const valiron = require('../src/valiron');
const policy = require('../src/policy');
const trust = require('../src/trust');
const core = require('../src/core');

// Stub the network layer so tests are deterministic and offline.
valiron.triggerSandboxTest = async () => ({ ok: true });
valiron.clearCache = () => {};
const stubGate = (result) => { valiron.trustLookup = async () => result; };
const stubGateThrow = (err) => { valiron.trustLookup = async () => { throw err; }; };

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

(async () => {
  // --- policy mapping (pure) ---
  ok('policy: AAA/GREEN/prod -> auto', policy.decide({ tier: 'AAA', riskLevel: 'GREEN', route: 'prod' }).action === 'auto');
  ok('policy: A/GREEN/prod -> auto', policy.decide({ tier: 'A', riskLevel: 'GREEN', route: 'prod' }).action === 'auto');
  ok('policy: BAA/YELLOW/throttled -> human', policy.decide({ tier: 'BAA', riskLevel: 'YELLOW', route: 'prod_throttled' }).action === 'human');
  ok('policy: B/sandbox -> human', policy.decide({ tier: 'B', riskLevel: 'YELLOW', route: 'sandbox' }).action === 'human');
  ok('policy: C/RED/sandbox_only -> block', policy.decide({ tier: 'C', riskLevel: 'RED', route: 'sandbox_only' }).action === 'block');
  ok('policy: CAA/sandbox_only -> block', policy.decide({ tier: 'CAA', riskLevel: 'YELLOW', route: 'sandbox_only' }).action === 'block');
  ok('policy: AAA but RED -> not auto (risk gate)', policy.decide({ tier: 'AAA', riskLevel: 'RED', route: 'prod' }).action !== 'auto');
  ok('policy: AAA but throttled -> human (route gate)', policy.decide({ tier: 'AAA', riskLevel: 'GREEN', route: 'prod_throttled' }).action === 'human');

  // profile shape (what getAgentProfile actually returns) — route-primary, signals.local refines
  const goodProfile = { routing: { finalRoute: 'prod', signals: { local: { exists: true, tier: 'AAA', riskLevel: 'GREEN', score: 98 }, onchain: { averageScore: 92 } } } };
  ok('policy: good profile (prod) -> auto', policy.decide(goodProfile).action === 'auto');
  ok('policy: good profile reads fresh tier from signals.local', policy.normalizeTrust(goodProfile).tier === 'AAA');

  // stale/expired grade (exists:false, tier "Unknown") -> ignore tier, decide on route
  const stalePersist = { routing: { finalRoute: 'prod', signals: { local: { exists: false, tier: 'Unknown', riskLevel: 'Unknown', score: 0 } } } };
  ok('policy: stale grade treated as absent', policy.normalizeTrust(stalePersist).tier === null);
  ok('policy: prod route auto even without fresh grade', policy.decide(stalePersist).action === 'auto');

  // route-primary: sandbox route -> human (balanced), block (strict)
  const sandboxProfile = { routing: { finalRoute: 'sandbox', signals: { local: { exists: false } } } };
  ok('policy: sandbox route -> human (balanced)', policy.decide(sandboxProfile).action === 'human');
  const strict = { routeMap: { prod: 'auto', sandbox: 'block', sandbox_only: 'block', prod_throttled: 'human' }, autoMinTier: 'AA', autoMaxRisk: 'GREEN', blockMaxTier: 'BA', blockRisk: 'YELLOW' };
  ok('policy: sandbox route -> block (strict profile)', policy.decide(sandboxProfile, { policy: strict }).action === 'block');
  ok('policy: prod route still auto (strict profile)', policy.decide(stalePersist, { policy: strict }).action === 'auto');
  // fresh RED grade hard-blocks even a prod route
  const redProd = { routing: { finalRoute: 'prod', signals: { local: { exists: true, tier: 'BAA', riskLevel: 'RED', score: 40 } } } };
  ok('policy: fresh RED grade blocks even prod route', policy.decide(redProd).action === 'block');

  // --- trust.evaluate (orchestration over stubbed Valiron) ---
  stubGate({ tier: 'AAA', riskLevel: 'GREEN', route: 'prod', allow: true });
  ok('evaluate: trusted agent -> auto', (await trust.evaluate('a-aaa', {})).action === 'auto');

  stubGate({ tier: 'BAA', riskLevel: 'YELLOW', route: 'prod_throttled' });
  ok('evaluate: mid-tier -> human', (await trust.evaluate('a-baa', {})).action === 'human');

  stubGate({ tier: 'C', riskLevel: 'RED', route: 'sandbox_only', allow: false });
  ok('evaluate: untrusted -> block', (await trust.evaluate('a-c', {})).action === 'block');

  ok('evaluate: no agentId -> human (backward compatible)', (await trust.evaluate(undefined, {})).reason === 'no_agent_identity');

  let seenTrustOpts = null;
  valiron.trustLookup = async (_agentId, opts) => {
    seenTrustOpts = opts;
    return goodProfile;
  };
  await trust.evaluate('a-default-chain', {});
  ok('evaluate: omits undefined chain so Valiron default chain is used',
    !Object.prototype.hasOwnProperty.call(seenTrustOpts || {}, 'chain'));

  // new agent: Valiron returns 403 pending
  stubGateThrow(Object.assign(new Error('403'), { status: 403, body: { error: 'Agent pending evaluation' } }));
  ok('evaluate: new agent -> pending', (await trust.evaluate('a-new', {})).action === 'pending');

  // network error -> fail closed to human (never silent auto-allow)
  stubGateThrow(new Error('ECONNREFUSED'));
  const failClosed = await trust.evaluate('a-down', {});
  ok('evaluate: valiron down -> fail-closed human', failClosed.action === 'human' && failClosed.reason === 'trust_unavailable_fail_closed');

  // --- persistence: trust snapshot recorded for the dashboard ---
  const snap = core.getTrust('a-c');
  ok('ledger: blocked agent snapshot persisted', !!snap && snap.tier === 'C' && snap.action === 'block');

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
