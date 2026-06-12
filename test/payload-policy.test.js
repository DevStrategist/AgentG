// Payload policy — maps an action descriptor + Valiron trust + per-CLI rule to allow/human/block.
const { decide } = require('../src/payload-policy');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

const auto  = { action: 'auto' };
const human = { action: 'human' };
const block = { action: 'block' };

// reads always pass, regardless of trust
ok('read + untrusted -> allow', decide({ risk: 'read', fields: {} }, { trust: block, rule: {} }).action === 'allow');

// destructive never auto-allows, even for a trusted agent
ok('destructive + trusted -> human', decide({ risk: 'destructive', fields: {} }, { trust: auto, rule: {} }).action === 'human');
ok('destructive + untrusted -> block', decide({ risk: 'destructive', fields: {} }, { trust: block, rule: {} }).action === 'block');

// mutating follows trust when no threshold configured
ok('mutating + trusted -> allow', decide({ risk: 'mutating', fields: {} }, { trust: auto, rule: {} }).action === 'allow');
ok('mutating + human-trust -> human', decide({ risk: 'mutating', fields: {} }, { trust: human, rule: {} }).action === 'human');
ok('mutating + no trust -> human', decide({ risk: 'mutating', fields: {} }, { trust: null, rule: {} }).action === 'human');

// amount threshold: under the limit auto-allows a mutating call; at/over escalates to human
ok('mutating refund under limit -> allow', decide({ risk: 'mutating', fields: { amount: 4200 } }, { trust: auto, rule: { amountLimit: 5000 } }).action === 'allow');
ok('mutating refund over limit -> human', decide({ risk: 'mutating', fields: { amount: 9000 } }, { trust: auto, rule: { amountLimit: 5000 } }).action === 'human');

// a blocking trust verdict still blocks a mutating call under the limit
ok('mutating under limit but untrusted -> block', decide({ risk: 'mutating', fields: { amount: 10 } }, { trust: block, rule: { amountLimit: 5000 } }).action === 'block');

// boundary: exactly at the limit escalates to human
ok('mutating refund at limit -> human', decide({ risk: 'mutating', fields: { amount: 5000 } }, { trust: auto, rule: { amountLimit: 5000 } }).action === 'human');
// pending trust (Valiron first-contact) is treated as human
ok('mutating + pending trust -> human', decide({ risk: 'mutating', fields: {} }, { trust: { action: 'pending' }, rule: {} }).action === 'human');

// Ask Human means ask, reads included: the explicit gate overrides read auto-pass
const askHuman = { action: 'human', reason: 'ask_human_mode' };
ok('read under Ask Human gate -> human', decide({ risk: 'read', fields: {} }, { trust: askHuman, rule: {} }).action === 'human');
ok('read under Ask Human carries its own reason', decide({ risk: 'read', fields: {} }, { trust: askHuman, rule: {} }).reason === 'read_requires_human');
ok('read under trust-based gating still allows', decide({ risk: 'read', fields: {} }, { trust: { action: 'human', reason: 'route_human' }, rule: {} }).action === 'allow');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
