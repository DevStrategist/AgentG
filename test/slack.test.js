// Slack approval-link signing must fail closed: with no signing secret configured,
// KEYRING must NOT emit one-click Allow/Deny links signed with a public default, and
// must refuse to verify any decision token (otherwise links are forgeable by anyone).
const SECRET_KEYS = ['KEYRING_LINK_SECRET', 'SLACK_SIGNING_SECRET', 'KEYRING_SIGNING_SECRET'];
const saved = {};
for (const k of SECRET_KEYS) { saved[k] = process.env[k]; delete process.env[k]; }

const slack = require('../src/slack');
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

const URL = 'https://keyring.example.com';

// --- no secret configured -> fail closed ---
ok('no secret: signDecision returns null', slack.signDecision('ap_1', 'allow') == null);
ok('no secret: decisionLink not generated', slack.decisionLink(URL, 'ap_1', 'allow') == null);
ok('no secret: any token fails verification (not forgeable)',
  slack.verifyDecisionToken('ap_1', 'allow', 'deadbeef') === false);
ok('no secret: approval blocks fall back to dashboard/CLI text (no links)', (() => {
  const blocks = slack.approvalBlocks({ id: 'ap_1', host: 'api.github.com' }, { dashboardUrl: URL, cli: 'gh' });
  const json = JSON.stringify(blocks);
  return !json.includes('/api/slack/decision');
})());

// --- secret configured -> links work and round-trip; forged tokens rejected ---
process.env.KEYRING_LINK_SECRET = 'a-real-secret';
ok('with secret: signDecision produces a token', typeof slack.signDecision('ap_2', 'allow') === 'string');
ok('with secret: decisionLink is generated', /\/api\/slack\/decision\?/.test(slack.decisionLink(URL, 'ap_2', 'allow') || ''));
ok('with secret: a valid token round-trips', (() => {
  const tok = slack.signDecision('ap_2', 'allow');
  return slack.verifyDecisionToken('ap_2', 'allow', tok) === true;
})());
ok('with secret: a token for a different decision is rejected', (() => {
  const tok = slack.signDecision('ap_2', 'allow');
  return slack.verifyDecisionToken('ap_2', 'deny', tok) === false;
})());
ok('with secret: a forged token is rejected', slack.verifyDecisionToken('ap_2', 'allow', 'not-the-real-hmac') === false);

// action context is rendered in the approval card
const slackmod = require('../src/slack');
if (typeof slackmod.approvalBlocks === 'function') {
  const blocks = slackmod.approvalBlocks({ id: 'ap_x', host: 'inspect.test' }, { cli: 'stripe', action: 'delete:customers', target: 'cus_9', httpMethod: 'DELETE', path: '/v1/customers/cus_9' });
  const text = JSON.stringify(blocks);
  ok('slack card shows the action', text.includes('delete:customers') || text.includes('DELETE /v1/customers/cus_9'));
}

for (const k of SECRET_KEYS) { if (saved[k] == null) delete process.env[k]; else process.env[k] = saved[k]; }
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
