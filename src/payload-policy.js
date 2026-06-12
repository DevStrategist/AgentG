// Payload policy — given a decoded action descriptor, the agent's Valiron trust verdict, and the
// per-CLI access rule, decide what KEYRING does with THIS request: allow / human / block.
//
// Layered on top of trust (src/trust.js) and the per-CLI mode (src/core.js access rules):
//   - reads (GET/HEAD)        -> allow — EXCEPT under the explicit Ask Human gate, where reads
//                                ask too: that gate is the operator saying "I want to be asked",
//                                and reads still exfiltrate (whoami, list secrets, dump records)
//   - destructive (DELETE/…)  -> human at minimum; block if trust says block; never auto-allow
//   - mutating (POST/PUT/…)   -> follow trust (auto->allow), unless an amount threshold escalates
//
// `trust` is the object from trust.evaluate(): { action: 'auto'|'human'|'block'|'pending', ... },
// or null when no agent identity was bound. `rule` is the access rule; rule.amountLimit (number)
// optionally gates calls carrying a numeric `fields.amount`.

// Map a Valiron trust verdict to a base payload action.
function trustBase(trust) {
  if (!trust) return 'human';
  if (trust.action === 'auto') return 'allow';
  if (trust.action === 'block') return 'block';
  return 'human'; // 'human' | 'pending' | anything unexpected
}

function decide(descriptor, ctx = {}) {
  const { trust = null, rule = {} } = ctx;
  const risk = (descriptor && descriptor.risk) || 'mutating';
  const fields = (descriptor && descriptor.fields) || {};
  const base = trustBase(trust);

  // Reads auto-allow under trust-based gating — but Ask Human means ask, reads included.
  if (risk === 'read') {
    if (trust && trust.reason === 'ask_human_mode') return { action: 'human', reason: 'read_requires_human' };
    return { action: 'allow', reason: 'read_only' };
  }

  // Destructive actions never auto-allow; a blocking trust verdict still blocks.
  if (risk === 'destructive') {
    if (base === 'block') return { action: 'block', reason: 'destructive_untrusted' };
    return { action: 'human', reason: 'destructive_requires_human' };
  }

  // Mutating. An explicit blocking trust verdict wins outright.
  if (base === 'block') return { action: 'block', reason: 'mutating_untrusted' };

  // Amount threshold: only meaningful when both a limit and a numeric amount are present.
  const limit = typeof rule.amountLimit === 'number' ? rule.amountLimit : null;
  const amount = typeof fields.amount === 'number' ? fields.amount : null;
  if (limit != null && amount != null) {
    if (amount >= limit) return { action: 'human', reason: 'amount_at_or_over_limit' };
    return { action: 'allow', reason: 'amount_within_limit' };
  }

  // No threshold in play -> follow the trust verdict.
  if (base === 'allow') return { action: 'allow', reason: 'mutating_trusted' };
  return { action: 'human', reason: 'mutating_requires_human' };
}

module.exports = { decide, trustBase };
