// Trust orchestrator — bridges Valiron (the rating) and KEYRING (the gating).
//
// Given an agent identity, ask Valiron for its trust gate, run it through the policy engine,
// persist the snapshot for the dashboard, and (for brand-new agents) kick off a sandbox test
// in the background. Returns the KEYRING action the proxy should take.
//
// Fail-closed: any Valiron error becomes a 'human' decision (never silent auto-allow), unless
// the operator explicitly set VALIRON_FAIL_OPEN=1.
const valiron = require('./valiron');
const policy = require('./policy');
const core = require('./core');

// Agents we've already kicked a sandbox for this process, so we enrich at most once each
// (the behavioral grade expires, but re-sandboxing on every request would spam Valiron).
const _enriched = new Set();
const chainOptions = opts => (opts && opts.chain ? { chain: opts.chain } : {});

async function evaluate(agentId, opts = {}) {
  // No identity bound to this task/request -> defer to human approval (KEYRING's original
  // behavior). This keeps the proxy fully backward-compatible when Valiron isn't in play.
  if (!agentId) {
    return { action: 'human', reason: 'no_agent_identity', agentId: null, tier: null, risk: null, route: null, score: null };
  }

  let raw;
  try {
    raw = await valiron.trustLookup(agentId, chainOptions(opts));
  } catch (e) {
    // 404 = agent not registered on this chain; 403 pending = not yet evaluated.
    if (e.status === 403 && e.body && /pending evaluation/i.test(e.body.error || '')) {
      raw = { pending: true };
    } else {
      raw = { unavailable: true, error: e.status === 404 ? 'agent_not_found' : e.message };
    }
  }

  const decision = policy.decide(raw);
  decision.agentId = agentId;

  // Persist the latest trust snapshot so the dashboard/Slack card can show tier/risk.
  core.recordTrust(agentId, {
    tier: decision.tier, risk: decision.risk, route: decision.route,
    score: decision.score, action: decision.action, reason: decision.reason
  });

  // Enrich tier/risk in the background when we don't have a fresh behavioral grade (don't
  // block the connection on the ~30s test). The route already drove the decision above; this
  // just populates the richer signal for the dashboard and the next request. Pending agents
  // are always enriched. At most once per agent per process.
  const needsGrade = decision.action === 'pending' || !decision.localFresh;
  if (agentId && needsGrade && !_enriched.has(agentId)) {
    _enriched.add(agentId);
    valiron.triggerSandboxTest(agentId, chainOptions(opts))
      .then((r) => {
        valiron.clearCache(agentId, opts.chain);
        if (r && r.tier) core.recordTrust(agentId, { tier: r.tier, risk: r.riskLevel, score: r.valironScore, route: decision.route, action: decision.action, reason: 'sandbox_enriched' });
      })
      .catch(() => { _enriched.delete(agentId); });
  }

  return decision;
}

module.exports = { evaluate };
