// Trust-tier policy engine — the spine of the restructure.
//
// KEYRING used to ask a human for EVERY first-contact host. Now Valiron's evaluation decides
// WHICH path a request takes, and human approval is just one outcome among several.
//
// The PRIMARY signal is Valiron's route decision (routing.finalRoute) — prod / prod_throttled /
// sandbox / sandbox_only — because it's the persistent verdict that folds in on-chain reputation
// AND behavioral grading. The Moody's tier (AAA..C) and risk (GREEN/YELLOW/RED) are only present
// transiently right after a sandbox run, so we use them to REFINE the route decision when fresh:
// a RED risk or bottom tier hard-blocks even a prod-routed agent; a known sub-threshold tier
// downgrades an auto to human.
//
//   route          balanced     strict        permissive
//   -------------   ----------   -----------   ----------
//   prod           auto         auto          auto
//   prod_throttled human        human         auto
//   sandbox        human        BLOCK         human
//   sandbox_only   block        block         block
//
// Profiles are Valiron Pro "custom tier thresholds" — switch risk appetite and the same agent
// can map to a different action. Overridable via runtimeConfig.valironPolicy or env.

const TIER_RANK = { AAA: 9, AA: 8, A: 7, BAA: 6, BA: 5, B: 4, CAA: 3, CA: 2, C: 1 };
const RISK_RANK = { GREEN: 3, YELLOW: 2, RED: 1 };
const UNKNOWN = new Set(['', 'UNKNOWN', 'N/A', 'NA', 'NONE', 'NULL']);

const DEFAULT_POLICY = {
  routeMap:     { prod: 'auto', prod_throttled: 'human', sandbox: 'human', sandbox_only: 'block' },
  autoMinTier:  'A',       // when a fresh tier is known, auto requires >= this ...
  autoMaxRisk:  'GREEN',   // ... and risk >= this (GREEN strictest); else downgrade to human
  blockMaxTier: 'CAA',     // fresh tier <= this hard-blocks ...
  blockRisk:    'RED',     // ... as does risk <= this
  failClosed:   true,      // Valiron unreachable / agent unknown -> human, never silent auto
  unknownHost:  'log'      // destination matches no guard: log (pass + audit) | hold | block
};

// Named profiles. Each is a full base; granular env/runtimeConfig overrides layer on top.
const PROFILES = {
  balanced:   { ...DEFAULT_POLICY },
  strict:     {
    routeMap:     { prod: 'auto', prod_throttled: 'human', sandbox: 'block', sandbox_only: 'block' },
    autoMinTier:  'AA',  autoMaxRisk: 'GREEN', blockMaxTier: 'BA', blockRisk: 'YELLOW', failClosed: true,
    unknownHost:  'block'
  },
  permissive: {
    routeMap:     { prod: 'auto', prod_throttled: 'auto', sandbox: 'human', sandbox_only: 'block' },
    autoMinTier:  'BAA', autoMaxRisk: 'YELLOW', blockMaxTier: 'C', blockRisk: 'RED', failClosed: true,
    unknownHost:  'log'
  }
};

function tierRank(t) { return TIER_RANK[String(t || '').toUpperCase()] || 0; }
function riskRank(r) { return RISK_RANK[String(r || '').toUpperCase()] || 0; }
function clean(v) { if (v == null) return null; const s = String(v).trim(); return UNKNOWN.has(s.toUpperCase()) ? null : s; }
function num(v) { return typeof v === 'number' && !Number.isNaN(v) ? v : (typeof v === 'string' && v.trim() !== '' && !Number.isNaN(Number(v)) ? Number(v) : null); }

function loadPolicy() {
  // runtimeConfig.valironPolicy wins (set from dashboard/CLI), then env, then the named
  // profile's base, then hard defaults.
  let cfg = {};
  try { cfg = require('./core').getRuntimeConfig().valironPolicy || {}; } catch (e) { /* core optional here */ }
  const env = {};
  if (process.env.VALIRON_POLICY_PROFILE) env.profile = process.env.VALIRON_POLICY_PROFILE;
  if (process.env.VALIRON_AUTO_MIN_TIER) env.autoMinTier = process.env.VALIRON_AUTO_MIN_TIER;
  if (process.env.VALIRON_AUTO_MAX_RISK) env.autoMaxRisk = process.env.VALIRON_AUTO_MAX_RISK;
  if (process.env.VALIRON_BLOCK_MAX_TIER) env.blockMaxTier = process.env.VALIRON_BLOCK_MAX_TIER;
  if (process.env.VALIRON_BLOCK_RISK) env.blockRisk = process.env.VALIRON_BLOCK_RISK;
  if (process.env.VALIRON_FAIL_OPEN === '1') env.failClosed = false;
  if (process.env.KEYRING_UNKNOWN_HOST && ['log', 'hold', 'block'].includes(process.env.KEYRING_UNKNOWN_HOST)) env.unknownHost = process.env.KEYRING_UNKNOWN_HOST;

  const profileName = cfg.profile || env.profile || 'balanced';
  const base = PROFILES[profileName] || PROFILES.balanced;
  const merged = { ...DEFAULT_POLICY, ...base, ...env, ...cfg };
  merged.profile = profileName;
  return merged;
}

// Normalize whatever Valiron returned into a uniform trust view. Handles both the agent-facing
// `gate` shape ({tier, riskLevel, route, allow}) and the guardian-facing profile shape
// ({routing: {finalRoute, signals: {local, onchain}}}). "Unknown"/empty tier+risk become null,
// and a stale (expired) behavioral grade is treated as absent.
function normalizeTrust(raw) {
  if (!raw) return { available: false };
  if (raw.unavailable) return { available: false, error: raw.error };
  const routing = raw.routing || {};
  const signals = routing.signals || {};
  const local = signals.local || {};                                 // Valiron behavioral signal
  const onchain = signals.onchain || raw.onchainReputation || {};    // ERC-8004 reputation
  const localFresh = local.exists === true;                          // grade present (not expired)

  const route = clean(raw.route) || clean(routing.finalRoute) || null;
  const tier = clean(raw.tier) || (localFresh ? clean(local.tier) : null) || null;
  const risk = clean(raw.riskLevel) || clean(raw.risk) || (localFresh ? clean(local.riskLevel) : null) || null;
  const score = num(raw.score) != null ? num(raw.score)
              : (localFresh && num(local.score) != null ? num(local.score) : num(onchain.averageScore));

  const pending = raw.pending === true || (raw.error && /pending evaluation/i.test(raw.error));

  return { available: true, route, tier, risk, score, localFresh, allow: typeof raw.allow === 'boolean' ? raw.allow : undefined, pending: !!pending, cached: !!raw.cached };
}

// Decide what KEYRING should do. Returns { action, reason, tier, risk, route, score, policy }.
function decide(rawTrust, opts = {}) {
  const policy = opts.policy || loadPolicy();
  const t = normalizeTrust(rawTrust);

  // No usable signal -> fail closed to human (never silent auto-allow).
  if (!t.available) {
    return {
      action: policy.failClosed ? 'human' : 'auto',
      reason: policy.failClosed ? 'trust_unavailable_fail_closed' : 'trust_unavailable_fail_open',
      tier: null, risk: null, route: null, score: null, policy
    };
  }

  // Explicit pending (key-agent first-contact) -> hold; the orchestrator sandboxes it.
  if (t.pending) return { action: 'pending', reason: 'agent_pending_evaluation', ...view(t), policy };

  const knownTier = tierRank(t.tier) > 0;
  const knownRisk = riskRank(t.risk) > 0;

  // Behavioral hard-block: a fresh RED/bottom-tier grade overrides even a prod route.
  if ((knownRisk && riskRank(t.risk) <= riskRank(policy.blockRisk)) ||
      (knownTier && tierRank(t.tier) <= tierRank(policy.blockMaxTier))) {
    return { action: 'block', reason: 'agent_untrusted', ...view(t), policy };
  }

  // Route-driven base action for the active profile.
  const routeAction = (policy.routeMap && policy.routeMap[t.route]) || 'human';
  if (routeAction === 'block') return { action: 'block', reason: 'agent_untrusted', ...view(t), policy };

  if (routeAction === 'auto') {
    // A known-but-sub-threshold grade downgrades auto to human; absent grade trusts the route.
    if (knownTier && tierRank(t.tier) < tierRank(policy.autoMinTier)) return { action: 'human', reason: 'requires_human_review', ...view(t), policy };
    if (knownRisk && riskRank(t.risk) < riskRank(policy.autoMaxRisk)) return { action: 'human', reason: 'requires_human_review', ...view(t), policy };
    return { action: 'auto', reason: 'trusted_auto_approved', ...view(t), policy };
  }

  return { action: 'human', reason: 'requires_human_review', ...view(t), policy };
}

function view(t) {
  return { tier: t.tier, risk: t.risk, route: t.route, score: t.score, localFresh: t.localFresh, cached: t.cached };
}

module.exports = { decide, normalizeTrust, loadPolicy, tierRank, riskRank, DEFAULT_POLICY, PROFILES };
