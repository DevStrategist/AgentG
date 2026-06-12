// Slack approval messages — Block Kit, signed Allow/Deny links, lifecycle updates, retry.
// If SLACK_BOT_TOKEN is unset, notify()/update() are no-ops (KEYRING falls back to the dashboard/CLI).
const https = require('https');
const crypto = require('crypto');
const SLACK_API = 'slack.com';

// Fail closed: if no real signing secret is configured we must NOT fall back to a public
// constant — that would let anyone who can reach the dashboard forge a signed Allow/Deny link.
// Without a secret we emit no one-click links and verify no tokens; approval still works via
// the dashboard and `keyring approve`.
function decisionSecret() {
  return process.env.KEYRING_LINK_SECRET || process.env.SLACK_SIGNING_SECRET || process.env.KEYRING_SIGNING_SECRET || null;
}
function hasDecisionSecret() { return !!decisionSecret(); }
function signDecision(subject, decision) {
  const secret = decisionSecret();
  if (!secret) return null;
  return crypto.createHmac('sha256', secret).update([subject, decision].join(':')).digest('hex');
}
function verifyDecisionToken(subject, decision, token) {
  if (!subject || !decision || !token) return false;
  const expected = signDecision(subject, decision);
  if (!expected) return false; // no secret -> nothing is a valid token
  try { return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(token)); } catch (e) { return false; }
}
function decisionLink(dashboardUrl, id, decision) {
  if (!dashboardUrl) return null;
  const token = signDecision(id, decision);
  if (!token) return null; // no signing secret -> no forgeable links
  const base = dashboardUrl.replace(/\/+$/, '');
  const q = new URLSearchParams({ decision, token, id });
  return `${base}/api/slack/decision?${q.toString()}`;
}

// Agent-controlled strings (action/target/path) flow into Slack mrkdwn. Strip mrkdwn control
// chars + newlines so a malicious agent can't spoof or inject fake lines into the approval card.
function mrkdwnSafe(s) { return String(s == null ? '' : s).replace(/[*_~`>|\r\n]/g, ' ').slice(0, 200); }

function approvalBlocks(pending, ctx = {}) {
  const cli = ctx.cli ? `\`${ctx.cli}\`` : 'a CLI';
  const invoker = ctx.invoker ? `\`${ctx.invoker}\`` : 'unknown user';
  const elements = [
    { type: 'mrkdwn', text: `*Host* \`${pending.host}\` · *via* ${cli}` },
    { type: 'mrkdwn', text: `*Invoked by* ${invoker}` }
  ];
  if (ctx.action) {
    const tgt = ctx.target ? ` \`${mrkdwnSafe(ctx.target)}\`` : '';
    const verb = ctx.httpMethod && ctx.path ? ` · ${String(ctx.httpMethod).replace(/[^A-Za-z]/g, '').slice(0, 10)} \`${mrkdwnSafe(ctx.path)}\`` : '';
    elements.push({ type: 'mrkdwn', text: `*Action* \`${mrkdwnSafe(ctx.action)}\`${tgt}${verb}` });
  }
  if (ctx.trust && (ctx.trust.agentId || ctx.trust.tier || ctx.trust.route)) {
    const t = ctx.trust;
    elements.push({ type: 'mrkdwn', text: `*Valiron* agent \`${t.agentId || '?'}\` · tier \`${t.tier || 'unknown'}\` · risk \`${t.risk || 'unknown'}\` · route \`${t.route || '?'}\`${t.score != null ? ` · score \`${t.score}\`` : ''}` });
  }
  if (ctx.dashboardUrl) elements.push({ type: 'mrkdwn', text: `<${ctx.dashboardUrl}|Open dashboard>` });

  const allow = decisionLink(ctx.dashboardUrl, pending.id, 'allow');
  const deny = decisionLink(ctx.dashboardUrl, pending.id, 'deny');
  const links = (allow && deny) ? `<${allow}|✅ Allow>      ·      <${deny}|⛔ Deny>` : 'Approve in the dashboard or with `keyring approve --id ' + pending.id + '` (set `KEYRING_DASHBOARD_URL` for one-click Slack links).';
  const reason = ctx.approvalMode === 'ask_human'
    ? 'This CLI is set to *Ask Human*, so KEYRING is waiting for your approval.'
    : 'Valiron rated this agent in the *ask-a-human* range. Allow it through?';
  const actionLine = ctx.action ? ` to *${mrkdwnSafe(ctx.action)}*` : '';

  return [
    { type: 'header', text: { type: 'plain_text', text: '🔑 KEYRING approval requested' } },
    { type: 'section', text: { type: 'mrkdwn', text: `KEYRING is holding a call from ${cli} to *${pending.host}*${actionLine}. ${reason}` } },
    { type: 'context', elements },
    { type: 'section', text: { type: 'mrkdwn', text: links } }
  ];
}
function resolvedBlocks(pending, status, approver, ctx = {}) {
  const icon = status === 'approved' ? '✅' : '⛔';
  const word = status === 'approved' ? 'Allowed' : 'Denied';
  const cli = ctx.cli ? `\`${ctx.cli}\`` : 'agent';
  return [
    { type: 'header', text: { type: 'plain_text', text: `${icon} KEYRING — ${word}` } },
    { type: 'section', text: { type: 'mrkdwn', text: `${word} ${cli} → *${pending.host}*.` } },
    { type: 'context', elements: [{ type: 'mrkdwn', text: `${icon} ${word} by *${approver || 'unknown'}* · ${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC` }] }
  ];
}
function fallbackText(pending, ctx = {}) {
  return `KEYRING approval needed${ctx.cli ? ` (${ctx.cli})` : ''}: allow agent to reach ${pending.host}?`;
}

function postJson(pathStr, payload) {
  const token = process.env.SLACK_BOT_TOKEN;
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(payload);
    const req = https.request({ hostname: SLACK_API, path: pathStr, method: 'POST', headers: { 'Content-Type': 'application/json; charset=utf-8', 'Authorization': 'Bearer ' + token, 'Content-Length': Buffer.byteLength(body) } }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(d || '{}') }); } catch (e) { resolve({ status: res.statusCode, body: { raw: d } }); } });
    });
    req.on('error', reject); req.write(body); req.end();
  });
}
function postUrl(urlStr, payload) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr); const body = JSON.stringify(payload);
    const req = https.request({ hostname: url.hostname, path: url.pathname + url.search, method: 'POST', port: url.port || 443, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) } }, res => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d })); });
    req.on('error', reject); req.write(body); req.end();
  });
}
async function withRetry(fn) {
  try { const r = await fn(); if (r.status >= 500 || (r.body && (r.body.error === 'fatal_error' || r.body.error === 'service_unavailable'))) { await new Promise(rs => setTimeout(rs, 500)); return await fn(); } return r; }
  catch (e) { await new Promise(rs => setTimeout(rs, 500)); return await fn(); }
}

function isEnabled() { return !!process.env.SLACK_BOT_TOKEN; }

async function notify(pending, ctx = {}) {
  if (!isEnabled()) return { ok: false, error: 'slack_disabled' };
  const channel = process.env.SLACK_APPROVAL_CHANNEL;
  if (!channel) return { ok: false, error: 'channel_unset' };
  const r = await withRetry(() => postJson('/api/chat.postMessage', { channel, text: fallbackText(pending, ctx), blocks: approvalBlocks(pending, ctx) }));
  if (!r.body || !r.body.ok) return { ok: false, error: (r.body && r.body.error) || 'http_' + r.status };
  return { ok: true, channel: r.body.channel, ts: r.body.ts };
}
async function update(target, pending, status, approver, ctx = {}) {
  if (!isEnabled() && !target.responseUrl) return { ok: false, error: 'slack_disabled' };
  const payload = { text: `${status === 'approved' ? '✅ Allowed' : '⛔ Denied'} ${pending.host} by ${approver || 'unknown'}`, blocks: resolvedBlocks(pending, status, approver, ctx), replace_original: true };
  if (target.responseUrl) { const r = await postUrl(target.responseUrl, payload).catch(e => ({ status: 0 })); return { ok: r.status === 200 }; }
  const r = await withRetry(() => postJson('/api/chat.update', { channel: target.channel, ts: target.ts, text: payload.text, blocks: payload.blocks }));
  return { ok: !!(r.body && r.body.ok), error: r.body && r.body.error };
}
async function test() {
  if (!isEnabled()) return { ok: false, error: 'SLACK_BOT_TOKEN not set' };
  if (!process.env.SLACK_APPROVAL_CHANNEL) return { ok: false, error: 'SLACK_APPROVAL_CHANNEL not set' };
  return notify({ id: 'ap_test_' + Math.floor(Date.now() / 1000), host: 'api.github.com' }, { cli: 'gh', invoker: process.env.USER || 'unknown', trust: { agentId: '25464', tier: 'BAA', risk: 'YELLOW', route: 'sandbox' }, dashboardUrl: process.env.KEYRING_DASHBOARD_URL });
}
function verifySignature(rawBody, timestamp, signature) {
  const secret = process.env.SLACK_SIGNING_SECRET;
  if (!secret) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const mine = 'v0=' + crypto.createHmac('sha256', secret).update(`v0:${timestamp}:${rawBody}`).digest('hex');
  try { return crypto.timingSafeEqual(Buffer.from(mine), Buffer.from(signature)); } catch (e) { return false; }
}

module.exports = { notify, update, test, isEnabled, verifySignature, signDecision, verifyDecisionToken, decisionLink, hasDecisionSecret, approvalBlocks, resolvedBlocks };
