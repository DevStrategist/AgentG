// Approval store + waiting. Channel-agnostic: local CLI or Slack both resolve the same records.
const crypto = require('crypto');
const { load, update } = require('./store');

// When an approval is granted, open a short grace window on that CLI so the follow-up burst (an
// interactive login's poll loop) completes from one approval. Done AFTER the store write returns
// — never inside an update() callback, which would re-enter the cross-process lock and deadlock.
function openWindowFor(approval) {
  if (!approval || approval.status !== 'approved' || !approval.cli) return;
  try { require('./core').openApprovalWindow(approval.cli, { by: approval.approver }); } catch (e) {}
}

function findApproval(taskId, host) {
  return Object.values(load().approvals).find(a => a.taskId === taskId && a.host === host && a.status === 'pending');
}
function createPending(taskId, host, meta = {}) {
  return update(s => {
    const id = 'ap_' + crypto.randomBytes(4).toString('hex');
    s.approvals[id] = { id, taskId, host, status: 'pending', ts: Date.now(), ...meta };
    return s.approvals[id];
  });
}
// Attach Slack delivery metadata so the resolver can update the original message later.
function attachSlackTarget(id, channel, ts) {
  return update(s => {
    if (s.approvals[id]) s.approvals[id].slack = { channel, ts };
    return s.approvals[id];
  });
}
function resolve(id, status, approver) {
  const r = update(s => {
    if (s.approvals[id]) { s.approvals[id].status = status; s.approvals[id].approver = approver || 'unknown'; s.approvals[id].resolvedAt = Date.now(); }
    return s.approvals[id];
  });
  openWindowFor(r); // outside the lock above
  return r;
}
function resolveMatching(match, status, approver) {
  const resolved = update(s => {
    const out = [];
    for (const approval of Object.values(s.approvals || {})) {
      if (approval.status !== 'pending' || !match(approval)) continue;
      approval.status = status;
      approval.approver = approver || 'unknown';
      approval.resolvedAt = Date.now();
      out.push({ ...approval });
    }
    return out;
  });
  for (const a of resolved) openWindowFor(a); // outside the lock above
  return resolved;
}
function listPending(taskId) {
  return Object.values(load().approvals).filter(a => a.status === 'pending' && (!taskId || a.taskId === taskId));
}
async function waitFor(id, timeoutMs) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const a = load().approvals[id];
    if (a && a.status !== 'pending') return a;
    await new Promise(r => setTimeout(r, 400));
  }
  return { status: 'timeout' };
}
function getApproval(id) { return load().approvals[id]; }
module.exports = { findApproval, createPending, attachSlackTarget, resolve, resolveMatching, getApproval, listPending, waitFor };
