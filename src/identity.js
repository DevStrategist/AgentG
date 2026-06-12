// Per-connection agent identity. `keyring run --agent <id>` mints proxy credentials
// (agentId + HMAC token, signed with KEYRING_SIGNING_SECRET) and embeds them in the proxy URL;
// HTTP clients forward them as Proxy-Authorization on every CONNECT, so the proxy attributes
// each connection — not each task — to an agent. Without a signing secret the identity is
// accepted as a claim (demo mode); with one, a forged token is ignored and logged.
const crypto = require('crypto');

const UNSIGNED = 'unsigned';

function mintAgentToken(agentId, secret) {
  if (!secret) return UNSIGNED;
  return crypto.createHmac('sha256', String(secret)).update('keyring-agent:' + String(agentId)).digest('hex').slice(0, 32);
}

function mintProxyUserinfo(agentId, secret) {
  return `${encodeURIComponent(String(agentId))}:${mintAgentToken(agentId, secret)}`;
}

function verifyAgentToken(agentId, token, secret) {
  if (!secret) return !!token; // unsigned mode: identity is an honest claim, not proof
  const want = mintAgentToken(agentId, secret);
  const got = String(token || '');
  if (got.length !== want.length) return false;
  try { return crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want)); } catch (e) { return false; }
}

// "Basic base64(agentId:token)" -> { agentId, token } | null
function parseProxyAuth(header) {
  if (!header) return null;
  const m = /^Basic\s+(.+)$/i.exec(String(header).trim());
  if (!m) return null;
  let decoded;
  try { decoded = Buffer.from(m[1], 'base64').toString('utf8'); } catch (e) { return null; }
  const i = decoded.indexOf(':');
  if (i < 0) return null;
  let agentId;
  try { agentId = decodeURIComponent(decoded.slice(0, i)); } catch (e) { agentId = decoded.slice(0, i); }
  if (!agentId) return null;
  return { agentId, token: decoded.slice(i + 1) };
}

module.exports = { mintAgentToken, mintProxyUserinfo, verifyAgentToken, parseProxyAuth, UNSIGNED };
