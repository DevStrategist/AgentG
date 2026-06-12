// Transparent-redirect capture (jail v2 / VPN-proof tier) — the pure, testable core.
//
// When pf `rdr` redirects outbound 443 to KEYRING's transparent listener, KEYRING is handed a
// raw socket, not a CONNECT: there is no Host line, no proxy headers, no agent identity. The
// only legible evidence is the SNI hostname inside the TLS ClientHello and the original
// destination recovered from pf's NAT state. This module owns the byte-level parsing of both —
// no sockets, no pf calls, no policy — so it can be unit-tested without root or a Mac.
//
// Why this tier exists: a full-tunnel VPN owns the default route, so the system-proxy capture
// tier (macOS proxy settings) never applies to apps. pf redirect happens in the kernel before
// packets enter the tunnel, so it is the one capture tier a VPN cannot bypass.

// --- SNI from a TLS ClientHello (RFC 6066 server_name) ---------------------------------------
// Returns the lowercased host_name, or null if absent/malformed/not a ClientHello. Never throws:
// a redirected client is untrusted input, and a parser that throws on a crafted hello is a DoS.
// We read offsets defensively and bail to null the instant anything runs past the buffer.
function parseClientHelloSNI(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 43) return null;
  // TLS record header: type(1)=22 handshake, version(2), length(2)
  if (buf[0] !== 0x16) return null;
  const recLen = buf.readUInt16BE(3);
  // We only parse what's inside this record; a ClientHello can span records but in practice
  // arrives in one. If the record claims more than we hold, parse what we have and bail safely.
  const end = Math.min(buf.length, 5 + recLen);
  let p = 5;
  if (p + 4 > end) return null;
  // Handshake header: msg_type(1)=1 ClientHello, length(3)
  if (buf[p] !== 0x01) return null;
  p += 4;
  // client_version(2) + random(32)
  p += 2 + 32;
  if (p > end) return null;
  // session_id: length(1) + bytes
  if (p + 1 > end) return null;
  p += 1 + buf[p];
  if (p > end) return null;
  // cipher_suites: length(2) + bytes
  if (p + 2 > end) return null;
  p += 2 + buf.readUInt16BE(p);
  if (p > end) return null;
  // compression_methods: length(1) + bytes
  if (p + 1 > end) return null;
  p += 1 + buf[p];
  if (p > end) return null;
  // extensions: length(2) + extensions
  if (p + 2 > end) return null;
  let extEnd = p + 2 + buf.readUInt16BE(p);
  p += 2;
  extEnd = Math.min(extEnd, end);
  while (p + 4 <= extEnd) {
    const type = buf.readUInt16BE(p);
    const len = buf.readUInt16BE(p + 2);
    const body = p + 4;
    if (body + len > extEnd) return null;
    if (type === 0x0000) { // server_name
      // server_name_list: length(2), then entries of name_type(1) + name_len(2) + name
      let q = body;
      if (q + 2 > body + len) return null;
      const listEnd = Math.min(q + 2 + buf.readUInt16BE(q), body + len);
      q += 2;
      while (q + 3 <= listEnd) {
        const nameType = buf[q];
        const nameLen = buf.readUInt16BE(q + 1);
        const nameStart = q + 3;
        if (nameStart + nameLen > listEnd) return null;
        if (nameType === 0x00) { // host_name
          const host = buf.toString('utf8', nameStart, nameStart + nameLen).trim().toLowerCase();
          // SNI host_name is a DNS name; reject anything that isn't plausibly one rather than
          // letting binary/garbage become a "hostname" we'd then write into a guard.
          return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host) && host.includes('.') ? host : null;
        }
        q = nameStart + nameLen;
      }
      return null; // server_name ext present but no host_name entry
    }
    p = body + len;
  }
  return null; // no SNI — caller decides (no_sni_refused for TLS, or it isn't TLS at all)
}

// Is this the very start of a TLS handshake record? Cheap gate before the fuller parse, and the
// signal the listener uses to tell "TLS we can read the SNI of" from "something else on 443".
function looksLikeTLSClientHello(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 6 && buf[0] === 0x16 && buf[5] === 0x01;
}

// --- original destination from pf state (zero-dep alternative to the DIOCNATLOOK ioctl) -------
// pf rewrites a redirected connection's destination; to govern by the *real* host we recover the
// pre-rdr destination from `pfctl -s state`. Address format is confirmed against a live macOS
// sample: IPv4 is `ip:port`, IPv6 is `ip[port]` (brackets around the port). Two state shapes:
//   no rdr : ALL tcp 172.16.0.2:54172 -> 104.18.19.125:443        ESTABLISHED:ESTABLISHED
//   rdr    : ALL tcp <gwy> (104.18.19.125:443) <- 172.16.0.2:54172 ESTABLISHED:ESTABLISHED
// The parenthetical is the original destination pf is translating — that is the host the client
// meant. NOTE: the rdr (parenthetical) shape is from pf docs, not yet seen live (no rdr rule was
// active in the sample); the listener must therefore treat a parse miss as "unknown dst → judge
// by SNI alone", never as a guess.
function parsePfAddr(s) {
  const str = String(s || '').trim();
  let m = str.match(/^\[?([0-9a-f:]+)\]?\[(\d+)\]$/i); // IPv6 with [port]
  if (m) return { ip: m[1], port: Number(m[2]), family: 6 };
  m = str.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/);  // IPv4 ip:port
  if (m) return { ip: m[1], port: Number(m[2]), family: 4 };
  return null;
}
function parsePfStates(text) {
  const out = [];
  for (const line of String(text || '').split('\n')) {
    const t = line.trim();
    if (!/^(ALL|\S+)\s+tcp\s/.test(t)) continue; // tcp states only — UDP/QUIC has no SNI to read
    const paren = t.match(/\(([^)]+)\)/);
    const original = paren ? parsePfAddr(paren[1]) : null;
    // tokens minus the parenthetical: ... <addrA> (-> | <- | <->) <addrB> <state:state>
    const bare = t.replace(/\([^)]*\)\s*/, '');
    const m = bare.match(/\s(\S+)\s+(->|<-|<->)\s+(\S+)\s+\S+:\S+\s*$/);
    if (!m) continue;
    const left = parsePfAddr(m[1]), arrow = m[2], right = parsePfAddr(m[3]);
    if (!left || !right) continue;
    // Normalize to {src, dst, original}. For `<-` the external (src) is on the right; for `->`
    // the source is on the left. The original-dst parenthetical, when present, overrides dst.
    const src = arrow === '<-' ? right : left;
    const dst = arrow === '<-' ? left : right;
    out.push({ src, dst: original || dst, redirected: !!original });
  }
  return out;
}
// Given the client's source ip:port, return the original destination of its redirected flow, or
// null when pf has no matching state (flow already closed, or not captured) — never a guess.
function originalDstFor(stateText, srcIp, srcPort) {
  const port = Number(srcPort);
  const rows = parsePfStates(stateText).filter(r => r.src && r.src.ip === srcIp && r.src.port === port);
  // Prefer a row that actually carries a translation; fall back to the plain dst.
  const hit = rows.find(r => r.redirected) || rows[0];
  return hit ? hit.dst : null;
}

module.exports = { parseClientHelloSNI, looksLikeTLSClientHello, parsePfAddr, parsePfStates, originalDstFor };
