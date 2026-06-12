// Transparent-redirect pure core: SNI extraction from a raw ClientHello. The listener feeds
// this untrusted bytes off a redirected socket, so the bar is: correct host on a real hello,
// null (never a throw, never garbage-as-hostname) on anything malformed or hostile.
const redirect = require('../src/redirect');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

console.log('redirect.test.js');

// Build a minimal but spec-shaped TLS 1.2 ClientHello carrying one SNI host_name.
function clientHello(host, { mangle } = {}) {
  const name = Buffer.from(host, 'utf8');
  const sniEntry = Buffer.concat([Buffer.from([0x00]), u16(name.length), name]); // name_type host_name + name
  const sniList = Buffer.concat([u16(sniEntry.length), sniEntry]);               // server_name_list
  const sniExtBody = sniList;
  const sniExt = Buffer.concat([u16(0x0000), u16(sniExtBody.length), sniExtBody]); // ext type 0 + body
  const extensions = sniExt;
  const body = Buffer.concat([
    u16(0x0303),                 // client_version TLS 1.2
    Buffer.alloc(32, 7),         // random
    Buffer.from([0x00]),         // session_id length 0
    u16(2), Buffer.from([0x00, 0x2f]), // cipher_suites: one suite
    Buffer.from([0x01, 0x00]),   // compression_methods: length 1, null
    u16(extensions.length), extensions
  ]);
  const hs = Buffer.concat([Buffer.from([0x01]), u24(body.length), body]); // handshake: ClientHello
  let rec = Buffer.concat([Buffer.from([0x16]), u16(0x0303), u16(hs.length), hs]); // record: handshake
  if (mangle === 'recordLenShort') rec.writeUInt16BE(rec.length - 5 - 10, 3); // claim fewer bytes than present
  if (mangle === 'truncate') rec = rec.subarray(0, rec.length - name.length - 5); // cut into the name
  return rec;
}
function u16(n) { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; }
function u24(n) { const b = Buffer.alloc(3); b.writeUInt8((n >> 16) & 0xff, 0); b.writeUInt16BE(n & 0xffff, 1); return b; }

// happy path
ok('extracts the SNI host from a well-formed ClientHello', redirect.parseClientHelloSNI(clientHello('api.example.com')) === 'api.example.com');
ok('lowercases the SNI host', redirect.parseClientHelloSNI(clientHello('API.Example.COM')) === 'api.example.com');
ok('handles a long realistic hostname', redirect.parseClientHelloSNI(clientHello('objects.githubusercontent.com')) === 'objects.githubusercontent.com');

// recognizer
ok('recognizes a ClientHello opening', redirect.looksLikeTLSClientHello(clientHello('a.b')) === true);
ok('does not mistake random bytes for a ClientHello', redirect.looksLikeTLSClientHello(Buffer.from([0x47, 0x45, 0x54, 0x20, 0x2f])) === false); // "GET /"

// hostile / malformed input must yield null, never throw, never a junk hostname
ok('returns null on an empty buffer', redirect.parseClientHelloSNI(Buffer.alloc(0)) === null);
ok('returns null on a non-handshake record', redirect.parseClientHelloSNI(Buffer.concat([Buffer.from([0x17]), Buffer.alloc(60)])) === null);
ok('returns null on a truncated hello (name cut off)', redirect.parseClientHelloSNI(clientHello('api.example.com', { mangle: 'truncate' })) === null);
ok('survives a lying record length without throwing', (() => { try { redirect.parseClientHelloSNI(clientHello('api.example.com', { mangle: 'recordLenShort' })); return true; } catch (e) { return false; } })());
ok('returns null when SNI is an IP-like / dotless garbage', redirect.parseClientHelloSNI(clientHello('localhost')) === null); // no dot ⇒ not a routable name we'd guard
ok('rejects a hostname with illegal characters', redirect.parseClientHelloSNI(clientHello('bad_host!.com')) === null);
ok('does not throw on a buffer of random bytes', (() => { try { return redirect.parseClientHelloSNI(Buffer.from([0x16, 0x03, 0x03, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00])) === null; } catch (e) { return false; } })());

// a ClientHello with NO server_name extension (e.g. connection by IP) ⇒ null, the no_sni case
function clientHelloNoSNI() {
  const body = Buffer.concat([u16(0x0303), Buffer.alloc(32, 7), Buffer.from([0x00]), u16(2), Buffer.from([0x00, 0x2f]), Buffer.from([0x01, 0x00]), u16(0)]);
  const hs = Buffer.concat([Buffer.from([0x01]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16]), u16(0x0303), u16(hs.length), hs]);
}
ok('returns null on a ClientHello with no SNI extension', redirect.parseClientHelloSNI(clientHelloNoSNI()) === null);

// --- pf state parsing: address format is ground truth from a live macOS `pfctl -s state` ---
// IPv4 ip:port and IPv6 ip[port], both confirmed against the real sample.
ok('parses an IPv4 pf address', (() => { const a = redirect.parsePfAddr('172.16.0.2:54172'); return a && a.ip === '172.16.0.2' && a.port === 54172 && a.family === 4; })());
ok('parses an IPv6 pf address with bracketed port', (() => { const a = redirect.parsePfAddr('2606:4700:110:8c1c:2167:80e3:bed0:87d1[54138]'); return a && a.ip === '2606:4700:110:8c1c:2167:80e3:bed0:87d1' && a.port === 54138 && a.family === 6; })());
ok('rejects a non-address token', redirect.parsePfAddr('ESTABLISHED:ESTABLISHED') === null);

// Real lines from the live sample (no rdr active): src -> dst, v4 and v6 interleaved.
const LIVE_SAMPLE = [
  'ALL udp 10.5.0.2:65113 -> 162.159.199.2:443       MULTIPLE:MULTIPLE',
  'ALL tcp 2606:4700:110:8c1c:2167:80e3:bed0:87d1[54138] -> 2606:4700:4407::ac40:92d7[443]       ESTABLISHED:ESTABLISHED',
  'ALL tcp 172.16.0.2:54172 -> 104.18.19.125:443       ESTABLISHED:ESTABLISHED',
  'ALL tcp 172.16.0.2:54205 -> 172.66.0.227:443       FIN_WAIT_2:FIN_WAIT_2'
].join('\n');
const live = redirect.parsePfStates(LIVE_SAMPLE);
ok('skips UDP states (no SNI to read there)', live.every(r => r.dst.port !== 65113) && live.length === 3);
ok('reads the original dst of a v4 flow by source port', redirect.originalDstFor(LIVE_SAMPLE, '172.16.0.2', 54172) && redirect.originalDstFor(LIVE_SAMPLE, '172.16.0.2', 54172).ip === '104.18.19.125');
ok('reads the original dst of a v6 flow by source port', (() => { const d = redirect.originalDstFor(LIVE_SAMPLE, '2606:4700:110:8c1c:2167:80e3:bed0:87d1', 54138); return d && d.ip === '2606:4700:4407::ac40:92d7'; })());
ok('returns null when no state matches the source', redirect.originalDstFor(LIVE_SAMPLE, '10.0.0.99', 12345) === null);

// rdr (parenthetical) shape — from pf docs, parser must recover the pre-translation dst.
const RDR_SAMPLE = 'ALL tcp 127.0.0.1:8080 (104.18.19.125:443) <- 172.16.0.2:54172       ESTABLISHED:ESTABLISHED';
ok('recovers the pre-rdr original destination from the parenthetical', (() => { const d = redirect.originalDstFor(RDR_SAMPLE, '172.16.0.2', 54172); return d && d.ip === '104.18.19.125' && d.port === 443; })());
ok('flags a redirected row as translated', redirect.parsePfStates(RDR_SAMPLE)[0].redirected === true);

console.log(`\nredirect: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
