// MITM bridge — the TLS termination engine. Given the client socket from a CONNECT and the target
// host, KEYRING:
//   1. presents a minted leaf cert and terminates the client's TLS (KEYRING is the TLS server),
//   2. parses each decrypted HTTP/1.1 request with an in-process http.Server,
//   3. asks a decision hook what to do (allow / block),
//   4. on allow, re-originates the request to the real upstream over a fresh TLS connection
//      (advertising only http/1.1) and streams the response back; on block, returns a 403.
// It owns ONLY socket/TLS/relay plumbing — never policy. The decision hook returns
// { action: 'allow'|'block', reason?, onComplete?(meta) }.
const tls = require('tls');
const http = require('http');
const https = require('https');
const fs = require('fs');
const ca = require('./ca');

const BODY_CAP = parseInt(process.env.KEYRING_BODY_CAP || String(1024 * 1024), 10);

// Optional extra CA(s) to trust for upstream connections (e.g. a corporate root). Appended to the
// system roots, never replacing them. Also used by the test harness to trust a CA-signed upstream.
function upstreamCa() {
  if (!process.env.KEYRING_EXTRA_CA) return undefined;
  try { return [...tls.rootCertificates, fs.readFileSync(process.env.KEYRING_EXTRA_CA, 'utf8')]; }
  catch (e) { return undefined; }
}

function bridge(clientSocket, head, host, port, onRequest) {
  // We were handed the raw socket post-CONNECT; the caller already sent (or will send) the
  // "200 Connection Established" line. Terminate TLS as the server.
  // Use SNICallback so we mint the leaf for the name the *client* presents (e.g., 'localhost')
  // rather than for the upstream IP — the two differ in test and in real proxying to IPs.
  if (head && head.length) clientSocket.unshift(head);

  function makeTlsSocket(serverName) {
    let leaf;
    try { leaf = ca.mintLeaf(serverName); }
    catch (e) { try { clientSocket.destroy(); } catch (_) {} return null; }
    const ctx = tls.createSecureContext({ key: leaf.key, cert: leaf.cert });
    return ctx;
  }

  const defaultCtx = makeTlsSocket(host);
  if (!defaultCtx) return;

  const tlsClient = new tls.TLSSocket(clientSocket, {
    isServer: true,
    secureContext: defaultCtx,
    SNICallback: (serverName, cb) => {
      try {
        const ctx = makeTlsSocket(serverName);
        cb(ctx ? null : new Error('SNI mint failed'), ctx || undefined);
      } catch (e) { cb(e); }
    }
  });
  tlsClient.on('error', () => { try { clientSocket.destroy(); } catch (e) {} });

  const parser = http.createServer();
  parser.on('request', (req, res) => {
    const chunks = []; let size = 0; let truncated = false;
    req.on('data', c => { size += c.length; if (size <= BODY_CAP) chunks.push(c); else truncated = true; });
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      if (truncated) {
        res.writeHead(413, { 'content-type': 'text/plain' });
        res.end('KEYRING: request body exceeds inspection limit (' + BODY_CAP + ' bytes)\n');
        return;
      }
      let verdict;
      try { verdict = await onRequest({ method: req.method, path: req.url, headers: req.headers, body, truncated }); }
      catch (e) { verdict = { action: 'block', reason: 'decision_error' }; }

      if (!verdict || verdict.action !== 'allow') {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('KEYRING blocked this request: ' + ((verdict && verdict.reason) || 'not approved') + '\n');
        return;
      }

      const headers = { ...req.headers };
      const extraCa = upstreamCa();
      const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
      const upstreamOpts = {
        host, port, method: req.method, path: req.url, headers,
        ALPNProtocols: ['http/1.1'], ca: extraCa
      };
      // TLS SNI must be a hostname, not an IP. Only set servername for DNS hosts.
      if (!isIp) upstreamOpts.servername = host;
      const upstreamReq = https.request(upstreamOpts, upstreamRes => {
        upstreamRes.on('error', () => { try { res.destroy(); } catch (e) {} });
        res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
        upstreamRes.pipe(res);
        if (typeof verdict.onComplete === 'function') {
          let bytes = 0;
          upstreamRes.on('data', c => bytes += c.length);
          upstreamRes.on('end', () => { try { verdict.onComplete({ status: upstreamRes.statusCode, size: bytes }); } catch (e) {} });
        }
      });
      upstreamReq.on('error', () => {
        if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('KEYRING upstream error\n'); }
      });
      if (body.length) upstreamReq.write(body);
      upstreamReq.end();
    });
  });

  parser.emit('connection', tlsClient);
}

module.exports = { bridge, BODY_CAP };
