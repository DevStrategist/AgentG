// KEYRING egress proxy — the enforcement point.
//
// An agent's web traffic is pointed here (HTTPS_PROXY). For each connection KEYRING asks one
// question: which guard's host patterns cover this destination?
//
//   no guard      -> the policy profile's unknown-destination posture decides:
//                      log (permissive)  -> pass + audit
//                      hold              -> ask a human; granting creates a guard
//                      block (strict)    -> refuse
//   guarded:
//     Allow       -> pass
//     Ask Human   -> hold and ask a human (Slack / dashboard)
//     Ask Valiron -> check the agent's trust:
//                      trusted        -> pass
//                      untrusted      -> refuse
//                      risky/unknown  -> hold and ask a human (Slack / dashboard)
//     Deny        -> refuse
//
// It never decrypts TLS — it sees only host:port from the CONNECT line.
const runtimeEnv = require('./env');
const { loadProxyEnvFile } = require('./proxy-env');
if (process.env.KEYRING_ENV_FILE) loadProxyEnvFile();
runtimeEnv.loadDotEnv();
const http = require('http');
const net = require('net');
const core = require('./core');
const ap = require('./approver');
const slack = require('./slack');
const trust = require('./trust');
const mitm = require('./mitm');
const extract = require('./extract');
const payloadPolicy = require('./payload-policy');
const policyMod = require('./policy');
const identity = require('./identity');

const TASK = process.env.KEYRING_TASK || 'default';
const TIMEOUT = parseInt(process.env.KEYRING_APPROVAL_TIMEOUT || '300000', 10);
const AUTO = process.env.KEYRING_AUTO_APPROVE === '1';
const PORT = parseInt(process.env.KEYRING_PROXY_PORT || '8080', 10);

// --- system-proxy capture (step 2): who is on the other end of this loopback socket? ---
// When macOS proxy settings route the whole machine here, an unbound CONNECT is most likely
// an app, not an agent — but "most likely" is not attribution. We resolve the client's source
// port to a pid via lsof and classify: jail-descended ⇒ agent pipeline (an agent must not be
// able to dodge its gates by stripping identity), anything else ⇒ machine flow (governed by
// machine mode — see governMachineFlow). Lookup failure or a slow scan falls back to the
// agent pipeline: fail closed, never guess, never hang the connection on attribution.
const { execFile } = require('child_process');
const mw = require('./machine-watch');
const _att = { ts: 0, byPort: new Map(), pending: null, warnedMiss: false };
const EXEC_OPTS = { maxBuffer: 8 * 1024 * 1024, timeout: 2000, killSignal: 'SIGKILL' };
function refreshAttribution() {
  if (_att.pending) return _att.pending;
  _att.pending = new Promise(resolve => {
    // enrich [{srcPort, pid, command}] with names + jail lineage, then publish the cache
    const finish = (clients) => {
      execFile('ps', ['-axo', 'pid=,ppid=,comm='], EXEC_OPTS, (e2, psOut) => {
        execFile('ps', ['-axo', 'pid=,command='], EXEC_OPTS, (e3, cmdOut) => {
          try {
            const psMap = mw.parsePs(psOut || '');
            const jailish = mw.keyringPidSet(psMap, mw.parseCmdline(cmdOut || ''), process.pid);
            const byPort = new Map();
            for (const c of clients) {
              // A pid the process table can't confirm must not gate anything: jail lineage
              // would be unverifiable, and a mis-parsed pid (netstat layouts drift) would
              // dress an agent up as an app. Unconfirmed ⇒ attribution miss ⇒ agent
              // pipeline, fail closed.
              const entry = psMap.get(c.pid);
              if (!entry) continue;
              byPort.set(c.srcPort, {
                pid: c.pid,
                jail: jailish.has(c.pid),
                processName: mw.basename(entry.comm || c.command || '') || null,
                executablePath: entry.comm || null,
                parentChain: mw.parentChain(c.pid, psMap)
              });
            }
            _att.byPort = byPort; _att.ts = Date.now();
          } catch (e) { /* attribution is best-effort; misses fall back to the agent path */ }
          _att.pending = null; resolve();
        });
      });
    };
    const viaLsof = () => execFile('lsof', ['-nP', `-iTCP:${PORT}`, '-sTCP:ESTABLISHED', '-Fpcn'], EXEC_OPTS, (e1, lsofOut) => {
      const clients = [];
      let pid = null, command = null;
      for (const line of String(lsofOut || '').split('\n')) {
        if (!line) continue;
        const tag = line[0], rest = line.slice(1);
        if (tag === 'p') { pid = Number(rest); command = null; }
        else if (tag === 'c') { command = rest; }
        else if (tag === 'n' && rest.includes('->')) {
          // client sockets are the records whose *destination* is our port
          const [src, dst] = rest.split('->').map(x => mw.parseAddr(x));
          if (!src || !dst || dst.port !== PORT) continue;
          clients.push({ srcPort: src.port, pid, command });
        }
      }
      finish(clients);
    });
    // netstat first on macOS: kernel tables + owning pid in milliseconds, no per-process fd
    // walk — exactly the scan lsof was observed to wedge on. lsof stays as the fallback truth.
    if (process.platform === 'darwin') {
      execFile('netstat', ['-anv', '-p', 'tcp'], EXEC_OPTS, (e0, nsOut) => {
        const rows = mw.parseNetstat(nsOut || '')
          .filter(r => r.state === 'ESTABLISHED' && r.local && r.foreign && r.foreign.port === PORT);
        if (rows.length) return finish(rows.map(r => ({ srcPort: r.local.port, pid: r.pid, command: r.processName || null })));
        viaLsof();
      });
    } else viaLsof();
  });
  return _att.pending;
}
async function clientAttribution(clientSocket) {
  // Test-harness seam (same posture as KEYRING_TRUST_CLI_HEADER): lets the suite drive the
  // machine path from an in-process client that lsof would attribute to KEYRING itself.
  if (process.env.KEYRING_TEST_MACHINE_ATT) {
    try { return JSON.parse(process.env.KEYRING_TEST_MACHINE_ATT); } catch (e) { return null; }
  }
  const srcPort = clientSocket.remotePort;
  if (!srcPort) return null;
  if (Date.now() - _att.ts > 750) {
    // Attribution must never stall the data path: if the scan outlives this budget, this
    // connection is judged by the agent pipeline (fail closed) and the scan warms the cache.
    await Promise.race([refreshAttribution(), new Promise(r => setTimeout(r, 1000))]);
  }
  const hit = _att.byPort.get(srcPort) || null;
  if (!hit && !_att.warnedMiss) {
    _att.warnedMiss = true; // once is signal, every time is noise
    process.stderr.write('[KEYRING] attribution miss: a system-proxy connection could not be matched to a process (scan slow or process gone) — it was judged by the agent pipeline, fail closed. Said once.\n');
  }
  return hit;
}

function dashboardUrl() {
  return core.getRuntimeConfig().dashboardUrl || process.env.KEYRING_DASHBOARD_URL || undefined;
}
// Which guard governs this host? Host-first: a stored rule whose patterns cover the host wins
// (most-specific pattern across rules), else the preset catalog (which auto-instantiates its
// rule downstream). The x-keyring-cli header is attribution metadata only — an agent must never
// pick its own gate. KEYRING_TRUST_CLI_HEADER=1 restores the old override for test harnesses
// that drive loopback targets through named gates.
function inferCli(host, headers = {}) {
  if (process.env.KEYRING_TRUST_CLI_HEADER === '1' && headers['x-keyring-cli']) return headers['x-keyring-cli'];
  const rule = core.ruleForHost(host);
  if (rule) return rule.cli;
  return core.cliForHost(host);
}
// Which agent is this traffic? Per-connection proxy credentials first (minted by `keyring run
// --agent`, forwarded by the client as Proxy-Authorization — survives the jail, distinguishes
// concurrent agents), then per-request headers, then the proxy's env, then the task binding.
function inferAgent(headers = {}, task) {
  const auth = identity.parseProxyAuth(headers['proxy-authorization']);
  if (auth) {
    if (identity.verifyAgentToken(auth.agentId, auth.token, process.env.KEYRING_SIGNING_SECRET)) return auth.agentId;
    process.stderr.write(`[KEYRING] ignored unverified agent identity claim "${auth.agentId}" (bad token)\n`);
  }
  return headers['x-keyring-agent'] || headers['x-agent-id'] || process.env.KEYRING_AGENT_ID || (task && task.agentId) || undefined;
}
// Did THIS connection prove an identity? Task/env bindings are process-level defaults —
// with the whole machine routed here they would dress Safari up as the task's agent.
// Only per-connection signals (verified proxy-auth token, explicit headers) count.
function connectionClaimsIdentity(headers = {}) {
  const auth = identity.parseProxyAuth(headers['proxy-authorization']);
  if (auth && identity.verifyAgentToken(auth.agentId, auth.token, process.env.KEYRING_SIGNING_SECRET)) return true;
  return !!(headers['x-keyring-agent'] || headers['x-agent-id'] || headers['x-keyring-cli']);
}
function refuse(sock, code, reason) {
  try { sock.write(`HTTP/1.1 ${code} ${reason}\r\n\r\n`); } catch (e) {}
  sock.destroy();
}
function tunnel(clientSocket, head, host, port) {
  const upstream = net.connect(port, host, () => {
    clearTimeout(connectDeadline);
    clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-agent: keyring\r\n\r\n');
    if (head && head.length) upstream.write(head);
    upstream.pipe(clientSocket);
    clientSocket.pipe(upstream);
  });
  // A dead destination must fail loudly, not hang the client until its own timeout: answer
  // 504 if the upstream TCP connect doesn't complete. Established tunnels are never timed out.
  const connectDeadline = setTimeout(() => { upstream.destroy(); refuse(clientSocket, 504, 'Upstream Connect Timeout'); }, 15000);
  upstream.on('error', () => { clearTimeout(connectDeadline); refuse(clientSocket, 502, 'Upstream Error'); });
  clientSocket.on('error', () => { clearTimeout(connectDeadline); upstream.destroy(); });
}
async function waitForApprovalOrPolicy(id, timeoutMs, cli) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const approval = ap.getApproval(id);
    if (approval && approval.status !== 'pending') return approval;
    const rule = cli ? core.getAccessRule(cli) : null;
    if (rule && rule.proxy === 'allowed' && core.proxyGrantActive(rule)) {
      const approver = (rule.proxyGrant && rule.proxyGrant.grantedBy) || rule.lastChangedBy || 'policy';
      return ap.resolve(id, 'approved', approver) || { status: 'approved', approver };
    }
    if (rule && rule.proxy === 'denied') {
      const approver = rule.lastChangedBy || 'policy';
      return ap.resolve(id, 'denied', approver) || { status: 'denied', approver };
    }
    await new Promise(r => setTimeout(r, 400));
  }
  return { status: 'timeout' };
}

// Step 2's second half: capture without governance is just surveillance. Machine flows are
// judged by the machine mode — `learning`/`observing` stay observe-only by contract; under
// `governing`, the guards you set apply to cooperative apps too. Scope is per-host (the
// provable fact — process names are hints), exactly the ceiling the scope docs set for
// cooperative capture: a guarded host gates (Deny refuses, Allow passes while its grant is
// live, Ask holds for you); unguarded hosts pass and stay observed. Machine governance
// enforces the guards you created — it never invents new ones, and the agent posture for
// unknown destinations deliberately does not apply to your browser.
async function governMachineFlow(clientSocket, head, host, port, flow, mach) {
  const observeOnly = mach.mode !== 'governing' || !!mach.suspended;
  const rule = core.ruleForHost(host);
  if (observeOnly || !rule) return tunnel(clientSocket, head, host, port);
  const cli = rule.cli;
  let accessRule = core.getAccessRule(cli) || core.ensureAccessRule(cli);
  const meta = { provenance: flow.provenance || 'app', processName: flow.processName || undefined, sourceId: flow.sourceId || undefined };

  if (accessRule.proxy === 'allowed') {
    if (core.proxyGrantActive(accessRule)) {
      core.addAudit({ host, cli, decision: 'allowed', reason: 'cli_allowed', approver: 'policy', ...meta });
      return tunnel(clientSocket, head, host, port);
    }
    const revertTo = (accessRule.proxyGrant && accessRule.proxyGrant.revertTo) || 'requires_approval';
    core.setAccessRule(cli, { proxy: revertTo, by: 'system', source: 'proxy_grant_expired' });
    accessRule = core.getAccessRule(cli); // judged by the restored gate, like the agent path
  }
  if (accessRule.proxy === 'denied') {
    core.addAudit({ host, cli, decision: 'denied', reason: 'access_disabled', ...meta });
    return refuse(clientSocket, 403, `Access Disabled (${cli})`);
  }

  // Ask Human / Ask Valiron both ask you: Valiron never rates apps (trust is null by
  // contract), so there is no auto-pass tier for machine traffic — a hold is the only
  // honest reading of "ask" when the requester is Safari rather than a rated agent.
  const ctx = {
    cli, host, invoker: process.env.SUDO_USER || process.env.USER || undefined,
    dashboardUrl: dashboardUrl(), approvalMode: 'machine',
    processName: flow.processName || undefined
  };
  const pending = ap.findApproval(TASK, host) ||
    ap.createPending(TASK, host, { cli, provenance: meta.provenance, processName: flow.processName || undefined, sourceId: flow.sourceId || undefined, expiresAt: Date.now() + TIMEOUT });
  slack.notify(pending, ctx).then(r => { if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts); }).catch(() => {});
  process.stderr.write(`\n[KEYRING] approval needed (machine): ${pending.id}  app=${flow.processName || '?'} cli=${cli} host=${host}\n          approve:  keyring approve --id ${pending.id}\n`);
  if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
  const result = await waitForApprovalOrPolicy(pending.id, TIMEOUT, cli);
  if (slack.isEnabled()) {
    const full = ap.getApproval(pending.id), tgt = full && full.slack;
    if (tgt && tgt.channel && tgt.ts) slack.update(tgt, pending, result.status === 'approved' ? 'approved' : 'denied', result.approver || 'unknown', ctx).catch(() => {});
  }
  if (result.status !== 'approved') {
    core.addAudit({ host, cli, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'approval_denied', approver: result.approver, ...meta });
    return refuse(clientSocket, 403, 'Not Approved');
  }
  core.addAudit({ host, cli, decision: 'allowed', reason: 'approved', approver: result.approver, ...meta });
  return tunnel(clientSocket, head, host, port);
}

const server = http.createServer((req, res) => {
  // Live observations for the dashboard server: flush pending in-memory deltas and return the
  // full map, so the Traffic/Agents views are fresh within one poll tick instead of one debounce.
  // Loopback-only by construction — the proxy binds 127.0.0.1.
  if (req.method === 'GET' && req.url === '/__keyring/observations') {
    let data;
    try { data = core.getObservations(); } catch (e) { data = { hosts: {}, samples: [] }; }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(data));
  }
  // Plain-HTTP (port 80) egress: HTTP_PROXY clients send absolute-URI requests here. These used
  // to die at a 405 — invisible. Now they're observed and governed like everything else, with a
  // conservative gate: only an explicit allow (active grant) or the log posture forwards;
  // everything else refuses loudly and lands in Decisions. Approval holds stay TLS-only.
  if (/^http:\/\//i.test(req.url || '')) {
    let target;
    try { target = new URL(req.url); } catch (e) { res.writeHead(400); return res.end('bad request\n'); }
    const host = target.hostname, port = parseInt(target.port || '80', 10);
    const task = core.getTask(TASK);
    const agentId = inferAgent(req.headers, task);
    const cli = inferCli(host, req.headers);
    core.recordObservation({ host, port, agentId, taskId: TASK, cli: cli || null });
    const rule = cli ? (core.getAccessRule(cli) || core.ensureAccessRule(cli)) : null;
    const posture = policyMod.loadPolicy().unknownHost || 'log';
    const allowed = rule ? (rule.proxy === 'allowed' && core.proxyGrantActive(rule)) : (posture === 'log');
    const meta = { agentId: agentId || undefined, httpMethod: req.method, path: target.pathname };
    if (!allowed) {
      core.addAudit({ taskId: TASK, host, cli: cli || undefined, decision: 'denied', reason: 'plain_http_refused', ...meta });
      res.writeHead(403, { 'content-type': 'text/plain' });
      return res.end(`KEYRING: plain-HTTP egress to ${host} is governed. Use HTTPS, or set its guard to Allow.\n`);
    }
    core.addAudit({ taskId: TASK, host, cli: cli || undefined, decision: 'allowed', reason: rule ? 'cli_allowed' : 'unknown_host_logged', approver: 'policy', ...meta });
    const headers = { ...req.headers, host: target.host };
    delete headers['proxy-authorization']; delete headers['proxy-connection'];
    const up = http.request({ host, port, method: req.method, path: target.pathname + target.search, headers }, r2 => {
      res.writeHead(r2.statusCode, r2.headers); r2.pipe(res);
    });
    up.on('error', () => { try { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('upstream error\n'); } catch (e) {} });
    req.pipe(up);
    return;
  }
  res.writeHead(405, { 'content-type': 'text/plain' });
  res.end('KEYRING is a CONNECT proxy. Point your agent at it: HTTPS_PROXY=http://host:' + PORT + '\n');
});

server.on('connect', async (req, clientSocket, head) => {
  const [host, portStr] = req.url.split(':');
  const port = parseInt(portStr || '443', 10);
  const cli = inferCli(host, req.headers);
  const task = core.getTask(TASK);
  const agentId = inferAgent(req.headers, task);

  // System-proxy capture: with macOS proxy settings pointed here, a CONNECT that proves no
  // per-connection identity and comes from a non-jail process is machine traffic — captured
  // with its real hostname and judged by the machine mode (observe-only modes pass; governing
  // applies the guards — see governMachineFlow). Jail-descended or unattributable clients
  // fall through to the agent pipeline below: stripping identity must not buy a pass. Note:
  // task/env agent bindings deliberately do NOT count as identity here — they are
  // process-level defaults that would otherwise dress the whole machine's browsing up as the
  // task's agent.
  if (!connectionClaimsIdentity(req.headers)) {
    const mach = core.getMachineState();
    if (mach.mode !== 'off' && mach.systemProxy && mach.systemProxy.on) {
      const att = await clientAttribution(clientSocket).catch(() => null);
      if (att && !att.jail) {
        const flowMeta = { host, port, processName: att.processName, executablePath: att.executablePath, parentChain: att.parentChain, attributionMethod: 'system-proxy' };
        // queued, not written: a per-connection store write from here froze the proxy's own
        // event loop in lock waits at machine volume (and starved everyone else's writes)
        let flow = null;
        try { flow = core.queueMachineFlow(flowMeta); } catch (e) {}
        clientSocket.once('close', () => { try { core.queueMachineFlow({ ...flowMeta, connects: 0, bytesUp: clientSocket.bytesRead, bytesDown: clientSocket.bytesWritten }); } catch (e) {} });
        return governMachineFlow(clientSocket, head, host, port,
          { ...flowMeta, provenance: flow && flow.provenance, sourceId: flow ? flow.srcId : undefined }, mach);
      }
    }
  }

  // Egress map: every CONNECT — guarded or not — is observed as host-level connection metadata
  // (destination, agent, task, bytes). Observation never changes what happens to the traffic.
  core.recordObservation({ host, port, agentId, taskId: TASK, cli: cli || null });
  clientSocket.once('close', () => core.recordObservation({ host, connects: 0, bytesUp: clientSocket.bytesRead, bytesDown: clientSocket.bytesWritten }));

  // 1) No guard covers this host -> the active policy profile decides what first contact means:
  //    log (default: pass + audit), hold (ask a human), block (refuse, strict).
  //    Nothing passes silently anymore — "log" still lands in the audit stream.
  if (!cli) {
    const posture = (policyMod.loadPolicy().unknownHost || 'log');
    if (posture === 'log') {
      core.addAudit({ taskId: TASK, host, decision: 'allowed', reason: 'unknown_host_logged', approver: 'policy', agentId });
      return tunnel(clientSocket, head, host, port);
    }
    if (!task || task.status !== 'active') {
      core.addAudit({ taskId: TASK, host, decision: 'denied', reason: 'task_not_active', agentId });
      return refuse(clientSocket, 403, 'Task Not Active');
    }
    if (posture === 'block') {
      core.addAudit({ taskId: TASK, host, decision: 'denied', reason: 'unknown_destination_blocked', agentId });
      core.recordBehavior(agentId, { host, event: 'blocked_unknown_destination' });
      return refuse(clientSocket, 403, 'Unknown Destination');
    }
    // hold — first contact asks a human. Concurrent CONNECTs to the same host share one pending
    // (findApproval); approving with a grant creates a guard, so the next call resolves a rule.
    const recent = core.getAudit(TASK);
    const ctx = {
      host, taskId: TASK, invoker: process.env.SUDO_USER || process.env.USER || undefined,
      recentApproved: recent.filter(e => e.decision === 'allowed').length,
      recentDenied: recent.filter(e => e.decision === 'denied').length,
      dashboardUrl: dashboardUrl(), approvalMode: 'unknown_destination'
    };
    const pending = ap.findApproval(TASK, host) ||
      ap.createPending(TASK, host, { agentId: agentId || undefined, unknown: true, expiresAt: Date.now() + TIMEOUT });
    slack.notify(pending, ctx).then(r => { if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts); }).catch(() => {});
    process.stderr.write(`\n[KEYRING] approval needed (first contact): ${pending.id}  agent=${agentId || '?'} host=${host}\n          approve:  keyring approve --id ${pending.id}\n`);
    if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
    const result = await waitForApprovalOrPolicy(pending.id, TIMEOUT, null);
    if (slack.isEnabled()) {
      const full = ap.getApproval(pending.id), tgt = full && full.slack;
      if (tgt && tgt.channel && tgt.ts) slack.update(tgt, pending, result.status === 'approved' ? 'approved' : 'denied', result.approver || 'unknown', ctx).catch(() => {});
    }
    if (result.status !== 'approved') {
      core.addAudit({ taskId: TASK, host, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'unknown_destination', approver: result.approver, agentId });
      core.recordBehavior(agentId, { host, event: 'human_denied' });
      return refuse(clientSocket, 403, 'Not Approved');
    }
    const t2 = core.getTask(TASK);
    if (!t2 || t2.status !== 'active') {
      core.addAudit({ taskId: TASK, host, decision: 'denied', reason: 'task_not_active', agentId });
      return refuse(clientSocket, 403, 'Task Not Active');
    }
    core.addAudit({ taskId: TASK, host, decision: 'allowed', reason: 'approved', approver: result.approver, agentId });
    core.recordBehavior(agentId, { host, event: 'allowed' });
    return tunnel(clientSocket, head, host, port);
  }

  let accessRule = core.getAccessRule(cli) || core.ensureAccessRule(cli);

  // 2) Kill-switch: the task this proxy enforces must be active.
  if (!task || task.status !== 'active') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'task_not_active', agentId });
    return refuse(clientSocket, 403, 'Task Not Active');
  }

  // 3) Block — refuse outright.
  if (accessRule.proxy === 'denied') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'access_disabled', agentId });
    core.recordBehavior(agentId, { host, cli, event: 'blocked_untrusted' });
    return refuse(clientSocket, 403, `Access Disabled (${cli})`);
  }

  // 4) Allow — pass through only while the proxy grant is active.
  if (accessRule.proxy === 'allowed') {
    if (core.proxyGrantActive(accessRule)) {
      core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'cli_allowed', approver: 'policy', agentId });
      core.recordBehavior(agentId, { host, cli, event: 'allowed' });
      return tunnel(clientSocket, head, host, port);
    }
    const revertTo = (accessRule.proxy === 'allowed' && accessRule.proxyGrant && accessRule.proxyGrant.revertTo) || 'requires_approval';
    core.setAccessRule(cli, { proxy: revertTo, by: 'system', source: 'proxy_grant_expired' });
    accessRule = core.getAccessRule(cli); // the in-flight call is judged by the restored gate, not the stale grant
  }

  // 4b) Approval window — a human recently approved this CLI, so let the short follow-up burst
  // (e.g. an interactive login's poll loop) through without re-prompting. The gate mode is
  // unchanged and reasserts the moment the window expires.
  // Inspected CLIs (strict/lenient) skip this window so every request is still decoded and judged.
  if (accessRule.inspection === 'off' && core.approvalWindowActive(accessRule)) {
    const approver = (accessRule.approvalWindow && accessRule.approvalWindow.by) || 'human';
    core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'approval_window', approver, agentId });
    core.recordBehavior(agentId, { host, cli, event: 'allowed' });
    return tunnel(clientSocket, head, host, port);
  }

  // 4c) Payload inspection — if this CLI is set to inspect, terminate TLS and decide on the
  // decoded action rather than the host alone. The host-level path below runs only for inspection:'off'.
  if (accessRule.inspection === 'strict' || accessRule.inspection === 'lenient') {
    // Write the CONNECT 200 here (not in mitm.bridge): the bridge expects TLS to start immediately on the socket it's handed.
    clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-agent: keyring\r\n\r\n');
    const onRequest = async (parsed) => {
      const descriptor = extract.extract(cli, parsed);
      const decision = accessRule.proxy === 'ask_human'
        ? { action: 'human', reason: 'ask_human_mode', tier: null, risk: null, route: null, score: null }
        : await trust.evaluate(agentId, { chain: process.env.VALIRON_CHAIN });
      const verdict = payloadPolicy.decide(descriptor, { trust: decision, rule: accessRule });
      const meta = {
        agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route, score: decision.score,
        action: descriptor.action, target: descriptor.target, httpMethod: parsed.method, path: parsed.path
      };

      if (verdict.action === 'allow') {
        return { action: 'allow', onComplete: ({ status, size }) => {
          core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: verdict.reason, status, size, ...meta });
          core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
        } };
      }
      if (verdict.action === 'block') {
        core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: verdict.reason, ...meta });
        core.recordBehavior(agentId, { host, cli, event: 'blocked_untrusted', ...meta });
        return { action: 'block', reason: verdict.reason };
      }
      // human -> create/await an approval enriched with the action.
      const recent = core.getAudit(TASK);
      const ctx = {
        cli, host, taskId: TASK, invoker: process.env.SUDO_USER || process.env.USER || undefined,
        recentApproved: recent.filter(e => e.decision === 'allowed').length,
        recentDenied: recent.filter(e => e.decision === 'denied').length,
        dashboardUrl: dashboardUrl(), approvalMode: 'inspect',
        action: descriptor.action, target: descriptor.target, httpMethod: parsed.method, path: parsed.path,
        trust: meta
      };
      // expiresAt lets the dashboard show the deadline; bodyPreview is the evidence behind the decode (capped).
      const preview = parsed.body && parsed.body.length ? parsed.body.toString('utf8').slice(0, 4096) : undefined;
      const pending = ap.createPending(TASK, host, { cli, agentId: agentId || undefined, action: descriptor.action, target: descriptor.target, method: parsed.method, path: parsed.path,
        expiresAt: Date.now() + TIMEOUT, bodyPreview: preview, bodyTruncated: !!(parsed.truncated || (parsed.body && parsed.body.length > 4096)) || undefined });
      slack.notify(pending, ctx).then(r => { if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts); }).catch(() => {});
      process.stderr.write(`\n[KEYRING] approval needed: ${pending.id}  agent=${agentId || '?'} cli=${cli} action=${descriptor.action} ${parsed.method} ${parsed.path}\n          approve:  keyring approve --id ${pending.id}\n`);
      if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
      const result = await waitForApprovalOrPolicy(pending.id, TIMEOUT, cli);
      if (slack.isEnabled()) {
        const full = ap.getApproval(pending.id), tgt = full && full.slack;
        if (tgt && tgt.channel && tgt.ts) slack.update(tgt, pending, result.status === 'approved' ? 'approved' : 'denied', result.approver || 'unknown', ctx).catch(() => {});
      }
      const t2 = core.getTask(TASK);
      if (!t2 || t2.status !== 'active') {
        core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'task_not_active', ...meta });
        return { action: 'block', reason: 'task_not_active' };
      }
      if (result.status === 'approved') {
        const approver = result.approver;
        return { action: 'allow', onComplete: ({ status, size }) => {
          core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'approved', approver, status, size, ...meta });
          core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
        } };
      }
      core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'approval_denied', approver: result.approver, ...meta });
      core.recordBehavior(agentId, { host, cli, event: 'human_denied', ...meta });
      return { action: 'block', reason: 'not_approved' };
    };
    return mitm.bridge(clientSocket, head, host, port, onRequest);
  }

  // 5) Ask Human — skip Valiron and route directly to Slack/dashboard approval.
  const humanOnly = accessRule.proxy === 'ask_human';
  const decision = humanOnly
    ? { action: 'human', reason: 'ask_human_mode', agentId, tier: null, risk: null, route: null, score: null }
    : await trust.evaluate(agentId, { chain: process.env.VALIRON_CHAIN });
  const meta = { agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route, score: decision.score };

  if (!humanOnly && decision.action === 'block') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'agent_untrusted', ...meta });
    core.recordBehavior(agentId, { host, cli, event: 'blocked_untrusted', ...meta });
    return refuse(clientSocket, 403, 'Agent Untrusted');
  }

  if (!humanOnly && decision.action === 'auto') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'trusted_auto_approved', approver: `valiron:${decision.tier || 'trusted'}`, ...meta });
    core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
    return tunnel(clientSocket, head, host, port);
  }

  // human / pending -> hold and ask a human.
  const recent = core.getAudit(TASK);
  const ctx = {
    cli, host, taskId: TASK,
    invoker: process.env.SUDO_USER || process.env.USER || undefined,
    recentApproved: recent.filter(e => e.decision === 'allowed').length,
    recentDenied: recent.filter(e => e.decision === 'denied').length,
    dashboardUrl: dashboardUrl(),
    approvalMode: humanOnly ? 'ask_human' : 'ask_valiron',
    decisionReason: decision.reason,
    trust: meta
  };
  let appr = ap.findApproval(TASK, host);
  if (appr && appr.status === 'denied') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'approval_denied', approver: appr.approver, ...meta });
    return refuse(clientSocket, 403, 'Denied By Human');
  }
  if (!appr || appr.status === 'pending') {
    const pending = appr || ap.createPending(TASK, host, { cli, agentId: agentId || undefined, tier: decision.tier, risk: decision.risk, route: decision.route, expiresAt: Date.now() + TIMEOUT });
    slack.notify(pending, ctx).then(r => {
      if (r && r.ok) ap.attachSlackTarget(pending.id, r.channel, r.ts);
      else if (r && r.error && r.error !== 'slack_disabled') process.stderr.write(`[KEYRING] slack notify failed: ${r.error}\n`);
    }).catch(e => process.stderr.write(`[KEYRING] slack notify threw: ${e.message}\n`));
    process.stderr.write(`\n[KEYRING] approval needed: ${pending.id}  agent=${agentId || '?'} cli=${cli} host=${host}\n          approve:  keyring approve --id ${pending.id}\n`);
    if (AUTO) ap.resolve(pending.id, 'approved', 'auto');
    const result = await waitForApprovalOrPolicy(pending.id, TIMEOUT, cli);

    if (slack.isEnabled()) {
      const full = ap.getApproval(pending.id);
      const target = full && full.slack;
      if (target && target.channel && target.ts) {
        const status = result.status === 'approved' ? 'approved' : 'denied';
        slack.update(target, pending, status, result.approver || (result.status === 'timeout' ? 'timeout' : 'unknown'), ctx).catch(() => {});
      }
    }
    if (result.status !== 'approved') {
      core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: result.status === 'timeout' ? 'approval_timeout' : 'approval_denied', approver: result.approver, ...meta });
      core.recordBehavior(agentId, { host, cli, event: 'human_denied', ...meta });
      return refuse(clientSocket, 403, 'Not Approved');
    }
    appr = result;
  }
  // re-check the kill-switch after waiting
  const t2 = core.getTask(TASK);
  if (!t2 || t2.status !== 'active') {
    core.addAudit({ taskId: TASK, host, cli, decision: 'denied', reason: 'task_not_active', ...meta });
    return refuse(clientSocket, 403, 'Task Not Active');
  }
  core.addAudit({ taskId: TASK, host, cli, decision: 'allowed', reason: 'approved', approver: appr.approver, ...meta });
  core.recordBehavior(agentId, { host, cli, event: 'allowed', ...meta });
  return tunnel(clientSocket, head, host, port);
});

// Loopback by default: the proxy fronts the operator's credentials, so it must not be
// reachable from the network. This also matches the dashboard's IPv4 health probe and avoids
// colliding with unrelated services bound to the IPv6 side of the same port.
const HOST = process.env.KEYRING_PROXY_HOST || '127.0.0.1';
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    process.stderr.write(`[KEYRING] cannot start: ${HOST}:${PORT} is already in use.\n` +
      `          find the squatter:  lsof -nP -iTCP:${PORT} -sTCP:LISTEN\n` +
      `          or pick a port:     keyring proxy --port <other>\n`);
    process.exit(1);
  }
  throw e;
});
server.listen(PORT, HOST, () => {
  try { core.setRuntimeConfig({ proxyTask: TASK, proxyPort: PORT, proxyStartedAt: Date.now() }); } catch (e) {}
  process.stderr.write(`[KEYRING] egress proxy listening on ${HOST}:${PORT}  (task=${TASK})\n`);
  if (!process.env.SLACK_BOT_TOKEN) process.stderr.write(`[KEYRING] local approver mode (no SLACK_BOT_TOKEN). Approve with: keyring approve --id <id>\n`);
});
