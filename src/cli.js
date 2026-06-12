// keyring CLI — guard CLIs, register/run agents, manage trust policy, run the proxy + dashboard.
const fs = require('fs');
const path = require('path');
const core = require('./core');
const ap = require('./approver');
const { spawnSync } = require('child_process');
const { resolveInvokingUser, bootstrapInvocation } = require('./invoker');
require('./env').loadDotEnv();
const { proxyEnvPayload } = require('./proxy-env');

const DEFAULT_TASK = 'default';
const argv = process.argv.slice(2);
const cmd = argv[0];
const sub = argv[1] && !argv[1].startsWith('--') ? argv[1] : null;

// everything after `--` is the agent command, untouched
const ddIdx = argv.indexOf('--');
const headArgs = ddIdx === -1 ? argv : argv.slice(0, ddIdx);
const tailArgs = ddIdx === -1 ? [] : argv.slice(ddIdx + 1);

const flags = {};
const startIdx = sub ? 2 : 1;
const stopIdx = ddIdx === -1 ? headArgs.length : ddIdx;
for (let i = startIdx; i < stopIdx; i++) {
  if (headArgs[i].startsWith('--')) {
    const key = headArgs[i].slice(2);
    const val = (headArgs[i + 1] && !headArgs[i + 1].startsWith('--')) ? headArgs[++i] : true;
    flags[key] = val;
  }
}
const die = m => { console.error('error: ' + m); process.exit(1); };
const ok = o => { console.log(typeof o === 'string' ? o : JSON.stringify(o, null, 2)); };
const arg2 = () => (argv[2] && !argv[2].startsWith('--')) ? argv[2] : (flags.name || flags.id || flags.cli || null);

if (process.env.KEYRING_DASHBOARD_URL) core.setRuntimeConfig({ dashboardUrl: process.env.KEYRING_DASHBOARD_URL });

const MODE_TO_PROXY = {
  deny: 'denied',
  block: 'denied',
  ask: 'requires_approval',
  ask_valiron: 'requires_approval',
  'ask-valiron': 'requires_approval',
  ask_human: 'ask_human',
  'ask-human': 'ask_human',
  allow: 'allowed'
};
const proxyToMode = core.proxyToMode;
const HELPER = '/usr/local/libexec/keyring-helper';

const which = bin => {
  const r = spawnSync('which', [bin], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
};
const jailDir = path.join(__dirname, '..', 'jail');

function parseHelperResult(r) {
  if (r.error) return { ok: false, error: 'helper_exec_failed', raw: r.error.message };
  if (r.status !== 0 && /a password is required/i.test(r.stderr || '')) return { ok: false, error: 'not_installed', raw: 'run: sudo keyring install' };
  const out = (r.stdout || '').trim();
  try {
    const parsed = JSON.parse(out);
    return { ok: !!parsed.ok, data: parsed, error: parsed.error, raw: out };
  } catch (e) {
    return { ok: false, error: 'helper_bad_output', raw: out + (r.stderr ? `\n${r.stderr}` : '') };
  }
}

function helper(...args) {
  const r = spawnSync('sudo', ['-n', HELPER, ...args], { encoding: 'utf8' });
  return parseHelperResult(r);
}

function helperWithInput(input, ...args) {
  const r = spawnSync('sudo', ['-n', HELPER, ...args], { encoding: 'utf8', input });
  return parseHelperResult(r);
}

function helperOrDie(...args) {
  const r = helper(...args);
  if (!r.ok) {
    if (r.error === 'not_installed') die('KEYRING privileged helper not installed. run once: sudo keyring install');
    die(`helper error: ${r.error || 'unknown'}${r.raw ? `\n${r.raw}` : ''}`);
  }
  return r.data;
}

function helperOrDieWithInput(input, ...args) {
  const r = helperWithInput(input, ...args);
  if (!r.ok) {
    if (r.error === 'not_installed') die('KEYRING privileged helper not installed. run once: sudo keyring install');
    die(`helper error: ${r.error || 'unknown'}${r.raw ? `\n${r.raw}` : ''}`);
  }
  return r.data;
}

switch (cmd) {
  case 'task': {
    if (sub === 'create') { if (!flags.id) die('--id required'); core.createTask(flags.id, flags.ttl ? Number(flags.ttl) : null); if (flags.agent && flags.agent !== true) core.setTaskAgent(flags.id, String(flags.agent)); ok(core.getTask(flags.id)); }
    else if (sub === 'cancel') { if (!flags.id) die('--id required'); ok(core.cancelTask(flags.id)); }
    else if (sub === 'show') { ok(core.getTask(flags.id)); }
    else die('usage: keyring task create|cancel|show --id <id> [--ttl <sec>] [--agent <id>]');
    break;
  }

  case 'guard': {
    if (sub === 'list') {
      ok(core.listAccessRules().map(r => ({ cli: r.cli, mode: proxyToMode(r.proxy), hosts: r.hosts, origin: r.origin || 'preset' })));
    } else if (sub === 'add') {
      const name = arg2(); if (!name) die('usage: keyring guard add <name> [--hosts <pattern,…>] [--mode allow|ask-valiron|ask-human|deny]');
      const hosts = (flags.hosts && flags.hosts !== true) ? String(flags.hosts).split(',').map(h => h.trim()).filter(Boolean) : undefined;
      try { ok(core.addGuard(name, { hosts, mode: (flags.mode && flags.mode !== true) ? String(flags.mode) : undefined, by: 'cli', source: 'cli' })); }
      catch (e) { die(e.message === 'hosts_required' ? `"${name}" is not a known CLI — pass --hosts <pattern,…> to guard custom destinations` : e.message + (e.pattern ? `: ${e.pattern}` : '')); }
    } else if (sub === 'remove') {
      const name = arg2(); if (!name) die('usage: keyring guard remove <cli>');
      ok(core.removeAccessRule(name));
    } else if (sub === 'set') {
      const name = arg2(); const proxy = MODE_TO_PROXY[flags.mode];
      if (!name || !proxy) die('usage: keyring guard set <cli> --mode allow|ask-valiron|ask-human|deny');
      ok(proxy === 'allowed' ? core.grantProxyAccess(name, { by: 'cli' })
        : proxy === 'denied' ? core.denyProxyGrant(name, { by: 'cli' })
        : proxy === 'ask_human' ? core.askHumanApproval(name, { by: 'cli' })
        : core.requireProxyApproval(name, { by: 'cli' }));
    } else if (sub === 'inspect') {
      const name = arg2();
      const mode = (argv[3] && !argv[3].startsWith('--')) ? argv[3] : flags.mode;
      if (!name || !mode) die('usage: keyring guard inspect <cli> <off|strict|lenient>');
      try { ok({ cli: name, inspection: core.setInspection(name, String(mode)).inspection }); }
      catch (e) { die(e.message === 'invalid_inspection_mode' ? 'mode must be off|strict|lenient' : e.message); }
    } else die('usage: keyring guard add|list|set|remove|inspect <cli> [--mode allow|ask-valiron|ask-human|deny]');
    break;
  }

  case 'agent': {
    if (sub === 'add' || sub === 'register') { const id = arg2(); if (!id) die('usage: keyring agent add <agentId> [--name <name>]'); ok(core.addAgent(id, { name: flags.name && flags.name !== true ? flags.name : undefined })); }
    else if (sub === 'list') { ok(core.listAgents()); }
    else if (sub === 'remove') { const id = arg2(); if (!id) die('usage: keyring agent remove <agentId>'); ok(core.removeAgent(id)); }
    else die('usage: keyring agent add|list|remove <agentId>');
    break;
  }

  case 'trust': {
    const agentId = (sub && sub !== 'check') ? sub : (flags.agent || flags.id);
    if (!agentId) die('usage: keyring trust <agentId> [--chain <chain>]');
    require('./trust').evaluate(String(agentId), { chain: (flags.chain && flags.chain !== true) ? flags.chain : process.env.VALIRON_CHAIN })
      .then(d => ok({ agentId: d.agentId, tier: d.tier, risk: d.risk, route: d.route, score: d.score, action: d.action, reason: d.reason }))
      .catch(e => die(e.message));
    break;
  }

  case 'policy': {
    const policy = require('./policy');
    if (!sub || sub === 'show') {
      const p = policy.loadPolicy();
      ok({ profile: p.profile, unknownHost: p.unknownHost, autoMinTier: p.autoMinTier, autoMaxRisk: p.autoMaxRisk, blockMaxTier: p.blockMaxTier, blockRisk: p.blockRisk, failClosed: p.failClosed });
    } else if (sub === 'set') {
      const patch = {};
      if (flags.profile && flags.profile !== true) { if (!policy.PROFILES[flags.profile]) die('unknown profile. options: ' + Object.keys(policy.PROFILES).join(', ')); patch.profile = flags.profile; }
      for (const [flag, key] of [['auto-min-tier', 'autoMinTier'], ['auto-max-risk', 'autoMaxRisk'], ['block-max-tier', 'blockMaxTier'], ['block-risk', 'blockRisk']]) if (flags[flag] && flags[flag] !== true) patch[key] = String(flags[flag]).toUpperCase();
      if (flags['unknown-host'] && flags['unknown-host'] !== true) { const v = String(flags['unknown-host']).toLowerCase(); if (!['log', 'hold', 'block'].includes(v)) die('unknown-host must be log|hold|block'); patch.unknownHost = v; }
      if (!Object.keys(patch).length) die('usage: keyring policy set --profile balanced|strict|permissive');
      core.setRuntimeConfig({ valironPolicy: { ...(core.getRuntimeConfig().valironPolicy || {}), ...patch } });
      ok(policy.loadPolicy());
    } else if (sub === 'reset') { core.setRuntimeConfig({ valironPolicy: {} }); ok(policy.loadPolicy()); }
    else die('usage: keyring policy show|set|reset');
    break;
  }

  case 'approve': { if (!flags.id) die('--id required'); ok(ap.resolve(flags.id, 'approved', flags.by || 'cli')); break; }
  case 'deny':    { if (!flags.id) die('--id required'); ok(ap.resolve(flags.id, 'denied', flags.by || 'cli')); break; }
  case 'pending': {
    const list = ap.listPending(flags.task || undefined);
    if (flags.idonly) ok(list.length ? list[list.length - 1].id : ''); else ok(list);
    break;
  }
  case 'reset-approvals': {
    const { update } = require('./store');
    const taskId = flags.task && flags.task !== true ? flags.task : null;
    const host = flags.host && flags.host !== true ? flags.host : null;
    const cleared = update(s => { let n = 0; for (const [id, a] of Object.entries(s.approvals || {})) if ((!taskId || a.taskId === taskId) && (!host || a.host === host)) { delete s.approvals[id]; n++; } return n; });
    ok({ cleared, task: taskId || 'all', host: host || 'all' });
    break;
  }
  case 'log': { ok(core.getAudit(flags.task || undefined)); break; }
  case 'traffic': {
    // egress map: every destination agents talked to (host-level metadata; the proxy records it)
    const { hosts } = core.getObservations();
    let list = Object.entries(hosts).map(([host, o]) => ({ host, ...o }));
    if (flags.agent && flags.agent !== true) list = list.filter(o => (o.agents || {})[String(flags.agent)]);
    if (flags.new) list = list.filter(o => Date.now() - (o.firstSeen || 0) < 24 * 3600 * 1000);
    list.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
    ok(list.map(o => ({ host: o.host, cli: o.cli || null, status: o.status, connects: o.connects,
      bytesUp: o.bytesUp, bytesDown: o.bytesDown, agents: o.agents, firstSeen: o.firstSeen, lastSeen: o.lastSeen })));
    break;
  }

  case 'machine': {
    // Capture liveness (`capture`) lives in the *server's* memory — the watcher beats it
    // there. A CLI process can only see its own (always-empty) beat, so for status we ask
    // the server and fall back to local state with an honest placeholder.
    const machinePrint = (local) => {
      const port = parseInt(process.env.PORT || process.env.KEYRING_SERVER_PORT || '3000', 10);
      const req = require('http').get({ host: '127.0.0.1', port, path: '/api/machine', timeout: 800 }, res => {
        let out = ''; res.on('data', c => out += c);
        res.on('end', () => { try { ok(JSON.parse(out)); } catch { ok(local); } });
      });
      const fallback = () => { req.destroy(); ok({ ...local, capture: 'unknown — capture liveness is reported by the server (keyring serve)' }); };
      req.on('error', fallback); req.on('timeout', fallback);
    };
    if (!sub || sub === 'status') {
      machinePrint(core.getMachineState());
      return; // async print owns the exit
    } else if (['off', 'learning', 'observing', 'governing'].includes(sub)) {
      machinePrint(core.setMachineMode(sub, {
        by: 'cli',
        durationMs: flags.duration ? Number(flags.duration) * 1000 : undefined
      }));
      return; // async print owns the exit
    } else if (sub === 'observe') {
      if (!flags.host) die('usage: keyring machine observe --host <host> [--path <executable>] [--name <process>] [--hash <sha256>] [--parents <p1,p2>] [--port 443]');
      ok(core.recordMachineFlow({
        host: String(flags.host),
        port: flags.port ? Number(flags.port) : 443,
        processName: flags.name && flags.name !== true ? String(flags.name) : undefined,
        executablePath: flags.path && flags.path !== true ? String(flags.path) : undefined,
        signingIdentity: flags.signing && flags.signing !== true ? String(flags.signing) : undefined,
        binaryHash: flags.hash && flags.hash !== true ? String(flags.hash) : undefined,
        parentChain: flags.parents && flags.parents !== true ? String(flags.parents).split(',').map(x => x.trim()).filter(Boolean) : undefined,
        provenance: flags.provenance && flags.provenance !== true ? String(flags.provenance) : undefined,
        bytesUp: flags['bytes-up'] ? Number(flags['bytes-up']) : 0,
        bytesDown: flags['bytes-down'] ? Number(flags['bytes-down']) : 0
      }));
    } else if (sub === 'proxy') {
      // Step-2 capture: point the Mac's cooperative traffic (apps honoring system proxy
      // settings) at the KEYRING proxy via networksetup. Reversible, recorded in state for
      // exact revert. Recovery from any wedge: `keyring machine proxy off` — no server needed.
      if (process.platform !== 'darwin') die('machine proxy uses macOS networksetup — unsupported on this OS');
      const action = headArgs[2] && !headArgs[2].startsWith('--') ? headArgs[2] : 'status';
      const proxyPort = String(flags.port || process.env.KEYRING_PROXY_PORT || core.getRuntimeConfig().proxyPort || '8080');
      const nset = (...args) => spawnSync('networksetup', args, { encoding: 'utf8' });
      const listServices = () => {
        const r = nset('-listallnetworkservices');
        if (r.status !== 0) die('networksetup failed: ' + ((r.stderr || r.stdout || '').trim() || 'is it on PATH?'));
        return r.stdout.split('\n').slice(1).map(x => x.trim()).filter(x => x && !x.startsWith('*'));
      };
      // What was there before us, so `off` is a restore, not a wipe. networksetup -get*
      // prints "Enabled: Yes/No\nServer: host\nPort: n"; bypass domains print one per line
      // (or a sentence saying there aren't any).
      const parseGetProxy = (txt) => {
        const g = k => { const m = String(txt || '').match(new RegExp('^' + k + ': (.*)$', 'm')); return m ? m[1].trim() : ''; };
        return { enabled: /^Enabled: Yes/m.test(String(txt || '')), host: g('Server'), port: Number(g('Port')) || null };
      };
      const parseBypass = (txt) => {
        const s = String(txt || '');
        if (/aren't any|are no/i.test(s)) return [];
        return s.split('\n').map(x => x.trim()).filter(x => x && !x.includes(':') && !/^there/i.test(x));
      };
      // Restore one service to its snapshot: a proxy you had configured comes back as
      // configured, not merely disabled; bypass domains return to your list (or to none —
      // networksetup's literal "Empty" clears them). No snapshot ⇒ plain off.
      const restoreService = (svc, p) => {
        const r1 = (p && p.web && p.web.enabled && p.web.host)
          ? nset('-setwebproxy', svc, p.web.host, String(p.web.port || 8080))
          : nset('-setwebproxystate', svc, 'off');
        const r2 = (p && p.secure && p.secure.enabled && p.secure.host)
          ? nset('-setsecurewebproxy', svc, p.secure.host, String(p.secure.port || 8080))
          : nset('-setsecurewebproxystate', svc, 'off');
        const r3 = p ? (p.bypass && p.bypass.length
          ? nset('-setproxybypassdomains', svc, ...p.bypass)
          : nset('-setproxybypassdomains', svc, 'Empty')) : { status: 0 };
        return r1.status === 0 && r2.status === 0 && r3.status === 0;
      };
      if (action === 'on') {
        const applied = [], failed = [], rolledBack = [], stuck = [], previous = {};
        for (const svc of listServices()) {
          previous[svc] = {
            web: parseGetProxy(nset('-getwebproxy', svc).stdout),
            secure: parseGetProxy(nset('-getsecurewebproxy', svc).stdout),
            bypass: parseBypass(nset('-getproxybypassdomains', svc).stdout)
          };
          const r1 = nset('-setwebproxy', svc, '127.0.0.1', proxyPort);
          const r2 = nset('-setsecurewebproxy', svc, '127.0.0.1', proxyPort);
          if (r1.status === 0 && r2.status === 0) {
            // loopback stays unproxied: the dashboard must never depend on the governed path.
            // Bypass is only touched once both proxies are ours — never on a service we won't claim.
            nset('-setproxybypassdomains', svc, 'localhost', '127.0.0.1', '*.local', '169.254/16');
            applied.push(svc);
          } else if (r1.status === 0 || r2.status === 0) {
            // half-set: a service we couldn't fully take must be left exactly as found,
            // not recorded as ours and not abandoned mid-mutation
            (restoreService(svc, previous[svc]) ? rolledBack : stuck).push(svc);
          } else {
            failed.push(svc);
          }
        }
        if (!applied.length) {
          const detail = [failed.length ? `failed: ${failed.join(', ')}` : '', rolledBack.length ? `rolled back: ${rolledBack.join(', ')}` : '', stuck.length ? `STUCK mid-change (check System Settings → Network → Proxies): ${stuck.join(', ')}` : ''].filter(Boolean).join('; ');
          die('could not enable the system proxy on any service' + (detail ? ` (${detail})` : '') + ' — networksetup may need an admin user or sudo');
        }
        ok({ ...core.setSystemProxy({ on: true, port: Number(proxyPort), services: applied, previous, by: 'cli' }), failedServices: failed.length ? failed : undefined, rolledBackServices: rolledBack.length ? rolledBack : undefined, stuckServices: stuck.length ? stuck : undefined, note: `cooperative apps now route via 127.0.0.1:${proxyPort} — revert with: keyring machine proxy off (restores your previous proxy settings)` + (stuck.length ? ` · WARNING: ${stuck.join(', ')} left mid-change and could not be rolled back` : '') });
      } else if (action === 'off') {
        const sp = core.getMachineState().systemProxy || {};
        const previous = sp.previous || {};
        const targets = (sp.services && sp.services.length) ? sp.services : listServices();
        const failed = [], restored = [];
        for (const svc of targets) (restoreService(svc, previous[svc]) ? restored : failed).push(svc);
        ok({ ...core.setSystemProxy({ on: false, by: 'cli' }), restoredServices: restored.length ? restored : undefined, failedServices: failed.length ? failed : undefined, note: Object.keys(previous).length ? 'previous proxy settings restored' : 'proxy disabled (no prior snapshot recorded — settings set to off)' });
      } else {
        ok(core.getMachineState().systemProxy || { on: false });
      }
      return;
    } else if (sub === 'watch') {
      // long-running: polls lsof/ps and feeds new outbound flows to the dashboard server.
      require('./machine-watch').watch({
        intervalMs: flags.interval && flags.interval !== true ? Number(flags.interval) * 1000 : undefined
      });
      return; // the watcher owns the process from here (Ctrl-C to stop)
    } else {
      die('usage: keyring machine status|off|learning|observing|governing|observe|watch|proxy on|off');
    }
    break;
  }

  case 'access': {
    const name = (flags.cli && flags.cli !== true) ? String(flags.cli) : arg2();
    if (sub === 'list' || (!sub && !name)) {
      ok(core.listAccessRules().map(r => ({ cli: r.cli, proxy: proxyToMode(r.proxy), direct: r.direct, enforcement: r.enforcement })));
    } else if (sub === 'show' || !sub) {
      if (!name) die('usage: keyring access show --cli <cli>');
      const rule = core.ensureAccessRule(name);
      ok({ cli: rule.cli, proxy: proxyToMode(rule.proxy), direct: rule.direct, enforcement: rule.enforcement, proxyGrant: rule.proxyGrant || null });
    } else if (sub === 'set') {
      if (!name) die('usage: keyring access set --cli <cli> [--proxy allow|ask-valiron|ask-human|deny] [--direct blocked|unblocked]');
      const patch = { by: flags.by || 'cli', source: 'cli' };
      if (flags.direct && flags.direct !== true) patch.direct = String(flags.direct);
      if (flags.proxy && flags.proxy !== true) {
        const proxy = MODE_TO_PROXY[String(flags.proxy)];
        if (!proxy) die('--proxy must be allow, ask-valiron, ask-human, or deny');
        patch.proxy = proxy;
      }
      if (!patch.direct && !patch.proxy) die('set at least one of --proxy or --direct');
      ok(core.setAccessRule(name, patch));
    } else if (sub === 'block-direct') {
      if (!name) die('usage: keyring access block-direct --cli <cli>');
      ok(core.setAccessRule(name, { direct: 'blocked', by: flags.by || 'cli', source: 'cli' }));
    } else if (sub === 'unblock-direct') {
      if (!name) die('usage: keyring access unblock-direct --cli <cli>');
      ok(core.setAccessRule(name, { direct: 'unblocked', by: flags.by || 'cli', source: 'cli' }));
    } else {
      die('usage: keyring access list|show|set|block-direct|unblock-direct --cli <cli>');
    }
    break;
  }

  case 'gate': {
    const name = arg2();
    const proxyPort = String(flags['proxy-port'] || process.env.KEYRING_PROXY_PORT || core.getRuntimeConfig().proxyPort || '8080');
    if (!sub || sub === 'list') {
      ok(core.listGates());
    } else if (sub === 'add') {
      if (!name) die('usage: keyring gate add <cli> [--path <absolute-bin>]');
      const binPath = (flags.path && flags.path !== true) ? String(flags.path) : which(name);
      if (!binPath) die(`could not find ${name}; pass --path <absolute-bin>`);
      ok(core.addGate(name, { binPath }));
    } else if (sub === 'remove') {
      if (!name) die('usage: keyring gate remove <cli>');
      const gate = core.getGate(name);
      if (gate && gate.enforcement === 'shimmed') die('gate is shimmed; run keyring gate uninstall <cli> first');
      ok(core.removeGate(name));
    } else if (sub === 'install') {
      if (!name) die('usage: keyring gate install <cli> [--path <absolute-bin>] [--proxy-port 8080]');
      let gate = core.getGate(name);
      const binPath = (flags.path && flags.path !== true) ? String(flags.path) : (gate && gate.binPath) || which(name);
      if (!binPath) die(`could not find ${name}; pass --path <absolute-bin>`);
      if (!gate) gate = core.addGate(name, { binPath });
      const invoker = resolveInvokingUser(process.env, () => process.env.USER || 'unknown') || 'unknown';
      const installed = helperOrDie('shim-install', name, binPath, proxyPort, invoker);
      const refreshed = [];
      for (const host of core.expandedHostsForCli(name)) refreshed.push(helperOrDie('add-host-block', host));
      ok({ gate: core.updateGate(name, { binPath, realPath: installed.real, enforcement: 'shimmed', installedAt: Date.now() }), helper: installed, refreshed });
    } else if (sub === 'uninstall') {
      if (!name) die('usage: keyring gate uninstall <cli> [--path <absolute-bin>]');
      const gate = core.getGate(name);
      const binPath = (flags.path && flags.path !== true) ? String(flags.path) : (gate && gate.binPath) || which(name);
      if (!binPath) die(`could not find ${name}; pass --path <absolute-bin>`);
      const removed = helperOrDie('shim-uninstall', name, binPath);
      for (const host of core.expandedHostsForCli(name)) helper('remove-host-block', host);
      ok({ gate: gate ? core.updateGate(name, { enforcement: 'registered', realPath: null, uninstalledAt: Date.now() }) : null, helper: removed });
    } else if (sub === 'refresh-blocks') {
      if (!name) die('usage: keyring gate refresh-blocks <cli>');
      ok(core.expandedHostsForCli(name).map(host => helperOrDie('add-host-block', host)));
    } else die('usage: keyring gate list|add|remove|install|uninstall|refresh-blocks <cli>');
    break;
  }

  case 'run': {
    if (!tailArgs.length) die('usage: keyring run [--agent <id>] [--task <id>] [--proxy-port <p>] -- <command> [args...]');
    const rc = core.getRuntimeConfig();
    const proxyPort = String(flags['proxy-port'] || process.env.KEYRING_PROXY_PORT || rc.proxyPort || '8080');
    const taskId = flags.task || process.env.KEYRING_TASK || rc.proxyTask || DEFAULT_TASK;
    const agentId = (flags.agent && flags.agent !== true) ? String(flags.agent) : (process.env.KEYRING_AGENT_ID || null);
    let task = core.getTask(taskId);
    if (!task || task.status !== 'active') task = core.createTask(taskId);
    if (agentId) core.setTaskAgent(taskId, agentId);
    const proxyUrl = `http://127.0.0.1:${proxyPort}`;
    const [bin, ...rest] = tailArgs;
    const absBin = path.isAbsolute(bin) ? bin : which(bin);
    if (!absBin) die(`command not found: ${bin}`);
    const gate = core.listGates().find(g => g.binPath === absBin || g.realPath === absBin) || null;
    // If the resolved path is a shim (gate-installed), run the REAL binary: executing the shim
    // inside the jail would re-exec keyring as the jail user — recursion + permission denied.
    const execBin = (gate && gate.enforcement === 'shimmed' && gate.realPath && gate.binPath === absBin) ? gate.realPath : absBin;
    const cliName = (flags.cli && flags.cli !== true) ? String(flags.cli) : (gate && gate.name) || path.basename(absBin).replace(/\.keyring-real$/, '');
    const configPaths = ((gate && gate.configPaths) || (core.getGate(cliName) && core.getGate(cliName).configPaths) || []).join(',');
    const invoker = resolveInvokingUser(process.env, () => process.env.USER || 'unknown') || 'unknown';
    core.addAudit({ taskId, host: null, cli: cliName, decision: 'invoked', reason: 'agent_run', agentId: agentId || undefined, argv: [execBin, ...rest] });

    // Per-connection identity: the agent id + signed token ride the proxy URL, so every CONNECT
    // carries Proxy-Authorization — identity survives the jail's clean env and concurrent agents
    // stay distinguishable. No agent bound -> no userinfo -> honestly unidentified.
    const identity = require('./identity');
    const userinfo = agentId ? identity.mintProxyUserinfo(agentId, process.env.KEYRING_SIGNING_SECRET) : '';
    const authedProxyUrl = userinfo ? `http://${userinfo}@127.0.0.1:${proxyPort}` : proxyUrl;

    const helperStatus = helper('jail-status');
    if (helperStatus.ok) {
      process.stderr.write(`[KEYRING] running \`${execBin}\`${agentId ? ` as agent ${agentId}` : ''} via keyring-jail + proxy ${proxyUrl} (task ${taskId})\n`);
      const r = spawnSync('sudo', ['-n', HELPER, 'run', invoker, configPaths, proxyPort, userinfo, execBin, ...rest], { stdio: 'inherit' });
      if (r.error) die(r.error.message);
      process.exit(r.status === null ? 1 : r.status);
    }

    // Fallback keeps the local demo usable before `sudo keyring install`.
    const env = { ...process.env, HTTP_PROXY: authedProxyUrl, HTTPS_PROXY: authedProxyUrl, http_proxy: authedProxyUrl, https_proxy: authedProxyUrl, KEYRING_TASK: taskId, ...(agentId ? { KEYRING_AGENT_ID: agentId } : {}) };
    process.stderr.write(`[KEYRING] helper unavailable; running \`${execBin}\`${agentId ? ` as agent ${agentId}` : ''} via proxy env ${proxyUrl} (task ${taskId})\n`);
    const r = spawnSync(execBin, rest, { stdio: 'inherit', env });
    if (r.error && r.error.code === 'ENOENT') die(`command not found: ${bin}`);
    process.exit(r.status === null ? 1 : r.status);
    break;
  }

  case 'jail': {
    const proxyPort = String(flags['proxy-port'] || flags.port || process.env.KEYRING_PROXY_PORT || core.getRuntimeConfig().proxyPort || '8080');
    if (!sub || sub === 'status') {
      ok(helper('jail-status'));
    } else if (sub === 'up') {
      ok(helperOrDie('jail-up', proxyPort));
    } else if (sub === 'down') {
      ok(helperOrDie('jail-down'));
    } else if (sub === 'verify') {
      const script = path.join(jailDir, 'verify-pf-user.sh');
      if (!fs.existsSync(script)) die(`missing verifier: ${script}`);
      if (!(typeof process.getuid === 'function' && process.getuid() === 0)) {
        ok({ ok: true, needsRoot: true, command: `sudo bash ${script}` });
        break;
      }
      const r = spawnSync('bash', [script], { stdio: 'inherit' });
      process.exit(r.status === null ? 1 : r.status);
    } else die('usage: keyring jail status|verify|up|down [--proxy-port 8080]');
    break;
  }

  case 'install': {
    const script = path.join(jailDir, 'bootstrap.sh');
    if (!fs.existsSync(script)) die(`missing installer: ${script}`);
    const invoker = resolveInvokingUser(process.env, () => process.env.USER || 'unknown') || 'unknown';
    const alreadyRoot = typeof process.getuid === 'function' && process.getuid() === 0;
    const run = bootstrapInvocation(script, invoker, alreadyRoot);
    const r = spawnSync(run.cmd, run.args, { stdio: 'inherit', env: run.env });
    if (r.status === 0) {
      const cr = helper('ca-setup');
      if (cr && cr.ok) console.log('[KEYRING] interception CA generated + installed into System keychain');
      else console.log('[KEYRING] CA setup skipped: ' + ((cr && cr.error) || 'unknown') + ' (re-run `sudo keyring install`, or leave inspection off)');
    }
    process.exit(r.status === null ? 1 : r.status);
    break;
  }

  case 'uninstall': {
    ok(helperOrDie('self-uninstall'));
    break;
  }

  case 'proxy': {
    const proxyPort = String(flags['proxy-port'] || flags.port || process.env.KEYRING_PROXY_PORT || core.getRuntimeConfig().proxyPort || '8080');
    const taskId = String(flags.task || process.env.KEYRING_TASK || core.getRuntimeConfig().proxyTask || DEFAULT_TASK);
    if (sub === 'start') {
      let task = core.getTask(taskId);
      if (!task || task.status !== 'active') task = core.createTask(taskId);
      ok(helperOrDieWithInput(proxyEnvPayload(), 'proxy-start', taskId, proxyPort));
      break;
    }
    if (sub === 'stop') {
      ok(helperOrDie('proxy-stop'));
      break;
    }
    if (sub === 'status') {
      ok(helper('proxy-status'));
      break;
    }
    if (sub) die('usage: keyring proxy [start|stop|status] [--task <id>] [--port 8080]');
    process.env.KEYRING_TASK = taskId;
    process.env.KEYRING_PROXY_PORT = proxyPort;
    require('./proxy');
    break;
  }
  case 'serve': {
    if (flags.port) process.env.KEYRING_SERVER_PORT = String(flags.port);
    if (flags.task) process.env.KEYRING_TASK = flags.task;
    require('./server');
    break;
  }

  case 'slack': {
    const slack = require('./slack');
    if (sub === 'test') {
      if (!slack.isEnabled()) die('SLACK_BOT_TOKEN not set. set it in your shell or .env and re-run.');
      if (!process.env.SLACK_APPROVAL_CHANNEL) die('SLACK_APPROVAL_CHANNEL not set.');
      slack.test().then(r => { if (r.ok) { ok({ ok: true, posted_to: process.env.SLACK_APPROVAL_CHANNEL, channel: r.channel, ts: r.ts }); } else die('slack post failed: ' + r.error); }).catch(e => die('slack threw: ' + e.message));
    } else if (sub === 'status') {
      ok({ enabled: slack.isEnabled(), token_set: !!process.env.SLACK_BOT_TOKEN, channel_set: !!process.env.SLACK_APPROVAL_CHANNEL, signing_secret_set: !!process.env.SLACK_SIGNING_SECRET, channel: process.env.SLACK_APPROVAL_CHANNEL || null });
    } else die('usage: keyring slack test|status');
    break;
  }

  default:
    ok([
      'keyring — guard your agents\' CLI calls with Valiron trust + Slack approvals',
      '',
      'setup:',
      '  install                               install the macOS strict helper (requires sudo)',
      '  uninstall                             remove helper, pf anchor, and helper users (requires installed helper)',
      '  jail status | jail verify             inspect strict-mode readiness without mutating the system',
      '  jail up | jail down                   enable/disable pf jail rules (requires installed helper)',
      '',
      'guarded CLIs:',
      '  guard add <cli>                       guard a CLI (defaults to "Ask Valiron")',
      '  guard list                            list guarded CLIs and their mode',
      '  guard set <cli> --mode allow|ask-valiron|ask-human|deny',
      '  guard remove <cli>                    stop guarding a CLI',
      '  guard inspect <cli> <mode>            decode payloads & gate on the action (off|strict|lenient)',
      '  access show --cli <cli>               show proxy + direct access state',
      '  access set --cli <cli> [--proxy <m>] [--direct blocked|unblocked]',
      '  gate add <cli> [--path <bin>]         register a native CLI for strict macOS gating',
      '  gate install <cli>                    replace the CLI binary with a KEYRING shim',
      '  gate uninstall <cli>                  restore the original CLI binary',
      '  machine status | machine off          inspect or disable machine-wide observing (recovery: keyring machine off)',
      '  machine learning|observing|governing  set the machine coverage mode',
      '  machine watch [--interval 2]          poll sockets (lsof) and feed machine observations — observation only',
      '  machine proxy on|off                  route cooperative apps through KEYRING via macOS proxy settings (real hostnames)',
      '  machine observe --host <host>          record a non-jail flow (helper/demo ingestion)',
      '',
      'agents:',
      '  agent add <id> [--name <name>]        register an agent (Valiron id or any handle)',
      '  agent list | agent remove <id>',
      '  run [--agent <id>] -- <cmd>           run through KEYRING (strict jail when installed; proxy env fallback)',
      '',
      'trust policy (Valiron):',
      '  trust <agentId>                       show an agent\'s tier/route + KEYRING action',
      '  policy show | set --profile <p> | reset',
      '',
      'runtime:',
      '  proxy [--task <id>] [--port 8080]     run the gating proxy in the foreground',
      '  proxy start|stop|status               manage the helper-run strict proxy',
      '  serve [--port 3000]                   run the dashboard + approval server',
      '',
      'approvals + audit:',
      '  pending | approve --id <id> | deny --id <id> | reset-approvals [--host <h>]',
      '  log [--task <id>]',
      '  traffic [--agent <id>] [--new]        egress map — every destination agents talked to',
      '',
      'slack:',
      '  slack status | slack test'
    ].join('\n'));
}
