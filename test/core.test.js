// Core state: tasks, host->CLI mapping, guarded CLIs, agents, trust, behavior, audit.
const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
process.env.KEYRING_STATE = path.join(os.tmpdir(), 'keyring-core-test-' + Date.now() + '.json');
const core = require('../src/core');
const ap = require('../src/approver');
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// --- tasks ---
core.createTask('t1');
ok('task active', core.getTask('t1').status === 'active');
core.setTaskAgent('t1', '25459');
ok('task agent bound', core.getTask('t1').agentId === '25459');
core.cancelTask('t1');
ok('task cancel = kill switch', core.getTask('t1').status === 'cancelled');
core.createTask('t2', 0.02); // 20ms ttl

// --- host -> CLI mapping ---
ok('github -> gh', core.cliForHost('api.github.com') === 'gh');
ok('railway wildcard -> railway', core.cliForHost('backboard.railway.com') === 'railway');
ok('railway app host -> railway', core.cliForHost('backboard.railway.app') === 'railway');
ok('aws wildcard -> aws', core.cliForHost('s3.amazonaws.com') === 'aws');
ok('unknown host -> undefined (pass-through)', core.cliForHost('example.com') === undefined);
ok('knownClis includes common tools', core.knownClis().includes('gh') && core.knownClis().includes('railway'));

// --- guarded CLIs (the 4-state security) ---
const g = core.ensureAccessRule('railway');
ok('new guard defaults to Ask Valiron (requires_approval)', g.proxy === 'requires_approval');
ok('deny = denied', core.denyProxyGrant('railway', { by: 't' }).proxy === 'denied');
ok('allow = allowed', core.grantProxyAccess('railway', { by: 't' }).proxy === 'allowed');
ok('ask Valiron = requires_approval', core.requireProxyApproval('railway', { by: 't' }).proxy === 'requires_approval');
ok('ask human = ask_human', core.askHumanApproval('railway', { by: 't' }).proxy === 'ask_human');
ok('list shows the guard', core.listAccessRules().some(r => r.cli === 'railway'));
core.removeAccessRule('railway');
ok('remove unguards the CLI', !core.getAccessRule('railway'));

// --- strict macOS gates ---
ok('railway hosts include app domain', core.hostsForCli('railway').includes('*.railway.app'));
ok('expanded railway hosts include app endpoints', (() => {
  const hosts = core.expandedHostsForCli('railway');
  return hosts.includes('backboard.railway.com') &&
    hosts.includes('backboard.railway.app') &&
    hosts.includes('api.railway.app');
})());
ok('default gated allow hosts include railway app domain', core.defaultAllowHostsForGatedClis(['railway']).includes('*.railway.app'));
ok('gate add records cli path and config paths', (() => {
  const gate = core.addGate('railway', { binPath: '/opt/homebrew/bin/railway' });
  return gate.name === 'railway' &&
    gate.binPath === '/opt/homebrew/bin/railway' &&
    gate.enforcement === 'registered' &&
    gate.configPaths.includes('.railway');
})());
ok('gate update marks shimmed', (() => {
  const gate = core.updateGate('railway', { enforcement: 'shimmed', realPath: '/opt/homebrew/bin/railway.keyring-real' });
  return gate.enforcement === 'shimmed' && gate.realPath.endsWith('.keyring-real');
})());
ok('gate remove deletes registration', (() => {
  core.removeGate('railway');
  return !core.getGate('railway');
})());
ok('access rule includes direct and proxy states', (() => {
  const rule = core.ensureAccessRule('railway');
  return rule.direct === 'blocked' &&
    rule.proxy === 'requires_approval' &&
    rule.enforcement === 'real';
})());
ok('ui mode allow maps to proxy allowed and direct unblocked', (() => {
  const patch = core.modeToAccessPatch('allow');
  return patch.proxy === 'allowed' && patch.direct === 'unblocked';
})());
ok('ui mode deny maps to proxy denied and direct blocked', (() => {
  const patch = core.modeToAccessPatch('deny');
  return patch.proxy === 'denied' && patch.direct === 'blocked';
})());
ok('legacy ui mode block still maps to proxy denied', (() => {
  const patch = core.modeToAccessPatch('block');
  return patch.proxy === 'denied' && patch.direct === 'blocked';
})());
ok('ui mode ask Valiron maps to proxy approval and direct blocked', (() => {
  const patch = core.modeToAccessPatch('ask_valiron');
  return patch.proxy === 'requires_approval' && patch.direct === 'blocked';
})());
ok('legacy ui mode ask still maps to Ask Valiron', (() => {
  const patch = core.modeToAccessPatch('ask');
  return patch.proxy === 'requires_approval' && patch.direct === 'blocked';
})());
ok('ui mode ask human maps to Slack/dashboard approval and direct blocked', (() => {
  const patch = core.modeToAccessPatch('ask_human');
  return patch.proxy === 'ask_human' && patch.direct === 'blocked';
})());
ok('proxy states round-trip to visible modes', (() => {
  return core.proxyToMode('allowed') === 'allow' &&
    core.proxyToMode('requires_approval') === 'ask_valiron' &&
    core.proxyToMode('ask_human') === 'ask_human' &&
    core.proxyToMode('denied') === 'deny';
})());
ok('access rule applies proxy and direct together', (() => {
  const patch = core.modeToAccessPatch('allow');
  const rule = core.setAccessRule('railway', { ...patch, by: 'unit', source: 'test' });
  return rule.proxy === 'allowed' && rule.direct === 'unblocked';
})());
ok('direct unblock then block records audit', (() => {
  core.setAccessRule('railway', { direct: 'unblocked', by: 'test', source: 'unit' });
  const rule = core.setAccessRule('railway', { direct: 'blocked', by: 'test', source: 'unit' });
  const latest = core.getAudit().slice(-1)[0];
  return rule.direct === 'blocked' &&
    latest.reason === 'direct_access_blocked' &&
    latest.cli === 'railway';
})());
ok('access rule rejects invalid direct state', (() => {
  try { core.setAccessRule('railway', { direct: 'open' }); return false; }
  catch (e) { return e.message === 'invalid_direct_access_state'; }
})());
ok('proxy grant can expire', (() => {
  const rule = core.grantProxyAccess('railway', { durationMs: 1, by: 'unit', source: 'test' });
  return !core.proxyGrantActive(rule, Date.now() + 10);
})());
ok('forever proxy grant stays active', (() => {
  const rule = core.grantProxyAccess('railway', { durationMs: null, by: 'unit', source: 'test' });
  return core.proxyGrantActive(rule, Date.now() + 100000);
})());
ok('pending approvals can be settled by cli policy change', (() => {
  const pending = ap.createPending('t-policy', 'backboard.railway.com', { cli: 'railway' });
  const resolved = ap.resolveMatching(a => a.cli === 'railway', 'approved', 'policy');
  const latest = ap.getApproval(pending.id);
  return resolved.length === 1 && latest.status === 'approved' && latest.approver === 'policy';
})());
ok('resolved approvals are history, not reusable allow rules', (() => {
  const pending = ap.createPending('t-reuse', 'backboard.railway.com', { cli: 'railway' });
  if (!ap.findApproval('t-reuse', 'backboard.railway.com')) return false;
  ap.resolve(pending.id, 'approved', 'unit');
  return ap.findApproval('t-reuse', 'backboard.railway.com') == null;
})());

// --- privileged helper source guards (non-root) ---
const helperSource = fs.readFileSync(path.join(__dirname, '..', 'bin', 'keyring-helper'), 'utf8');
function helperPreservesAuthForPath(rel) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keyring-helper-sync-test-'));
  try {
    const start = helperSource.indexOf('auth_like_file()');
    const end = helperSource.indexOf('\ninstall_proxy_env()');
    if (start < 0 || end < 0 || end <= start) return false;
    fs.writeFileSync(path.join(tmp, 'functions.sh'), helperSource.slice(start, end));
    const script = `
      set -u
      j_err(){ printf 'ERR:%s\\n' "$1"; exit 1; }
      . "$TMPROOT/functions.sh"
      chown(){ :; }
      mkdir -p "$TMPROOT/home/$REL" "$TMPROOT/run/$REL" "$TMPROOT/run2/$REL"
      printf '{"token":"real-auth"}\\n' > "$TMPROOT/home/$REL/config.json"
      printf '{"latest_version":"1.0.0"}\\n' > "$TMPROOT/run/$REL/version.json"
      sync_config_back "$TMPROOT/run" "$TMPROOT/home" "$REL" "$(id -un)"
      grep -q 'real-auth' "$TMPROOT/home/$REL/config.json" || exit 2
      test -f "$TMPROOT/home/$REL/version.json" || exit 3
      printf '{"token":"new-auth"}\\n' > "$TMPROOT/run2/$REL/config.json"
      sync_config_back "$TMPROOT/run2" "$TMPROOT/home" "$REL" "$(id -un)"
      grep -q 'new-auth' "$TMPROOT/home/$REL/config.json" || exit 4
    `;
    childProcess.execFileSync('bash', ['-c', script], {
      env: { ...process.env, TMPROOT: tmp, REL: rel },
      stdio: 'ignore'
    });
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
ok('helper defines keyring-jail and keyring-proxy users',
  helperSource.includes('JAIL_USER="keyring-jail"') && helperSource.includes('PROXY_USER="keyring-proxy"'));
ok('helper pf rules allow jail only to loopback proxy',
  helperSource.includes('pass out quick proto tcp from any to 127.0.0.1 port $port user $jail_uid') &&
  helperSource.includes('block drop out quick proto tcp from any to any user $jail_uid'));
ok('helper pf rules allow localhost auth callback replies',
  helperSource.includes('Browser-based CLI auth') &&
  helperSource.includes('pass out quick proto tcp from any to 127.0.0.1 user $jail_uid flags A/A') &&
  helperSource.includes('pass out quick proto tcp from any to ::1       user $jail_uid flags A/A'));
ok('helper blocks gated destination ips except proxy user',
  helperSource.includes('table <keyring_gated_ips> persist') &&
  helperSource.includes('pass  out quick proto tcp from any to <keyring_gated_ips> user $proxy_uid') &&
  helperSource.includes('block drop out quick proto tcp from any to <keyring_gated_ips>'));
ok('helper syncs CLI config changes back to invoking user',
  helperSource.includes('sync_config_back') &&
  helperSource.includes('chown -R "$invoker"') &&
  helperSource.includes('sync_config_back "$tmp_home" "$invoker_home" "$paths_csv" "$invoker"'));
ok('helper preserves auth config for any CLI path when sandbox only writes metadata',
  helperPreservesAuthForPath('.config/example-cli'));
ok('helper installs a private runtime env file for the strict proxy',
  helperSource.includes('PROXY_ENV_FILE="/var/lib/keyring/proxy.env"') &&
  helperSource.includes('install -m 0640 -o root -g "$PROXY_GROUP"') &&
  helperSource.includes('KEYRING_ENV_FILE="$PROXY_ENV_FILE"'));

// --- CLI source guards ---
const cliSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'cli.js'), 'utf8');
const proxyEnvSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'proxy-env.js'), 'utf8');
ok('cli exposes install and jail commands', cliSource.includes("case 'install'") && cliSource.includes("case 'jail'"));
ok('cli exposes gate commands', cliSource.includes("case 'gate'") && cliSource.includes('shim-install') && cliSource.includes('shim-uninstall'));
ok('cli run invokes helper run verb', cliSource.includes("HELPER, 'run'") && cliSource.includes('keyring-jail'));
ok('cli proxy stop/start/status use helper verbs',
  cliSource.includes("sub === 'start'") &&
  cliSource.includes("'proxy-start', taskId, proxyPort") &&
  cliSource.includes("sub === 'stop'") &&
  cliSource.includes("'proxy-stop'") &&
  cliSource.includes("sub === 'status'") &&
  cliSource.includes("'proxy-status'"));
ok('cli forwards Slack and trust runtime config to helper proxy via stdin',
  cliSource.includes('proxyEnvPayload') &&
  proxyEnvSource.includes('SLACK_BOT_TOKEN') &&
  proxyEnvSource.includes('VALIRON_OPERATOR_KEY') &&
  cliSource.includes("helperOrDieWithInput(proxyEnvPayload()"));
ok('cli exposes machine recovery and observe commands',
  cliSource.includes("case 'machine'") &&
  cliSource.includes('setMachineMode') &&
  cliSource.includes('recordMachineFlow') &&
  cliSource.includes("keyring machine off"));

// --- server source guards ---
const serverSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
ok('server exposes jail and gate APIs', serverSource.includes('/api/jail') && serverSource.includes('/api/gates'));
ok('server exposes destination block refresh', serverSource.includes('/api/proxy/refresh-blocks') && serverSource.includes('add-host-block'));
ok('server syncs destination blocks when visible mode changes',
  serverSource.includes('syncDestinationBlocksForMode') &&
  serverSource.includes("mode === 'allow'") &&
  serverSource.includes('remove-host-block'));
ok('server refresh respects direct access state',
  serverSource.includes("rule.direct === 'unblocked'") &&
  serverSource.includes("mode = rule.direct === 'unblocked' ? 'allow'"));
ok('server settles pending approvals when cli mode becomes allow or deny',
  serverSource.includes('settlePendingForRule') &&
  serverSource.includes('ap.resolveMatching') &&
  serverSource.includes('resolvedPending'));
ok('server forwards runtime config when dashboard starts helper proxy',
  serverSource.includes('proxyEnvPayload') &&
  serverSource.includes('helperOrSendWithInput(res, proxyEnvPayload()'));

// --- proxy source guards ---
const proxySource = fs.readFileSync(path.join(__dirname, '..', 'src', 'proxy.js'), 'utf8');
ok('proxy checks proxy denied state before trust evaluation', proxySource.indexOf("accessRule.proxy === 'denied'") > -1 && proxySource.indexOf('trust.evaluate') > proxySource.indexOf("accessRule.proxy === 'denied'"));
ok('proxy records access disabled audit', proxySource.includes("reason: 'access_disabled'"));
ok('proxy requires active grant before allow', proxySource.includes('proxyGrantActive(accessRule)'));
ok('proxy ask-human mode bypasses Valiron and asks Slack/dashboard directly',
  proxySource.includes("accessRule.proxy === 'ask_human'") &&
  proxySource.indexOf("accessRule.proxy === 'ask_human'") < proxySource.indexOf('trust.evaluate') &&
  proxySource.includes("approvalMode: humanOnly ? 'ask_human' : 'ask_valiron'"));
ok('proxy waiting approvals wake up when cli policy changes',
  proxySource.includes('waitForApprovalOrPolicy') &&
  proxySource.includes("rule.proxy === 'allowed'") &&
  proxySource.includes("ap.resolve(id, 'approved'") &&
  proxySource.includes("ap.resolve(id, 'denied'"));
ok('proxy loads helper-provided runtime env before Slack decisions',
  proxySource.includes('KEYRING_ENV_FILE') &&
  proxySource.indexOf('KEYRING_ENV_FILE') < proxySource.indexOf("require('./slack')"));

// --- registered agents ---
core.addAgent('25459', { name: 'deploy-bot' });
ok('agent registered with name', core.getAgent('25459').name === 'deploy-bot');
ok('agent appears in list', core.listAgents().some(a => a.agentId === '25459'));
core.removeAgent('25459');
ok('agent removed', !core.getAgent('25459'));

// --- trust snapshots + behavioral ledger ---
core.recordTrust('25464', { tier: 'BAA', risk: 'YELLOW', route: 'sandbox', action: 'human' });
ok('trust snapshot persisted', core.getTrust('25464').tier === 'BAA');
core.recordBehavior('25464', { event: 'allowed', host: 'x' });
core.recordBehavior('25464', { event: 'blocked_untrusted', host: 'y' });
ok('behavior ledger records events', core.getBehavior('25464').length === 2);
ok('no behavior for unknown agent', core.getBehavior('nope').length === 0);

// --- approval windows (transient "approve once" grace; gate mode stays put) ---
core.ensureAccessRule('gh');
core.askHumanApproval('gh', { by: 'unit' });
ok('approval window inactive by default', !core.approvalWindowActive(core.getAccessRule('gh')));
core.openApprovalWindow('gh', { by: 'tester', durationMs: 1000 });
ok('approval window active right after open', core.approvalWindowActive(core.getAccessRule('gh')));
ok('opening a window does not change the gate mode', core.getAccessRule('gh').proxy === 'ask_human');
ok('approval window has expired in the future', !core.approvalWindowActive(core.getAccessRule('gh'), Date.now() + 5000));
ok('openApprovalWindow is a no-op for an unguarded CLI', core.openApprovalWindow('not-guarded-xyz', { by: 'unit' }) === null);
core.removeAccessRule('gh');

// --- audit ---
core.addAudit({ taskId: 'tA', host: 'h', decision: 'allowed', reason: 'r' });
core.addAudit({ taskId: 'tB', host: 'h2', decision: 'denied', reason: 'r2' });
ok('audit filters by task', core.getAudit('tA').length >= 1 && core.getAudit('tA').every(e => e.taskId === 'tA'));

// --- inspection tri-state ---
core.ensureAccessRule('stripe');
ok('inspection defaults to off', core.getAccessRule('stripe').inspection === 'off');
core.setInspection('stripe', 'strict');
ok('inspection set to strict', core.getAccessRule('stripe').inspection === 'strict');
ok('inspection survives a proxy mode change', (() => {
  core.requireProxyApproval('stripe', { by: 'test' });
  return core.getAccessRule('stripe').inspection === 'strict';
})());
let threw = false;
try { core.setInspection('stripe', 'bogus'); } catch (e) { threw = true; }
ok('invalid inspection rejected', threw);

setTimeout(() => {
  ok('task expires by ttl', core.getTask('t2').status === 'expired');
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}, 40);
