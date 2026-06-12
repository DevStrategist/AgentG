// Dashboard accessibility contract: the control plane must be operable by keyboard
// and legible to assistive tech. A keyboard/screen-reader user must be able to
// (1) reach every view, (2) open any activity item, (3) hear about a new hold,
// and (4) see where focus is. These assertions pin the markup that guarantees it.
const fs = require('fs');
const path = require('path');

const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.html'), 'utf8');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

console.log('dashboard-a11y.test.js');

// — landmarks: SR users navigate by region —
ok('has a <main> landmark', /<main[\s>]/.test(html) && html.includes('</main>'));
ok('has a <header> landmark for the top bar', /<header[\s>]/.test(html) && html.includes('</header>'));
ok('nav is labelled for SR users', /<nav[^>]*aria-label=/.test(html));

// — keyboard reachability: no click-only elements on the primary flow —
ok('nav items are real buttons, not href-less anchors', !/<a data-v=/.test(html) && /<button[^>]*data-v=/.test(html));
ok('active view is announced via aria-current', html.includes('aria-current'));
ok('activity rows are buttons (keyboard-openable)', !/<div class="ritem/.test(html) && /<button[^>]*class="ritem/.test(html));
ok('policy profile cards are buttons (keyboard-switchable)', !/<div class="pcard/.test(html) && /<button[^>]*class="pcard/.test(html));

// — focus visibility: zero :focus rules means an invisible cursor —
ok('a :focus-visible style exists', html.includes(':focus-visible'));

// — live announcements: holds arrive by polling; SR users must be told —
ok('has a polite live-region announcer', /id="announcer"[^>]*aria-live="polite"|aria-live="polite"[^>]*id="announcer"/.test(html));
ok('toast container is a status region', /id="toast"[^>]*role="status"|role="status"[^>]*id="toast"/.test(html));
ok('new holds are announced with intent text', html.includes('Approval required:'));

// — heading structure: no h1→h3 jumps; sections discoverable by heading nav —
ok('all-clear card uses an h2 (no heading-level jump)', html.includes("<h2>You're all clear") && !html.includes("<h3>You're all clear"));
ok('recent activity has a real heading', /<h2[^>]*class="t"/.test(html));

// — decorative noise: every inline svg is hidden from the accessibility tree —
{
  const svgs = (html.match(/<svg/g) || []).length;
  const hidden = (html.match(/<svg aria-hidden="true"/g) || []).length;
  ok(`all inline svgs are aria-hidden (${hidden}/${svgs})`, svgs > 0 && hidden === svgs);
}

// — segmented controls expose their state —
ok('gate/inspection segments expose aria-pressed', html.includes('aria-pressed'));

// — focus survives full view re-renders (CLIs/Policy rebuild innerHTML on poll) —
ok('re-rendered controls carry refocus keys', html.includes('data-fk'));

// — the decision moment: time pressure visible, evidence available, friction scales with risk —
ok('hold deadline renders as a live countdown', html.includes('data-exp') && html.includes('expires in'));
ok('raw request is available behind a disclosure', html.includes('<details') && html.includes('Raw request'));
ok('destructive approve requires a second press', html.includes('Press again to approve'));
ok('destructive deny is the primary affordance', html.includes('.acts.danger .btn.deny'));
ok('deny reasons are surfaced on resolved cards', html.includes('approval_timeout'));
ok('idle all-clear recalls the last decision quietly', html.includes('lastlink') && html.includes('Last decision'));
ok('unidentified agents are flagged, not muted', html.includes('>unidentified agent</span>'));
ok('tab title alerts on pending holds', html.includes('Approval required — Agent.G'));

// — calm everywhere: measured contrast, real responsiveness, honest vocabulary —
{
  const lum = h => { const c = [1, 3, 5].map(i => parseInt(h.substr(i, 2), 16) / 255).map(v => v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
  const ink3 = (html.match(/--ink-3:\s*(#[0-9a-f]{6})/i) || [])[1];
  const ink4 = (html.match(/--ink-4:\s*(#[0-9a-f]{6})/i) || [])[1];
  ok('muted text meets AA on every surface (>=4.5:1 on bg-sink)', !!ink3 && ratio(ink3, '#f7f7f5') >= 4.5, ink3);
  ok('faint UI marks meet 3:1 non-text contrast', !!ink4 && ratio(ink4, '#fbfbfa') >= 3, ink4);
}
ok('a mobile breakpoint exists', html.includes('@media (max-width'));
ok('viewport height survives mobile browser chrome (dvh)', html.includes('100dvh'));
ok('motion respects prefers-reduced-motion', html.includes('prefers-reduced-motion'));
ok('protect CTAs are quiet, green stays reserved for Approve', html.includes('btn protect') && !html.includes('class="btn approve" data-add'));
ok('policy route names no longer collide with the red utility class', !html.includes('<td class="r">') && !html.includes('.rmtable td.r{'));
ok('activity rows say their outcome in words, not color alone', html.includes("await:'Held'") && html.includes("passed:'Allowed'") && html.includes("denied:'Blocked'"));
ok('one vocabulary for outcomes (no "auto-passed")', !html.includes('auto-passed') && html.includes('allowed</span>'));
ok('heartbeat reports poll failure', html.includes('reconnecting…'));
ok('error toasts carry the cause', html.includes('errText('));
ok('jargon explained in place (Valiron, tiers, inspection)', html.includes("Decide by the agent's Valiron trust rating") && /title="Valiron trust tier/.test(html) && html.includes('Decode TLS and judge each request') && html.includes('title="${m[2]}"'));
ok('undecoded calls read honestly, not as gibberish', html.includes("'send a '"));
ok('warning/error toasts persist long enough to read', html.includes('4200'));
ok('long hostnames wrap at break opportunities', !html.includes('word-break:break-all') && html.includes('overflow-wrap:anywhere'));
ok('has a favicon (no 404 noise, recognizable tab)', html.includes('rel="icon"'));

// — machine egress: provenance, coverage honesty, and adoption stay explicit —
ok('traffic has provenance group disclosures', html.includes('grouped by provenance') && html.includes('class="lane"') && html.includes("gname={agent:'Agents',app:'Apps',system:'System'}"));
ok('machine coverage uses press-again confirmation', html.includes('data-machine-mode') && html.includes('Press again to enable machine'));
ok('machine learning mode is announced as observe-only', html.includes('Learning mode is observe-only'));
ok('machine rail says fail-open when proxy is down', html.includes('bypassing — fail-open'));
ok('source adoption is inline and two-step', html.includes('data-adopt-source') && html.includes('Press again to adopt'));
ok('spawned-agent evidence chip is visible', html.includes('looks like an agent'));
ok('source ledgers stay factual, not trust-graded', html.includes('facts only · no trust grades') && html.includes('Valiron <b>—</b>'));
ok('machine coverage admits when no capture plane is attached', html.includes('no capture plane attached'));
ok('consent copy never overclaims interception for the watcher tier', html.includes('nothing outside the jail is intercepted or held'));
ok('system-proxy consent admits cooperative apps fail closed', html.includes('those apps lose network until you run keyring machine proxy off'));
ok('rail flags system proxy pointing at a dead proxy', html.includes('halted — system proxy on, proxy down'));
ok('governing no longer claims machine gates are unshipped', !html.includes('no machine holds fire yet'));
ok('governing names its gating semantics', html.includes('Deny refuses, Ask holds'));
ok('machine holds name the app, never dress it as an agent', html.includes("r.provenance==='app'") && html.includes("'An app'"));
ok('rail unmasks a port squatter instead of calling it offline', html.includes('imposter on :') && html.includes('is not KEYRING'));
ok('rail flags state-vs-OS drift on the system proxy claim', html.includes('system proxy set, OS says off'));
ok('consent copy names the VPN limitation of system-proxy capture', html.includes('full-tunnel VPN that owns the default route bypasses this tier'));
ok('default unknown destinations pass and log', html.includes("pol.unknownHost||'log'") && html.includes('Unknown destinations pass and are logged.'));

console.log(`dashboard-a11y: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
