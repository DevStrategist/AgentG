// Stripe extractor — decode Stripe REST calls into typed actions. Stripe uses form-encoded bodies
// (application/x-www-form-urlencoded). We map the resource collection in the path to an action and
// pull common numeric fields (amount) out of the body.
const READ = new Set(['GET', 'HEAD']);

// /v1/<resource>[/<id>] -> { resource, id }
function parsePath(path) {
  const clean = String(path || '/').split('?')[0].replace(/^\/v1\//, '');
  const [resource, id] = clean.split('/');
  return { resource: resource || '', id: id || null };
}

function parseForm(body) {
  const out = {};
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
  if (!text) return out;
  for (const pair of text.split('&')) {
    const i = pair.indexOf('=');
    if (i === -1) continue;
    const k = decodeURIComponent(pair.slice(0, i));
    const v = decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
    out[k] = v;
  }
  return out;
}

// resource collection -> singular action verb for a write
const ACTION_BY_RESOURCE = { refunds: 'refund', charges: 'charge', payouts: 'payout', transfers: 'transfer' };

function extract(cli, req) {
  const method = String(req.method || 'GET').toUpperCase();
  const { resource, id } = parsePath(req.path);

  if (method === 'DELETE') {
    return { cli, action: `delete:${resource}`, target: id, fields: {}, risk: 'destructive' };
  }
  if (READ.has(method)) {
    return { cli, action: `get:${resource}`, target: id, fields: {}, risk: 'read' };
  }

  // write (POST/PUT/PATCH)
  const form = parseForm(req.body);
  const fields = {};
  if (form.amount != null && form.amount !== '' && !Number.isNaN(Number(form.amount))) fields.amount = Number(form.amount);
  const action = ACTION_BY_RESOURCE[resource] || `write:${resource}`;
  return { cli, action, target: id, fields, risk: 'mutating' };
}

module.exports = { extract };
