// GraphQL extractor — decode a GraphQL POST body into the operation the agent is actually running.
// REST extractors can only see `POST /graphql`; the meaningful command (e.g. `serviceDelete`,
// `deploymentRedeploy`) lives in the request body. This pulls out the operation type, the root
// field, and its primary id/name argument so the policy + dashboard gate on the real operation.
//
// Dependency-free: a lightweight tokenizer, not a full GraphQL parser. Returns null for anything
// that isn't a parseable GraphQL request, so the registry falls back to the generic decoder.

// Mutation field names that change/remove state irreversibly -> destructive.
const DESTRUCTIVE = /(delete|destroy|remove|terminate|teardown|purge|drop|revoke|disable|cancel|prune|wipe|reset)/i;

// First `(query|mutation|subscription) [name] [(vars)] { <rootField>`; or a shorthand `{ <rootField>`.
const OP_RE = /\b(query|mutation|subscription)\b\s*([A-Za-z_]\w*)?\s*(?:\([^)]*\))?\s*\{\s*([A-Za-z_]\w*)/i;
const SHORTHAND_RE = /^\s*\{\s*([A-Za-z_]\w*)/;

function bodyText(body) {
  return Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
}

// Pull the first string-literal or variable-resolved argument off the root field call.
function targetOf(query, field, variables) {
  const m = query.match(new RegExp(field.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*\\(([^)]*)\\)'));
  if (m) {
    const args = m[1];
    const lit = args.match(/"([^"]*)"/);
    if (lit) return lit[1];
    const ref = args.match(/\$(\w+)/);
    if (ref && variables && variables[ref[1]] != null && /^(string|number|boolean)$/.test(typeof variables[ref[1]])) {
      return String(variables[ref[1]]);
    }
  }
  // Fall back to the first scalar variable value (often the id the mutation acts on).
  if (variables) {
    for (const k of Object.keys(variables)) {
      const v = variables[k];
      if (/^(string|number)$/.test(typeof v)) return String(v);
    }
  }
  return null;
}

function extract(cli, req) {
  const path = String(req.path || '').split('?')[0];
  if (!/graphql/i.test(path)) return null;            // only GraphQL endpoints
  if (String(req.method || '').toUpperCase() !== 'POST') return null;

  let parsed;
  try { parsed = JSON.parse(bodyText(req.body)); } catch (e) { return null; }
  if (!parsed) return null;
  const op = Array.isArray(parsed) ? parsed[0] : parsed; // first of a batched request
  if (!op || typeof op.query !== 'string') return null;

  const q = op.query;
  let opType = 'query', field = null;
  const m = q.match(OP_RE);
  if (m) { opType = (m[1] || 'query').toLowerCase(); field = m[3]; }
  else { const s = q.match(SHORTHAND_RE); if (s) { opType = 'query'; field = s[1]; } }
  if (!field) return null;

  const risk = opType === 'query' ? 'read' : (DESTRUCTIVE.test(field) ? 'destructive' : 'mutating');
  const target = targetOf(q, field, op.variables);

  return {
    cli,
    action: field,
    target,
    fields: { graphql: true, operation: opType, field, operationName: op.operationName || (m && m[2]) || null },
    risk
  };
}

module.exports = { extract, DESTRUCTIVE };
