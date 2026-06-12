// Generic extractor — the fallback for any CLI without a dedicated decoder. Risk comes from the
// HTTP verb; the action is "<METHOD> <pathname>" with the query string stripped for readability.
const READ = new Set(['GET', 'HEAD', 'OPTIONS']);
const DESTRUCTIVE = new Set(['DELETE']);

function riskForMethod(method) {
  const m = String(method || '').toUpperCase();
  if (READ.has(m)) return 'read';
  if (DESTRUCTIVE.has(m)) return 'destructive';
  return 'mutating'; // POST/PUT/PATCH/etc.
}

function pathname(p) {
  const s = String(p || '/');
  const q = s.indexOf('?');
  return q === -1 ? s : s.slice(0, q);
}

function extract(cli, req) {
  const method = String(req.method || 'GET').toUpperCase();
  return {
    cli,
    action: `${method} ${pathname(req.path)}`,
    target: pathname(req.path),
    fields: {},
    risk: riskForMethod(method)
  };
}

module.exports = { extract, riskForMethod };
