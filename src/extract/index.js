// Extractor registry. Dispatch a parsed request to the CLI-specific extractor when one exists,
// otherwise fall back to the generic decoder. Always returns a descriptor (never null), so the
// policy engine always has something to decide on.
const generic = require('./generic');
const graphql = require('./graphql');

// CLI-specific extractors are registered here as they land. Each exports extract(cli, req).
const REGISTRY = {
  'stripe': require('./stripe'),
  'aws': require('./aws'),
};

function extract(cli, req) {
  const specific = REGISTRY[cli];
  if (specific) {
    try {
      const d = specific.extract(cli, req);
      if (d) return d;
    } catch (e) { /* fall through on any decode error */ }
  }
  // GraphQL endpoints carry the real operation in the body — decode it for any CLI before
  // falling back to the host/path-level generic descriptor.
  if (/graphql/i.test(req.path || '')) {
    try {
      const d = graphql.extract(cli, req);
      if (d) return d;
    } catch (e) { /* fall through to generic */ }
  }
  return generic.extract(cli, req);
}

module.exports = { extract, REGISTRY };
