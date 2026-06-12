// Valiron HTTP client query construction.
let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

(async () => {
  const oldFetch = global.fetch;
  const oldEndpoint = process.env.VALIRON_ENDPOINT;
  const oldChain = process.env.VALIRON_CHAIN;
  let seenUrl = null;

  process.env.VALIRON_ENDPOINT = 'https://valiron.test';
  process.env.VALIRON_CHAIN = 'ethereum';
  delete require.cache[require.resolve('../src/valiron')];
  global.fetch = async (url) => {
    seenUrl = String(url);
    return {
      ok: true,
      status: 200,
      headers: { get: () => null },
      text: async () => JSON.stringify({ agentId: '25459', routing: { finalRoute: 'prod' } })
    };
  };

  try {
    const valiron = require('../src/valiron');
    await valiron.trustLookup('25459', { chain: undefined, force: true });
    ok('trust lookup preserves default chain when chain option is undefined',
      seenUrl && seenUrl.includes('chain=ethereum'));
  } finally {
    global.fetch = oldFetch;
    if (oldEndpoint == null) delete process.env.VALIRON_ENDPOINT; else process.env.VALIRON_ENDPOINT = oldEndpoint;
    if (oldChain == null) delete process.env.VALIRON_CHAIN; else process.env.VALIRON_CHAIN = oldChain;
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
