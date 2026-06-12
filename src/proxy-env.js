const dotenv = require('./env');

const PROXY_ENV_KEYS = [
  'SLACK_BOT_TOKEN',
  'SLACK_APPROVAL_CHANNEL',
  'SLACK_SIGNING_SECRET',
  'KEYRING_LINK_SECRET',
  'KEYRING_SIGNING_SECRET',
  'KEYRING_DASHBOARD_URL',
  'KEYRING_APPROVAL_TIMEOUT',
  'KEYRING_AUTO_APPROVE',
  'KEYRING_AGENT_ID',
  'VALIRON_ENDPOINT',
  'VALIRON_CHAIN',
  'VALIRON_OPERATOR_KEY',
  'VALIRON_TIMEOUT',
  'VALIRON_SANDBOX_TIMEOUT',
  'VALIRON_CACHE_TTL',
  'VALIRON_POLICY_PROFILE',
  'VALIRON_AUTO_MIN_TIER',
  'VALIRON_AUTO_MAX_RISK',
  'VALIRON_BLOCK_MAX_TIER',
  'VALIRON_BLOCK_RISK',
  'VALIRON_FAIL_OPEN'
];

function quoteDotEnvValue(value) {
  return JSON.stringify(String(value));
}

function proxyEnvPayload(env = process.env) {
  const lines = [];
  for (const key of PROXY_ENV_KEYS) {
    const value = env[key];
    if (value == null || value === '') continue;
    if (String(value).includes('\n')) continue;
    lines.push(`${key}=${quoteDotEnvValue(value)}`);
  }
  return lines.length ? `${lines.join('\n')}\n` : '';
}

function loadProxyEnvFile(env = process.env) {
  if (env.KEYRING_ENV_FILE) dotenv.loadDotEnv(env.KEYRING_ENV_FILE, env);
}

module.exports = { PROXY_ENV_KEYS, proxyEnvPayload, loadProxyEnvFile };
