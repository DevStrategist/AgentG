function resolveInvokingUser(env = process.env, fallback = () => null) {
  if (env.SUDO_USER && env.SUDO_USER !== 'root') return env.SUDO_USER;
  if (env.USER && env.USER !== 'root') return env.USER;
  if (env.LOGNAME && env.LOGNAME !== 'root') return env.LOGNAME;
  return fallback();
}

function bootstrapInvocation(script, invoker, alreadyRoot) {
  if (alreadyRoot) {
    return { cmd: 'bash', args: [script], env: { ...process.env, SUDO_USER: invoker } };
  }
  return { cmd: 'sudo', args: [`SUDO_USER=${invoker}`, 'bash', script], env: process.env };
}

module.exports = { resolveInvokingUser, bootstrapInvocation };
