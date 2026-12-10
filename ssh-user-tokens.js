'use strict';

const { readFileSecure } = require('./tr069-issuer-api');
const { renewTr069Token } = require('./tr069-token-renewer');

const ROLES = Object.freeze(['HOST_ADMIN', 'AUDITOR', 'OT_ADMIN', 'OT_OPERATOR', 'DMZ_ADMIN', 'IT_ADMIN']);

function userSigningToken(env, tokenEnv) {
  if (!ROLES.some(role => tokenEnv === `VAULT_SSH_USER_TOKEN_${role}`)) throw new Error('invalid SSH signing role');
  const file = env[`${tokenEnv}_FILE`];
  const token = file ? readFileSecure(file, true) : env[tokenEnv];
  if (typeof token !== 'string' || !token || token.length > 4096 || /[\r\n]/.test(token))
    throw new Error('SSH signing token unavailable');
  return token;
}

function renewUserToken(env, role, request) {
  if (!ROLES.includes(role)) return Promise.resolve(false);
  const file = env[`VAULT_SSH_USER_TOKEN_${role}_FILE`];
  if (!file) return Promise.resolve(false);
  return renewTr069Token({ ...env, TR069_VAULT_TOKEN_FILE: file }, request,
    'IQ9075-SSH-User-Token-Renewer/1.0');
}

function startUserTokenRenewer(env = process.env) {
  const roles = ROLES.filter(role => env[`VAULT_SSH_USER_TOKEN_${role}_FILE`]);
  if (!roles.length) return;
  const value = env.VAULT_SSH_USER_RENEW_SECONDS || '21600';
  if (!/^[0-9]+$/.test(value) || Number(value) < 300 || Number(value) > 86400) {
    console.error('[ssh-user-renew] invalid renewal interval'); return;
  }
  const tick = async () => {
    for (const role of roles) {
      if (await renewUserToken(env, role)) console.log(`[ssh-user-renew] ${role} token renewed`);
      else console.error(`[ssh-user-renew] ${role} token renewal failed`);
    }
    const timer = setTimeout(tick, Number(value) * 1000); timer.unref();
  };
  void tick();
}

module.exports = { ROLES, userSigningToken, renewUserToken, startUserTokenRenewer };
