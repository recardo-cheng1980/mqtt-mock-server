'use strict';

const { readFileSecure } = require('./tr069-issuer-api');
const { renewTr069Token } = require('./tr069-token-renewer');

function commissionToken(env = process.env) {
  if (env.VAULT_COMMISSION_TOKEN_FILE) {
    const value = readFileSecure(env.VAULT_COMMISSION_TOKEN_FILE, true);
    if (!value || value.length > 4096) throw new Error('invalid commissioning token');
    return value;
  }
  if (!env.VAULT_COMMISSION_TOKEN || env.VAULT_COMMISSION_TOKEN.length > 4096)
    throw new Error('commissioning token is unavailable');
  return env.VAULT_COMMISSION_TOKEN;
}

function renewCommissionToken(env = process.env, request) {
  if (!env.VAULT_COMMISSION_TOKEN_FILE) return Promise.resolve(false);
  return renewTr069Token({ ...env, TR069_VAULT_TOKEN_FILE: env.VAULT_COMMISSION_TOKEN_FILE },
    request, 'IQ9075-Commission-Token-Renewer/1.0');
}

function startCommissionTokenRenewer(env = process.env) {
  if (!env.VAULT_COMMISSION_TOKEN_FILE) return; // Legacy environment tokens are not modified.
  const value = env.VAULT_COMMISSION_RENEW_SECONDS || '21600';
  if (!/^[0-9]+$/.test(value) || Number(value) < 300 || Number(value) > 86400) {
    console.error('[commission-renew] invalid renewal interval'); return;
  }
  const tick = async () => {
    if (await renewCommissionToken(env)) console.log('[commission-renew] token renewed');
    else console.error('[commission-renew] token renewal failed');
    const timer = setTimeout(tick, Number(value) * 1000); timer.unref();
  };
  void tick();
}

module.exports = { commissionToken, renewCommissionToken, startCommissionTokenRenewer };
