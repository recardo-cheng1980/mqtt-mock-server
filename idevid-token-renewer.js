'use strict';

const { renewTr069Token } = require('./tr069-token-renewer');

function renewIdevidToken(env = process.env, request) {
  if (!env.VAULT_IDEVID_PKI_TOKEN_FILE) return Promise.resolve(false);
  return renewTr069Token({ ...env, TR069_VAULT_TOKEN_FILE: env.VAULT_IDEVID_PKI_TOKEN_FILE },
    request, 'IQ9075-IDevID-Token-Renewer/1.0');
}

function startIdevidTokenRenewer(env = process.env) {
  if (!env.VAULT_IDEVID_PKI_TOKEN_FILE) return; // Legacy environment tokens are not modified.
  const value = env.VAULT_IDEVID_RENEW_SECONDS || '21600';
  if (!/^[0-9]+$/.test(value) || Number(value) < 300 || Number(value) > 86400) {
    console.error('[idevid-renew] invalid renewal interval'); return;
  }
  const tick = async () => {
    if (await renewIdevidToken(env)) console.log('[idevid-renew] issuer token renewed');
    else console.error('[idevid-renew] issuer token renewal failed');
    const timer = setTimeout(tick, Number(value) * 1000); timer.unref();
  };
  void tick();
}

module.exports = { renewIdevidToken, startIdevidTokenRenewer };
