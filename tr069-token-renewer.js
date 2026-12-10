'use strict';

const https = require('node:https');
const { readFileSecure } = require('./tr069-issuer-api');

// Only the dedicated issuer token can renew itself. Never log its value or
// the Vault response, which may contain credentials.
function renewTr069Token(env = process.env, request = https.request, userAgent = 'IQ9075-TR069-Token-Renewer/1.0') {
  return new Promise((resolve) => {
    let origin, token;
    try {
      origin = new URL(env.VAULT_ADDR || '');
      if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search ||
          origin.hash || origin.pathname !== '/' || !origin.hostname) throw new Error('invalid Vault origin');
      token = readFileSecure(env.TR069_VAULT_TOKEN_FILE, true);
      if (!token || token.length > 4096) throw new Error('invalid token');
    } catch (_) { resolve(false); return; }
    const body = '{}';
    let settled = false, total = 0, deadline;
    const chunks = [];
    const finish = (ok) => { if (!settled) { settled = true; clearTimeout(deadline); resolve(ok); } };
    let req;
    try {
      req = request(new URL('/v1/auth/token/renew-self', origin), { method: 'POST', headers: {
        'X-Vault-Token': token, 'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body), 'User-Agent': userAgent
      } }, (response) => {
        response.on('data', (chunk) => {
          total += chunk.length;
          if (total > 65536) req.destroy(); else chunks.push(chunk);
        });
        response.on('end', () => {
          try {
            const result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            finish(response.statusCode === 200 && result.auth && result.auth.renewable === true &&
              Number.isSafeInteger(result.auth.lease_duration) && result.auth.lease_duration >= 86400);
          } catch (_) { finish(false); }
        });
        response.on('error', () => finish(false));
        response.on('aborted', () => finish(false));
      });
    } catch (_) { resolve(false); return; }
    deadline = setTimeout(() => { req.destroy(); finish(false); }, 15000);
    req.setTimeout(15000, () => { req.destroy(); finish(false); });
    req.on('error', () => finish(false));
    req.end(body);
  });
}

function startTr069TokenRenewer(env = process.env) {
  const value = env.TR069_ISSUER_RENEW_SECONDS || '21600';
  if (!/^[0-9]+$/.test(value) || Number(value) < 300 || Number(value) > 86400) {
    console.error('[tr069-renew] invalid renewal interval');
    return;
  }
  const interval = Number(value) * 1000;
  const tick = async () => {
    const renewed = await renewTr069Token(env);
    if (!renewed) console.error('[tr069-renew] issuer token renewal failed');
    else console.log('[tr069-renew] issuer token renewed');
    const timer = setTimeout(tick, interval);
    timer.unref();
  };
  void tick();
}

module.exports = { renewTr069Token, startTr069TokenRenewer };
