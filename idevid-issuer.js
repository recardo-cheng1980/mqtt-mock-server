'use strict';

const crypto = require('node:crypto');
const https = require('node:https');
const { readFileSecure } = require('./tr069-issuer-api');

function issuerToken(env = process.env) {
  if (env.VAULT_IDEVID_PKI_TOKEN_FILE) {
    const value = readFileSecure(env.VAULT_IDEVID_PKI_TOKEN_FILE, true);
    if (!value || value.length > 4096) throw new Error('invalid IDevID issuer token');
    return value;
  }
  if (!env.VAULT_IDEVID_PKI_TOKEN || env.VAULT_IDEVID_PKI_TOKEN.length > 4096)
    throw new Error('IDevID issuer token is unavailable');
  return env.VAULT_IDEVID_PKI_TOKEN;
}

function seconds(value) {
  if (typeof value !== 'string' || !value) throw new Error('invalid IDevID TTL');
  if (/^[0-9]+$/.test(value)) {
    const n = Number(value);
    if (Number.isSafeInteger(n) && n > 0) return n;
    throw new Error('invalid IDevID TTL');
  }
  let total = 0, consumed = '';
  for (const match of value.matchAll(/([0-9]+)(h|m|s)/g)) {
    consumed += match[0];
    total += Number(match[1]) * ({ h: 3600, m: 60, s: 1 })[match[2]];
  }
  if (consumed !== value || !Number.isSafeInteger(total) || total <= 0)
    throw new Error('invalid IDevID TTL');
  return total;
}

function boundedTtl(configured, issuerPem, trustedRoots, now = Date.now()) {
  const issuer = new crypto.X509Certificate(issuerPem);
  if (!issuer.ca || !Array.isArray(trustedRoots) ||
      !trustedRoots.some(root => root.raw.equals(issuer.raw)))
    throw new Error('IDevID issuer does not match broker trust');
  const remaining = Math.floor((Date.parse(issuer.validTo) - now) / 1000) - 86400;
  if (!Number.isSafeInteger(remaining) || remaining <= 0 ||
      Date.parse(issuer.validFrom) > now) throw new Error('IDevID issuer is expired or has insufficient lifetime');
  return `${Math.min(seconds(configured), remaining)}s`;
}

function fetchIssuer(vault, mount, request = https.request) {
  const origin = new URL(vault || '');
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search ||
      origin.hash || origin.pathname !== '/' || !origin.hostname || !/^[A-Za-z0-9_-]+$/.test(mount))
    throw new Error('invalid Vault issuer endpoint');
  return new Promise((resolve, reject) => {
    let total = 0, done = false, timer;
    const chunks = [];
    const finish = (err, value) => { if (!done) { done = true; clearTimeout(timer); err ? reject(err) : resolve(value); } };
    const req = request(new URL(`/v1/${mount}/ca/pem`, origin), {
      method: 'GET', headers: { 'User-Agent': 'IQ9075-IDevID-Issuer/1.0' }
    }, res => {
      res.on('data', chunk => { total += chunk.length; if (total > 65536) req.destroy(); else chunks.push(chunk); });
      res.on('end', () => res.statusCode === 200 && total > 0 && total <= 65536
        ? finish(null, Buffer.concat(chunks).toString('utf8')) : finish(new Error('IDevID issuer CA unavailable')));
      res.on('error', () => finish(new Error('IDevID issuer CA request failed')));
      res.on('aborted', () => finish(new Error('IDevID issuer CA request aborted')));
    });
    timer = setTimeout(() => { req.destroy(); finish(new Error('IDevID issuer CA request timed out')); }, 15000);
    req.setTimeout(15000, () => { req.destroy(); finish(new Error('IDevID issuer CA request timed out')); });
    req.on('error', () => finish(new Error('IDevID issuer CA request failed')));
    req.end();
  });
}

module.exports = { issuerToken, seconds, boundedTtl, fetchIssuer };
