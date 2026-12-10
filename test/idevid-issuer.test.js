'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { issuerToken, seconds, boundedTtl, fetchIssuer } = require('../idevid-issuer');
const { renewIdevidToken } = require('../idevid-token-renewer');

test('IDevID token, issuer pin, TTL and renewal are scoped and fail safely', { timeout: 30000 }, async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'idevid-issuer-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = args => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  for (const name of ['issuer', 'other']) {
    run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '5',
      '-subj', `/CN=${name}`, '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', `${name}.key`, '-out', `${name}.crt`]);
  }
  const read = name => fs.readFileSync(path.join(dir, name));
  const ca = new crypto.X509Certificate(read('issuer.crt'));
  const other = new crypto.X509Certificate(read('other.crt'));
  const token = path.join(dir, 'token');
  fs.writeFileSync(token, 'fixture-token\n', { mode: 0o600 });
  assert.equal(issuerToken({ VAULT_IDEVID_PKI_TOKEN_FILE: token, VAULT_IDEVID_PKI_TOKEN: 'legacy' }), 'fixture-token');
  assert.equal(issuerToken({ VAULT_IDEVID_PKI_TOKEN: 'legacy' }), 'legacy');
  assert.throws(() => issuerToken({ VAULT_IDEVID_PKI_TOKEN_FILE: path.join(dir, 'missing'), VAULT_IDEVID_PKI_TOKEN: 'legacy' }));
  fs.chmodSync(token, 0o644); assert.throws(() => issuerToken({ VAULT_IDEVID_PKI_TOKEN_FILE: token }));
  fs.chmodSync(token, 0o600);
  const link = path.join(dir, 'link'); fs.symlinkSync(token, link);
  assert.throws(() => issuerToken({ VAULT_IDEVID_PKI_TOKEN_FILE: link }));
  assert.equal(seconds('2h30m10s'), 9010);
  for (const value of ['', '0h', '1d', '-1h', '2hgarbage']) assert.throws(() => seconds(value));
  assert.equal(boundedTtl('1h', ca.toString(), [ca]), '3600s');
  const cap = Number(boundedTtl('87600h', ca.toString(), [ca]).slice(0, -1));
  assert.ok(cap > 3 * 86400 && cap < 5 * 86400);
  assert.throws(() => boundedTtl('1h', ca.toString(), [other]));
  assert.throws(() => boundedTtl('1h', ca.toString(), [ca], Date.parse(ca.validTo)));
  assert.throws(() => boundedTtl('1h', ca.toString(), [ca], Date.parse(ca.validFrom) - 1000));

  let mode = 'ok', seen = [];
  const server = https.createServer({ key: read('issuer.key'), cert: read('issuer.crt') }, (req, res) => {
    seen.push({ path: req.url, token: req.headers['x-vault-token'], agent: req.headers['user-agent'] });
    req.resume(); req.on('end', () => {
      if (mode === 'failure') return res.writeHead(503).end();
      if (req.url === '/v1/pki_idevid/ca/pem') return res.end(read('issuer.crt'));
      if (req.url === '/v1/auth/token/renew-self') return res.end(JSON.stringify({ auth: { renewable: true, lease_duration: 2592000 } }));
      res.writeHead(404).end();
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const origin = `https://127.0.0.1:${server.address().port}`;
  const request = (url, options, callback) => https.request(url, { ...options, ca: read('issuer.crt') }, callback);
  assert.equal((await fetchIssuer(origin, 'pki_idevid', request)).trim(), read('issuer.crt').toString().trim());
  assert.equal(seen[0].token, undefined);
  assert.equal(await renewIdevidToken({ VAULT_ADDR: origin, VAULT_IDEVID_PKI_TOKEN_FILE: token }, request), true);
  assert.equal(seen[1].token, 'fixture-token');
  assert.equal(seen[1].agent, 'IQ9075-IDevID-Token-Renewer/1.0');
  mode = 'failure';
  await assert.rejects(fetchIssuer(origin, 'pki_idevid', request));
  assert.equal(await renewIdevidToken({ VAULT_ADDR: origin, VAULT_IDEVID_PKI_TOKEN_FILE: token }, request), false);
  assert.equal(await renewIdevidToken({ VAULT_ADDR: origin }, request), false);
});
