'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { commissionToken, renewCommissionToken } = require('../commission-token');

test('commissioning token is private, renewable and separate from the legacy token', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'commission-token-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', 'server.key', '-out', 'server.crt'], { cwd: dir, stdio: 'ignore' });
  const read = name => fs.readFileSync(path.join(dir, name));
  const token = path.join(dir, 'token');
  fs.writeFileSync(token, 'fixture-file-token\n', { mode: 0o600 });
  assert.equal(commissionToken({VAULT_COMMISSION_TOKEN_FILE: token, VAULT_COMMISSION_TOKEN: 'legacy'}), 'fixture-file-token');
  assert.equal(commissionToken({VAULT_COMMISSION_TOKEN: 'legacy'}), 'legacy');
  assert.throws(() => commissionToken({}));
  assert.throws(() => commissionToken({VAULT_COMMISSION_TOKEN_FILE: path.join(dir, 'missing'), VAULT_COMMISSION_TOKEN: 'legacy'}));
  fs.chmodSync(token, 0o644);
  assert.throws(() => commissionToken({VAULT_COMMISSION_TOKEN_FILE: token}));
  fs.chmodSync(token, 0o600);
  const link = path.join(dir, 'link'); fs.symlinkSync(token, link);
  assert.throws(() => commissionToken({VAULT_COMMISSION_TOKEN_FILE: link}));
  let calls = 0, status = 200;
  const server = https.createServer({key: read('server.key'), cert: read('server.crt')}, (req, res) => {
    calls++;
    assert.equal(req.url, '/v1/auth/token/renew-self');
    assert.equal(req.headers['x-vault-token'], 'fixture-file-token');
    assert.equal(req.headers['user-agent'], 'IQ9075-Commission-Token-Renewer/1.0');
    req.resume(); req.on('end', () => res.writeHead(status).end(JSON.stringify({auth: {renewable: true, lease_duration: 2592000}})));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const env = {VAULT_ADDR: `https://127.0.0.1:${server.address().port}`, VAULT_COMMISSION_TOKEN_FILE: token};
  const request = (url, options, callback) => https.request(url, {...options, ca: read('server.crt')}, callback);
  assert.equal(await renewCommissionToken(env, request), true);
  status = 403;
  assert.equal(await renewCommissionToken(env, request), false);
  assert.equal(await renewCommissionToken({VAULT_ADDR: env.VAULT_ADDR, VAULT_COMMISSION_TOKEN: 'legacy'}, request), false);
  fs.chmodSync(token, 0o644);
  assert.equal(await renewCommissionToken(env, request), false);
  assert.equal(calls, 2);
});
