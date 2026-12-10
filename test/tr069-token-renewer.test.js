'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { renewTr069Token } = require('../tr069-token-renewer');

test('dedicated token renews over TLS and fails closed for invalid responses or credentials', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tr069-token-renew-'));
  let server;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', 'server.key', '-out', 'server.crt'], { cwd: dir, stdio: 'ignore' });
    const read = name => fs.readFileSync(path.join(dir, name));
    const tokenFile = path.join(dir, 'token'); fs.writeFileSync(tokenFile, 'fixture-token\n', { mode: 0o600 });
    let mode = 'ok', calls = 0;
    server = https.createServer({ key: read('server.key'), cert: read('server.crt') }, (req, res) => {
      calls++;
      assert.equal(req.url, '/v1/auth/token/renew-self');
      assert.equal(req.method, 'POST');
      assert.equal(req.headers['x-vault-token'], 'fixture-token');
      req.resume(); req.on('end', () => {
        if (mode === 'forbidden') { res.writeHead(403); res.end('{}'); return; }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (mode === 'invalid') { res.end('invalid'); return; }
        res.end(JSON.stringify({ auth: { renewable: mode !== 'not-renewable',
          lease_duration: mode === 'short' ? 30 : 2592000, client_token: 'fixture-token' } }));
      });
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const env = { VAULT_ADDR: `https://127.0.0.1:${server.address().port}`, TR069_VAULT_TOKEN_FILE: tokenFile };
    const request = (url, options, callback) => https.request(url, { ...options, ca: read('server.crt') }, callback);
    const first = await renewTr069Token(env, request);
    assert.equal(first, true, `renewal failed after ${calls} server requests`);
    for (mode of ['forbidden', 'not-renewable', 'short', 'invalid']) assert.equal(await renewTr069Token(env, request), false);
    assert.equal(calls, 5);
    fs.chmodSync(tokenFile, 0o644);
    assert.equal(await renewTr069Token(env, request), false);
    assert.equal(calls, 5);
    fs.chmodSync(tokenFile, 0o600);
    env.VAULT_ADDR = 'http://localhost/';
    assert.equal(await renewTr069Token(env, request), false);
    assert.equal(calls, 5);
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
