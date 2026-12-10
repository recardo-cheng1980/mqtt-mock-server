'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { fetchPlaneCaPublicKey } = require('../ssh-plane-policy');

test('plane CA lookup uses verified public Vault keys and fails closed', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-ssh-ca-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', path.join(dir, 'tls.key'), '-out', path.join(dir, 'tls.crt')], { stdio: 'ignore' });
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path.join(dir, 'ssh')]);
  const sshKey = fs.readFileSync(path.join(dir, 'ssh.pub'), 'utf8').trim();
  const cert = fs.readFileSync(path.join(dir, 'tls.crt'));
  const requests = [];
  let response = { status: 200, body: sshKey + '\n' };
  const server = https.createServer({ key: fs.readFileSync(path.join(dir, 'tls.key')), cert }, (req, res) => {
    requests.push({ url: req.url, headers: req.headers });
    res.writeHead(response.status);
    res.end(response.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const env = { VAULT_ADDR: `https://127.0.0.1:${server.address().port}`,
    VAULT_SSH_CA_READ_TOKEN: 'expired-token-must-not-be-sent' };
  for (const kind of ['USER', 'HOST']) for (const plane of ['HOST', 'OTNS', 'DMZNS', 'ITNS']) {
    env[`VAULT_SSH_${kind}_MOUNT_${plane}`] = `ssh_${kind.toLowerCase()}_${plane.toLowerCase()}`;
  }
  const trustedRequest = (url, options, cb) => https.request(url, { ...options, ca: cert }, cb);
  for (const kind of ['user', 'host']) for (const plane of ['host', 'otns', 'dmzns', 'itns']) {
    assert.equal(await fetchPlaneCaPublicKey(plane, kind, env, trustedRequest), sshKey);
    assert.equal(requests.at(-1).url, `/v1/ssh_${kind}_${plane}/public_key`);
    assert.equal(requests.at(-1).headers['x-vault-token'], undefined);
  }
  await assert.rejects(fetchPlaneCaPublicKey('host', 'user', env), /self-signed certificate/);
  response = { status: 302, body: '' };
  await assert.rejects(fetchPlaneCaPublicKey('host', 'user', env, trustedRequest), /HTTP 302/);
  response = { status: 503, body: '' };
  await assert.rejects(fetchPlaneCaPublicKey('host', 'user', env, trustedRequest), /HTTP 503/);
  response = { status: 200, body: 'not an SSH key' };
  await assert.rejects(fetchPlaneCaPublicKey('host', 'user', env, trustedRequest), /invalid SSH public key/);
  response = { status: 200, body: 'A'.repeat(16385) };
  await assert.rejects(fetchPlaneCaPublicKey('host', 'user', env, trustedRequest), /too large/);
  assert.throws(() => fetchPlaneCaPublicKey('host', 'user', { ...env, VAULT_SSH_USER_MOUNT_HOST: '../other' }), /Invalid.*mount/);
  assert.throws(() => fetchPlaneCaPublicKey('host', 'user', { ...env, VAULT_ADDR: 'http://localhost' }), /Invalid Vault HTTPS/);
  assert.throws(() => fetchPlaneCaPublicKey('unknown', 'user', env), /Unknown plane/);
});
