'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { test } = require('node:test');

test('real server returns Vault public keys for all plane CA routes', { timeout: 30000 }, async t => {
  const src = path.resolve(__dirname, '..');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-plane-server-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const name of ['mqtt.js', 'mqtt-client-trust.js', 'mqtt-service-policy.js', 'mqtt-revocation.js', 'service-rotation.js', 'service-certificate-policy.js',
    'tr069-client-policy-api.js', 'tr069-issuer-api.js', 'tr069-token-renewer.js', 'idevid-issuer.js', 'idevid-token-renewer.js', 'commission-token.js', 'operational-client-ca.pem',
    'log-tail.js', 'ssh-sign-policy.js', 'ssh-plane-policy.js', 'ssh-user-tokens.js', 'clamav-api.js', 'commission-readiness.js', 'package.json']) {
    fs.copyFileSync(path.join(src, name), path.join(dir, name));
  }
  fs.symlinkSync(path.join(src, 'node_modules'), path.join(dir, 'node_modules'), 'dir');
  fs.mkdirSync(path.join(dir, 'certs'));
  const tlsKey = path.join(dir, 'certs', 'privkey.pem');
  const tlsCert = path.join(dir, 'certs', 'fullchain.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', tlsKey, '-out', tlsCert], { stdio: 'ignore' });
  for (const name of ['root-ca.crt', 'intermediate-ca.crt']) fs.copyFileSync(tlsCert, path.join(dir, 'certs', name));
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path.join(dir, 'ssh')]);
  const publicKey = fs.readFileSync(path.join(dir, 'ssh.pub'), 'utf8').trim();
  const seen = [];
  const vault = https.createServer({ key: fs.readFileSync(tlsKey), cert: fs.readFileSync(tlsCert) }, (req, res) => {
    seen.push(req.url);
    if (req.headers['x-vault-token']) return res.writeHead(500).end();
    res.end(publicKey + '\n');
  });
  await new Promise(resolve => vault.listen(0, '127.0.0.1', resolve));
  t.after(() => vault.close());
  const reserve = http.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port;
  await new Promise(resolve => reserve.close(resolve));
  const shim = path.join(dir, 'listen.js');
  fs.writeFileSync(shim, `const net=require('node:net'); const original=net.Server.prototype.listen;
net.Server.prototype.listen=function(...args){if(typeof args[0]==='number'){args[0]=args[0]===3000?Number(process.env.TEST_HTTP_PORT):0;if(typeof args[1]==='function')args.splice(1,0,'127.0.0.1');else args[1]='127.0.0.1';}return original.apply(this,args)};\n`);
  const env = { PATH: process.env.PATH, HOME: dir, NODE_OPTIONS: `--require=${shim}`,
    NODE_EXTRA_CA_CERTS: tlsCert, TEST_HTTP_PORT: String(port),
    VAULT_ADDR: `https://127.0.0.1:${vault.address().port}`, VAULT_SSH_CA_READ_TOKEN: 'expired-token' };
  for (const kind of ['USER', 'HOST']) for (const plane of ['HOST', 'OTNS', 'DMZNS', 'ITNS']) {
    env[`VAULT_SSH_${kind}_MOUNT_${plane}`] = `ssh_${kind.toLowerCase()}_${plane.toLowerCase()}`;
  }
  const child = spawn(process.execPath, [path.join(dir, 'mqtt.js')], { cwd: dir, env, stdio: 'ignore' });
  t.after(() => { if (child.exitCode === null) child.kill('SIGTERM'); });
  const base = `http://127.0.0.1:${port}`;
  for (let n = 0; n < 100; n++) {
    if (child.exitCode !== null) throw new Error(`server exited ${child.exitCode}`);
    try { if ((await fetch(base + '/version')).ok) break; } catch (_) {}
    if (n === 99) throw new Error('server did not start');
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  for (const kind of ['user', 'host']) for (const plane of ['host', 'otns', 'dmzns', 'itns']) {
    const res = await fetch(`${base}/api/ssh-${kind}-ca-pubkey/${plane}`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: 'ok', kind, plane, mount: `ssh_${kind}_${plane}`, public_key: publicKey });
  }
  assert.equal(seen.length, 8);
  child.kill('SIGTERM');
  await new Promise(resolve => child.once('exit', resolve));
});
