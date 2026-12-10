'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { createTr069ClientPolicyHandler } = require('../tr069-client-policy-api');

test('certificate policy API accepts only correctly scoped trusted clients', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tr069-policy-api-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  const read = (name) => fs.readFileSync(path.join(dir, name), 'utf8');
  let server;
  try {
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out', 'root.crt',
      '-days', '2', '-subj', '/CN=Test Root', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    run('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', 'client.key');
    const issue = (name, service) => {
      const cn = `kms-123.${service}-client.csyang.org`;
      const uri = `urn:wnc:device:IQ9075-123:service:${service}`;
      run('req', '-new', '-key', 'client.key', '-out', `${name}.csr`, '-subj', `/CN=${cn}`);
      fs.writeFileSync(path.join(dir, `${name}.ext`), `basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:${cn},URI:${uri}\n`);
      run('x509', '-req', '-in', `${name}.csr`, '-CA', 'root.crt', '-CAkey', 'root.key', '-CAcreateserial',
        '-out', `${name}.crt`, '-days', '1', '-extfile', `${name}.ext`);
      return read(`${name}.crt`);
    };
    const client = issue('tr069', 'tr069'), wrong = issue('mqtt', 'mqtt');
    const rootPath = path.join(dir, 'root.crt'); fs.chmodSync(rootPath, 0o644);
    const env = { TR069_CLIENT_CA_FILE: rootPath,
      TR069_CLIENT_CA_SHA256: new X509Certificate(read('root.crt')).fingerprint256,
      TR069_CLIENT_DOMAIN: 'tr069-client.csyang.org' };
    const app = express(); app.get('/policy', createTr069ClientPolicyHandler(env));
    server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    const url = `http://127.0.0.1:${server.address().port}/policy`;
    const check = async (pem) => (await fetch(url, { headers: pem === null ? {} : { 'X-Client-Cert': encodeURIComponent(pem) } })).status;
    assert.equal(await check(client), 204);
    assert.equal(await check(wrong), 403);
    assert.equal(await check(null), 403);
    assert.equal(await check('bad pem'), 403);
    env.TR069_CLIENT_CA_SHA256 = '0'.repeat(64);
    assert.equal(await check(client), 503);
    env.TR069_CLIENT_CA_SHA256 = new X509Certificate(read('root.crt')).fingerprint256;
    fs.chmodSync(rootPath, 0o666);
    assert.equal(await check(client), 503);
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
