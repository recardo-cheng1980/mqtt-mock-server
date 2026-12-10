'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { createTr069IssuerHandler } = require('../tr069-issuer-api');

test('TR-069 issuance validates identity, chain and durable replay fence', { timeout: 30000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tr069-issuer-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  const read = (name) => fs.readFileSync(path.join(dir, name), 'utf8');
  let server;
  try {
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out', 'root.crt',
      '-days', '3615', '-subj', '/CN=Test Root', '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    run('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', 'client.key');
    const makeCsr = (serial, service = 'tr069') => {
      const cn = `kms-${serial}.tr069-client.csyang.org`;
      const san = `subjectAltName=DNS:${cn},URI:urn:wnc:device:IQ9075-${serial}:service:${service}`;
      run('req', '-new', '-key', 'client.key', '-out', `csr-${serial}-${service}.pem`, '-subj', `/CN=${cn}`, '-addext', san);
      return read(`csr-${serial}-${service}.pem`);
    };
    for (const name of ['operator', 'token']) {
      fs.writeFileSync(path.join(dir, name), `fixture-${name}-secret-0123456789-abcdefghij`, { mode: 0o600 });
      fs.chmodSync(path.join(dir, name), 0o600);
    }
    fs.chmodSync(path.join(dir, 'root.crt'), 0o644);
    fs.mkdirSync(path.join(dir, 'state'), { mode: 0o700 });
    const env = { VAULT_ADDR:'https://vault.example', TR069_VAULT_PKI_MOUNT:'pki', TR069_VAULT_PKI_ROLE:'tr069-bootstrap',
      TR069_CLIENT_DOMAIN:'tr069-client.csyang.org', TR069_CLIENT_CA_FILE:path.join(dir,'root.crt'),
      TR069_CLIENT_CA_SHA256:new crypto.X509Certificate(read('root.crt')).fingerprint256,
      TR069_OPERATOR_KEY_FILE:path.join(dir,'operator'), TR069_VAULT_TOKEN_FILE:path.join(dir,'token'),
      TR069_ISSUER_STATE_DIR:path.join(dir,'state') };
    let calls = 0, mode = 'valid';
    const sign = async (config, payload) => {
      calls++;
      assert.equal(payload.ttl, '86400h');
      const device = payload.common_name.split('.')[0];
      fs.writeFileSync(path.join(dir, `${device}.csr`), payload.csr);
      const uri = mode === 'bad-san' ? payload.uri_sans.replace(':tr069', ':mqtt') : payload.uri_sans;
      fs.writeFileSync(path.join(dir, `${device}.ext`), `extendedKeyUsage=clientAuth\nsubjectAltName=DNS:${payload.common_name},URI:${uri}\n`);
      run('x509','-req','-in',`${device}.csr`,'-CA','root.crt','-CAkey','root.key','-CAcreateserial',
        '-out',`${device}.crt`,'-days',mode === 'short' ? '1' : '3600','-extfile',`${device}.ext`);
      const certificate = read(`${device}.crt`);
      const serial = new crypto.X509Certificate(certificate).serialNumber.match(/.{1,2}/g).join(':');
      return { certificate, ca_chain: [read('root.crt')], serial_number: mode === 'bad-serial' ? '01:02' : serial };
    };
    const app = express(); app.post('/api/:deviceId', express.json({ limit: '16kb' }), createTr069IssuerHandler(env, sign));
    server = await new Promise(resolve => { const s=app.listen(0,'127.0.0.1',()=>resolve(s)); });
    const url = `http://127.0.0.1:${server.address().port}/api/`;
    const post = async (serial, csr, key = 'fixture-operator-secret-0123456789-abcdefghij') => fetch(url+`kms-${serial}`, { method:'POST',
      headers:{'Content-Type':'application/json','X-TR069-Issue-Key':key}, body:JSON.stringify({csr}) });
    const csr123 = makeCsr('123');
    assert.equal((await post('123', csr123, 'wrong')).status, 403);
    assert.equal((await post('123', 'invalid')).status, 400);
    assert.equal((await post('123', makeCsr('123', 'mqtt'))).status, 400);
    assert.equal(calls, 0);
    const issued = await post('123', csr123);
    assert.equal(issued.status, 200);
    assert.match((await issued.json()).certificate, /BEGIN CERTIFICATE/);
    assert.equal((await post('123', csr123)).status, 409);
    assert.equal(calls, 1);
    mode = 'bad-san';
    const csr124 = makeCsr('124');
    assert.equal((await post('124', csr124)).status, 503);
    assert.equal((await post('124', csr124)).status, 409);
    mode = 'short';
    assert.equal((await post('125', makeCsr('125'))).status, 503);
    mode = 'bad-serial';
    const csr126 = makeCsr('126');
    assert.equal((await post('126', csr126)).status, 503);
    assert.equal((await post('126', csr126)).status, 409);
    env.TR069_CLIENT_CA_SHA256 = '0'.repeat(64);
    assert.equal((await post('127', makeCsr('127'))).status, 503);
    assert.equal(calls, 4);
    const records = fs.readdirSync(path.join(dir, 'state')).map(name => read(`state/${name}`)).join('\n');
    assert.doesNotMatch(records, /fixture-operator-secret|fixture-token-secret|BEGIN PRIVATE KEY/);
    assert.match(records, /"state":"pending"/);
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, { recursive:true, force:true });
  }
});
