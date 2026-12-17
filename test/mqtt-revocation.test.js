'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { execFileSync } = require('node:child_process');
const { MqttRevocation, validateCrl, serial } = require('../mqtt-revocation');
const { parseRoot } = require('../service-certificate-policy');
const { clientPublishAllowed, forwardAllowed } = require('../commission-readiness');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mqtt-revocation-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  const read = name => fs.readFileSync(path.join(dir, name), 'utf8');
  for (const name of ['root', 'factory']) run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key',
    '-out', name + '.crt', '-days', '30', '-subj', '/CN=' + name, '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  fs.mkdirSync(path.join(dir, 'newcerts')); fs.writeFileSync(path.join(dir, 'index'), '');
  fs.writeFileSync(path.join(dir, 'serial'), '01\n'); fs.writeFileSync(path.join(dir, 'crlnumber'), '01\n');
  fs.writeFileSync(path.join(dir, 'ca.conf'), `[ca]\ndefault_ca=issuer\n[issuer]\ndir=${dir}\ndatabase=$dir/index\nnew_certs_dir=$dir/newcerts\ncertificate=$dir/root.crt\nprivate_key=$dir/root.key\nserial=$dir/serial\ncrlnumber=$dir/crlnumber\ndefault_md=sha256\ndefault_days=2\ndefault_crl_days=2\nunique_subject=no\npolicy=names\ncopy_extensions=copy\n[names]\ncommonName=supplied\n`);
  const certificates = new Map();
  function issue(name, device = '123', service = 'mqtt', server = false) {
    const cn = server ? 'localhost' : `kms-${device}.${service}-client.example`;
    run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + cn);
    fs.writeFileSync(path.join(dir, name + '.ext'), `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=${server ? 'serverAuth' : 'clientAuth'}\nsubjectAltName=DNS:${cn}${server ? '' : `,URI:urn:wnc:device:IQ9075-${device}:service:${service}`}\n`);
    run('ca', '-batch', '-config', 'ca.conf', '-in', name + '.csr', '-out', name + '.crt', '-notext', '-extfile', name + '.ext');
    const pem = read(name + '.crt'), number = serial(new crypto.X509Certificate(pem).serialNumber);
    certificates.set(number, { pem, name }); return number;
  }
  const old = issue('old'), replacement = issue('replacement'), foreign = issue('foreign', '124'), otherService = issue('tr069', '123', 'tr069');
  issue('server', '123', 'mqtt', true);
  run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'factory-client.key', '-out', 'factory-client.csr', '-subj', '/CN=kms-123.provision.example');
  fs.writeFileSync(path.join(dir, 'factory.ext'), 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n');
  run('x509', '-req', '-in', 'factory-client.csr', '-CA', 'factory.crt', '-CAkey', 'factory.key', '-CAcreateserial', '-out', 'factory-client.crt', '-days', '2', '-extfile', 'factory.ext');
  const factory = serial(new crypto.X509Certificate(read('factory-client.crt')).serialNumber);
  certificates.set(factory, { pem: read('factory-client.crt'), name: 'factory-client' });
  const crl = () => { run('ca', '-config', 'ca.conf', '-gencrl', '-out', 'crl.pem'); return read('crl.pem'); };
  let currentCrl = crl(), posts = 0, failAfterRevoke = false, unavailable = false;
  const revoked = new Set(), sent = [];
  const root = parseRoot(read('root.crt'));
  const config = { directory: path.join(dir, 'state'), domain: 'mqtt-client.example', root, interval: 300, operatorKey: 'a'.repeat(64), env: {} };
  fs.mkdirSync(config.directory, { mode: 0o700 });
  const hooks = { publish: async (device, kind, body) => sent.push({ device, kind, body }), request: async (method, route, body) => {
    if (unavailable) throw new Error('fixture unavailable');
    if (route.startsWith('cert/')) {
      const cert = certificates.get(serial(route.slice(5))); if (!cert) throw new Error('unknown certificate');
      return JSON.stringify({ data: { certificate: cert.pem } });
    }
    if (route === 'crl/pem') return currentCrl;
    if (route === 'crl/rotate') { currentCrl = crl(); return '{}'; }
    if (route === 'revoke') {
      posts++; const number = serial(body.serial_number);
      if (!revoked.has(number)) { run('ca', '-config', 'ca.conf', '-revoke', certificates.get(number).name + '.crt'); revoked.add(number); }
      currentCrl = crl(); if (failAfterRevoke) throw new Error('fixture lost reply'); return '{}';
    }
    throw new Error('unexpected Vault operation');
  } };
  const manager = () => new MqttRevocation(config, hooks);
  const peer = number => ({ authorized: true, getPeerCertificate: () => ({ raw: new crypto.X509Certificate(certificates.get(number).pem).raw }) });
  return { dir, config, hooks, manager, read, old, replacement, foreign, otherService, factory, sent, peer,
    omitFromCrl(number) {
      const rows = read('index').split('\n').filter(row => !row || serial(row.split('\t')[3]) !== number);
      fs.writeFileSync(path.join(dir, 'index'), rows.join('\n')); currentCrl = crl();
    },
    get posts() { return posts; }, set failAfterRevoke(v) { failAfterRevoke = v; }, set unavailable(v) { unavailable = v; },
    get crl() { return currentCrl; }, set crl(v) { currentCrl = v; } };
}

test('durable revocation, same request replay, restart and exact device/service scope', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); m.installed = true;
  assert.equal(m.admits(f.peer(f.old)), true);
  await assert.rejects(m.submit('revoke', 'kms-123', { request_id: 'foreign', certificate_serial: f.foreign }), /not this device/);
  await assert.rejects(m.submit('revoke', 'kms-123', { request_id: 'wrong-service', certificate_serial: f.otherService }), /not this device/);
  await assert.rejects(m.submit('revoke', 'kms-123', { request_id: 'factory-idevid', certificate_serial: f.factory }), /not this device/);
  assert.equal(f.posts, 0);
  const body = { request_id: 'one', certificate_serial: f.old };
  const result = await m.submit('revoke', 'kms-123', body);
  assert.equal(result.ca_revoked, true); assert.equal(result.broker_enforced, true); assert.equal(result.device_acknowledged, false);
  assert.equal(m.admits(f.peer(f.old)), false); assert.equal(m.admits(f.peer(f.replacement)), true);
  await m.submit('revoke', 'kms-123', body); assert.equal(f.posts, 1);
  await assert.rejects(m.submit('revoke', 'kms-124', body), /conflict/);
  const restarted = f.manager(); await restarted.initialize();
  assert.equal(restarted.admits(f.peer(f.old)), false);
  await restarted.submit('revoke', 'kms-123', body); assert.equal(f.posts, 1);
  assert.equal(await restarted.acknowledge('kms-123', { version: 1, request_id: 'one', certificate_serial: f.old, state: 'revoked' }, false), false);
  assert.equal(await restarted.acknowledge('kms-123', { version: 1, request_id: 'one', certificate_serial: f.old, state: 'revoked' }, true), true);
  assert.equal(restarted.status(restarted.records.get('one')).device_acknowledged, true);
});

test('lost Vault reply is reconciled from signed CRL without another revoke', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); f.failAfterRevoke = true;
  const body = { request_id: 'lost', certificate_serial: f.old };
  await assert.rejects(m.submit('revoke', 'kms-123', body));
  assert.equal(m.admits(f.peer(f.old)), false); assert.equal(m.records.get('lost').ca_revoked, false);
  f.failAfterRevoke = false; const restarted = f.manager(); await restarted.initialize();
  const result = await restarted.submit('revoke', 'kms-123', body);
  assert.equal(result.ca_revoked, true); assert.equal(f.posts, 1);
});

test('confirmed revocation keeps signed history and denial when a newer CRL omits the leaf', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize();
  const body = { request_id: 'history', certificate_serial: f.old };
  await m.submit('revoke', 'kms-123', body); f.omitFromCrl(f.old);
  await m.submit('revoke', 'kms-123', body); assert.equal(f.posts, 1);
  assert.equal(m.admits(f.peer(f.old)), false);
  assert.equal((await validateCrl(m.records.get('history').confirmed_crl_pem, f.config.root, null, Date.now(), false)).revoked.has(f.old), true);
  const restarted = f.manager(); await restarted.initialize();
  assert.equal(restarted.admits(f.peer(f.old)), false);
  assert.equal(restarted.records.get('history').ca_revoked, true);
});

test('intent/completion write failures preserve safety and do not duplicate CA mutation', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); const original = fs.renameSync;
  try {
    fs.renameSync = (a, b) => { if (path.dirname(b).endsWith('requests')) throw new Error('injected intent failure'); return original(a, b); };
    await assert.rejects(m.submit('revoke', 'kms-123', { request_id: 'intent', certificate_serial: f.old }));
  } finally { fs.renameSync = original; }
  assert.equal(f.posts, 0); assert.equal(m.admits(f.peer(f.old)), true);
  try {
    fs.renameSync = (a, b) => { if (path.dirname(b).endsWith('requests') && JSON.parse(fs.readFileSync(a)).ca_revoked) throw new Error('injected completion failure'); return original(a, b); };
    await assert.rejects(m.submit('revoke', 'kms-123', { request_id: 'completion', certificate_serial: f.old }));
  } finally { fs.renameSync = original; }
  assert.equal(m.admits(f.peer(f.old)), false);
  await m.submit('revoke', 'kms-123', { request_id: 'completion', certificate_serial: f.old }); assert.equal(f.posts, 1);
});

test('CRL signature/freshness/version validation and cached fail-closed behavior', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); const old = m.snapshot;
  await m.submit('revoke', 'kms-123', { request_id: 'crl', certificate_serial: f.old });
  await assert.rejects(validateCrl(old.pem, f.config.root, m.snapshot), /rollback/);
  const der = Buffer.from(f.crl.replace(/-----[^\n]+-----/g, '').replace(/\s/g, ''), 'base64');
  der[der.length - 1] ^= 1;
  const tampered = '-----BEGIN X509 CRL-----\n' + der.toString('base64') + '\n-----END X509 CRL-----\n';
  await assert.rejects(validateCrl(tampered, f.config.root));
  await assert.rejects(validateCrl(f.crl, f.config.root, null, Date.now() + 10 * 86400000), /freshness/);
  f.unavailable = true;
  const restarted = f.manager(); await restarted.initialize(); assert.equal(restarted.admits(f.peer(f.replacement)), true);
  restarted.snapshot.next_update = Date.now() - 1; assert.equal(restarted.admits(f.peer(f.replacement)), false);
});

test('factory-authenticated recovery tracks new certificate and rejects spoofed/old status', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); m.installed = true;
  await assert.rejects(m.submit('recover', 'kms-123', { request_id: 'early', certificate_serial: f.old }), /confirmed/);
  await m.submit('revoke', 'kms-123', { request_id: 'revoke', certificate_serial: f.old });
  await m.submit('recover', 'kms-123', { request_id: 'recover', certificate_serial: f.old });
  const ack = { version: 1, request_id: 'recover', certificate_serial: f.old, state: 'recovered', new_certificate_serial: f.replacement };
  assert.equal(await m.acknowledge('kms-124', ack, true), false);
  assert.equal(await m.acknowledge('kms-123', ack, false), false);
  assert.equal(await m.acknowledge('kms-123', { ...ack, new_certificate_serial: f.old }, true), false);
  assert.equal(await m.acknowledge('kms-123', ack, true), true);
  assert.equal(m.status(m.records.get('recover')).new_certificate_serial, f.replacement);
  assert.equal(m.status(m.records.get('recover')).ca_revoked, true);
  assert.equal(m.status(m.records.get('recover')).broker_enforced, true);
  const before = f.sent.length; await m.submit('recover', 'kms-123', { request_id: 'recover', certificate_serial: f.old });
  assert.equal(f.sent.length, before);
});

test('new topics deny client command publications and foreign subscriptions', t => {
  const f = fixture(t), client = { conn: f.peer(f.old) }, policy = { root: f.config.root, domain: f.config.domain };
  assert.equal(clientPublishAllowed(client, { topic: 'kms/kms-123/revoke/v1' }, [], '', ''), false);
  assert.equal(clientPublishAllowed(client, { topic: 'kms/kms-123/recover-mqtt/v1' }, [], '', ''), false);
  assert.equal(forwardAllowed(client, { topic: 'kms/kms-123/revoke/v1' }, [], '', '', policy), true);
  assert.equal(forwardAllowed(client, { topic: 'kms/kms-124/revoke/v1' }, [], '', '', policy), false);
  assert.equal(forwardAllowed(client, { topic: 'kms/kms-123/recover-mqtt/v1' }, [], '', '', policy), false);
});

test('HTTP API authenticates before mutation, returns separate statuses and public verified CRL', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize(); m.installed = true;
  const express = (await import('express')).default;
  const app = express(); m.mount(app, express);
  const server = await new Promise(resolve => { const listener = app.listen(0, '127.0.0.1', () => resolve(listener)); });
  const origin = 'http://127.0.0.1:' + server.address().port;
  const headers = { 'X-MQTT-Revocation-Key': 'a'.repeat(64), 'Content-Type': 'application/json' };
  const endpoint = '/api/v1/mqtt-client-revocations/kms-123';
  try {
    assert.equal((await fetch(origin + endpoint, { method: 'POST', body: '{}' })).status, 401);
    assert.equal((await fetch(origin + endpoint, { method: 'POST', headers, body: '{"request_id":false,"certificate_serial":"1"}' })).status, 400);
    assert.equal(f.posts, 0);
    const response = await fetch(origin + endpoint, { method: 'POST', headers, body: JSON.stringify({ request_id: 'http', certificate_serial: f.old }) });
    assert.equal(response.status, 202);
    const result = await response.json(); assert.equal(result.ca_revoked, true); assert.equal(result.broker_enforced, true); assert.equal(result.device_acknowledged, false);
    assert.equal((await fetch(origin + endpoint + '/http')).status, 401);
    const status = await fetch(origin + endpoint + '/http', { headers }); assert.equal((await status.json()).ca_revoked, true);
    const crl = await fetch(origin + '/api/v1/mqtt-client-revocations/crl'); assert.equal(crl.status, 200);
    assert.equal((await validateCrl(await crl.text(), f.config.root)).revoked.has(f.old), true);
  } finally { await new Promise(resolve => server.close(resolve)); }
});

test('actual mTLS/MQTT CONNECT rejects revoked client while replacement and factory remain usable', async t => {
  const f = fixture(t), m = f.manager(); await m.initialize();
  const { Aedes } = await import('aedes'); const broker = await Aedes.createBroker();
  const server = tls.createServer({ key: f.read('server.key'), cert: f.read('server.crt'),
    ca: [f.read('root.crt'), f.read('factory.crt')], requestCert: true, rejectUnauthorized: true }, socket => {
    if (!m.admits(socket)) socket.destroy(); else broker.handle(socket);
  });
  server.on('tlsClientError', () => {});
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const connect = name => new Promise(resolve => {
    let done = false;
    const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: f.read('root.crt'),
      key: f.read(name + '.key'), cert: f.read(name + '.crt') });
    const finish = result => { if (!done) { done = true; clearTimeout(timer); socket.destroy(); resolve(result); } };
    const timer = setTimeout(() => finish(false), 5000);
    socket.on('error', () => finish(false)); socket.on('close', () => finish(false));
    socket.on('secureConnect', () => {
      const id = Buffer.from('revocation-' + crypto.randomUUID());
      const body = Buffer.concat([Buffer.from([0, 4, 77, 81, 84, 84, 4, 2, 0, 20, 0, id.length]), id]);
      socket.write(Buffer.concat([Buffer.from([16, body.length]), body]));
    });
    socket.on('data', data => finish(data.subarray(0, 4).equals(Buffer.from([32, 2, 0, 0]))));
  });
  try {
    assert.equal(await connect('old'), true);
    await m.submit('revoke', 'kms-123', { request_id: 'tls', certificate_serial: f.old });
    assert.equal(await connect('old'), false);
    assert.equal(await connect('replacement'), true);
    assert.equal(await connect('factory-client'), true);
  } finally { await new Promise(resolve => broker.close(resolve)); await new Promise(resolve => server.close(resolve)); }
});
