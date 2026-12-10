'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseRoot } = require('../service-certificate-policy');
const { mqttPeerAllowed } = require('../mqtt-service-policy');

test('MQTT migration and strict policies preserve factory commissioning and reject cross-service leaves', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mqtt-service-policy-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  const read = name => fs.readFileSync(path.join(dir, name));
  try {
    for (const root of ['operational', 'factory', 'rogue']) {
      run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
        '-subj', `/CN=${root}`, '-keyout', `${root}.key`, '-out', `${root}.crt`,
        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    }
    const issue = (name, cn, san, ca = 'operational') => {
      run('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`,
        '-out', `${name}.csr`, '-subj', `/CN=${cn}`);
      fs.writeFileSync(path.join(dir, `${name}.ext`), `extendedKeyUsage=clientAuth\n${san ? `subjectAltName=${san}\n` : ''}`);
      run('x509', '-req', '-in', `${name}.csr`, '-CA', `${ca}.crt`, '-CAkey', `${ca}.key`,
        '-CAcreateserial', '-out', `${name}.crt`, '-days', '1', '-extfile', `${name}.ext`);
      const cert = new X509Certificate(read(`${name}.crt`));
      return { authorized: true, getPeerCertificate: () => cert.toLegacyObject() };
    };
    const uri = service => `urn:wnc:device:IQ9075-123:service:${service}`;
    const mqttName = 'kms-123.mqtt-client.csyang.org';
    const mqtt = issue('mqtt', mqttName, `DNS:${mqttName},URI:${uri('mqtt')}`);
    const tr069 = issue('tr069', 'kms-123.tr069-client.csyang.org', `DNS:kms-123.tr069-client.csyang.org,URI:${uri('tr069')}`);
    const both = issue('both', mqttName, `DNS:${mqttName},URI:${uri('mqtt')},URI:${uri('tr069')}`);
    const spoof = issue('spoof', mqttName, `DNS:${mqttName},URI:${uri('mqtt')}`, 'rogue');
    const legacy = issue('legacy', mqttName, `DNS:${mqttName}`);
    const factory = issue('factory-client', 'kms-123.factory.example', '', 'factory');
    const policy = { mode: 'migration', domain: 'mqtt-client.csyang.org', root: parseRoot(read('operational.crt')),
      factoryRoots: [parseRoot(read('factory.crt'))], factoryIssuer: 'factory', factorySuffix: 'factory.example' };
    for (const mode of ['migration', 'strict']) {
      policy.mode = mode;
      assert.equal(mqttPeerAllowed(mqtt, policy), true);
      assert.equal(mqttPeerAllowed(factory, policy), true);
      assert.equal(mqttPeerAllowed(tr069, policy), false);
      assert.equal(mqttPeerAllowed(both, policy), false);
      assert.equal(mqttPeerAllowed(spoof, policy), false);
      assert.equal(mqttPeerAllowed(legacy, policy), mode === 'migration');
      assert.equal(mqttPeerAllowed({ ...mqtt, authorized: false }, policy), false);
    }
    policy.mode = 'invalid';
    assert.equal(mqttPeerAllowed(mqtt, policy), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
