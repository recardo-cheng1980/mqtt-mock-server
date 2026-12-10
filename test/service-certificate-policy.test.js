'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseRoot, verifyServiceCertificate } = require('../service-certificate-policy');

test('device/service URI SAN and directly trusted CA determine acceptance', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tr069-policy-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  const read = (file) => fs.readFileSync(path.join(dir, file), 'utf8');
  try {
    for (const name of ['root', 'rogue']) {
      run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.crt`,
        '-days', '2', '-subj', `/CN=${name}`, '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    }
    run('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', 'client.key');
    const issue = (name, domain, uris, signer = 'root', eku = 'clientAuth') => {
      const cn = `kms-123.${domain}`;
      run('req', '-new', '-key', 'client.key', '-out', `${name}.csr`, '-subj', `/CN=${cn}`);
      const san = [`DNS:${cn}`, ...uris.map((uri) => `URI:${uri}`)].join(',');
      fs.writeFileSync(path.join(dir, `${name}.ext`), `basicConstraints=critical,CA:FALSE\nextendedKeyUsage=${eku}\nsubjectAltName=${san}\n`);
      run('x509', '-req', '-in', `${name}.csr`, '-CA', `${signer}.crt`, '-CAkey', `${signer}.key`,
        '-CAcreateserial', '-out', `${name}.crt`, '-days', '1', '-extfile', `${name}.ext`);
      return read(`${name}.crt`);
    };
    const root = parseRoot(read('root.crt'));
    const domain = (service) => `${service}-client.csyang.org`;
    const uri = (service, serial = '123') => `urn:wnc:device:IQ9075-${serial}:service:${service}`;
    const check = (pem, service) => verifyServiceCertificate(pem, { roots: [root], service,
      expectedDomain: domain(service), expectedSerial: '123' });
    const mqttCert = issue('mqtt', domain('mqtt'), [uri('mqtt')]);
    const tr069Cert = issue('tr069', domain('tr069'), [uri('tr069')]);
    const ambiguous = issue('ambiguous', domain('tr069'), [uri('mqtt'), uri('tr069')]);
    const mismatch = issue('mismatch', domain('tr069'), [uri('tr069', '124')]);
    const legacy = issue('legacy', domain('mqtt'), []);
    const rogue = issue('rogue-client', domain('tr069'), [uri('tr069')], 'rogue');
    const serverOnly = issue('server-only', domain('tr069'), [uri('tr069')], 'root', 'serverAuth');
    assert.equal(check(mqttCert, 'mqtt'), true);
    assert.equal(check(tr069Cert, 'tr069'), true);
    assert.equal(check(mqttCert, 'tr069'), false);
    assert.equal(check(tr069Cert, 'mqtt'), false);
    assert.equal(check(ambiguous, 'tr069'), false);
    assert.equal(check(mismatch, 'tr069'), false);
    assert.equal(check(legacy, 'mqtt'), false);
    assert.equal(check(rogue, 'tr069'), false);
    assert.equal(check(serverOnly, 'tr069'), false);
    assert.equal(check('not a certificate', 'tr069'), false);
    assert.equal(verifyServiceCertificate(tr069Cert, { roots: [root], service: 'tr069', expectedDomain: domain('tr069'),
      now: Date.now() + 3 * 86400000 }), false);
    assert.throws(() => parseRoot('not a root'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
