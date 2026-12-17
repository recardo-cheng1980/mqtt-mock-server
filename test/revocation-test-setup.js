'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

module.exports = function revocationEnvironment(dir, rootFile, keyFile, origin) {
  const state = path.join(dir, 'revocation-state'); fs.mkdirSync(state, { mode: 0o700 });
  fs.writeFileSync(path.join(state, 'operator.key'), 'a'.repeat(64), { mode: 0o600 });
  fs.writeFileSync(path.join(state, 'vault-token'), 'fixture-revocation-token', { mode: 0o600 });
  fs.writeFileSync(path.join(state, 'index'), ''); fs.writeFileSync(path.join(state, 'number'), '01\n');
  const config = path.join(state, 'ca.conf');
  fs.writeFileSync(config, `[ca]\ndefault_ca=ca\n[ca]\ndatabase=${state}/index\ncertificate=${rootFile}\nprivate_key=${keyFile}\ncrlnumber=${state}/number\ndefault_crl_days=1\ndefault_md=sha256\n`);
  const crl = path.join(state, 'crl.pem');
  execFileSync('openssl', ['ca', '-config', config, '-gencrl', '-out', crl], { stdio: 'ignore' });
  fs.writeFileSync(path.join(state, 'crl.json'), JSON.stringify({ pem: fs.readFileSync(crl, 'utf8') }), { mode: 0o600 });
  return { VAULT_ADDR: origin, MQTT_CLIENT_DOMAIN: 'mqtt-client.csyang.org', MQTT_OPERATIONAL_CA_FILE: rootFile, MQTT_REVOCATION_PKI_MOUNT: 'pki',
    MQTT_REVOCATION_STATE_DIR: state, MQTT_REVOCATION_OPERATOR_KEY_FILE: path.join(state, 'operator.key'),
    MQTT_REVOCATION_VAULT_TOKEN_FILE: path.join(state, 'vault-token'),
    MQTT_REVOCATION_CA_SHA256: new crypto.X509Certificate(fs.readFileSync(rootFile)).fingerprint256.replace(/:/g, '').toLowerCase() };
};
