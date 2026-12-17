'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
require('reflect-metadata');
const { X509Crl, X509Certificate: ParsedCertificate } = require('@peculiar/x509');
const { parseRoot, verifyServiceCertificate } = require('./service-certificate-policy');
const { readFileSecure } = require('./tr069-issuer-api');
const { renewTr069Token } = require('./tr069-token-renewer');

const LIMIT = 1024 * 1024;
const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const DEVICE = /^kms-[0-9]{1,20}$/;
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const vaultSerial = value => { const hex = serial(value); return hex.padStart(hex.length + hex.length % 2, '0').match(/../g).join(':'); };

function serial(value) {
  if (typeof value !== 'string' || value.length > 128 || !/^(?:[0-9a-fA-F]{2}:)*[0-9a-fA-F]{1,40}$/.test(value))
    throw new Error('invalid certificate serial');
  const result = value.replace(/:/g, '').toLowerCase().replace(/^0+/, '');
  if (!result || result.length > 40) throw new Error('invalid certificate serial');
  return result;
}

function syncDirectory(directory) {
  const fd = fs.openSync(directory, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function ownedDirectory(directory, create = false) {
  if (create && !fs.existsSync(directory)) { fs.mkdirSync(directory, { mode: 0o700 }); syncDirectory(path.dirname(directory)); }
  const info = fs.lstatSync(directory);
  if (!info.isDirectory() || info.isSymbolicLink() || (info.uid !== 0 && info.uid !== process.getuid()) ||
      (info.mode & 0o777) !== 0o700) throw new Error('unsafe revocation directory');
}

function atomicJson(filename, value) {
  const temporary = path.join(path.dirname(filename), `.tmp-${crypto.randomUUID()}`);
  const fd = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
    fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(value) + '\n'); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
  try { fs.renameSync(temporary, filename); syncDirectory(path.dirname(filename)); }
  finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
}

function readJson(filename) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile() || (info.uid !== 0 && info.uid !== process.getuid()) || (info.mode & 0o777) !== 0o600 ||
        info.size <= 0 || info.size > 2 * LIMIT) throw new Error('unsafe revocation state file');
    return JSON.parse(fs.readFileSync(fd, 'utf8'));
  } finally { fs.closeSync(fd); }
}

function configuration(env) {
  const origin = new URL(env.VAULT_ADDR || '');
  const mount = env.MQTT_REVOCATION_PKI_MOUNT || '';
  const directory = env.MQTT_REVOCATION_STATE_DIR || '';
  const domain = env.MQTT_CLIENT_DOMAIN || '';
  const interval = Number(env.MQTT_REVOCATION_REFRESH_SECONDS || '300');
  if (origin.protocol !== 'https:' || origin.pathname !== '/' || origin.username || origin.password || origin.hash ||
      origin.search || !/^[A-Za-z0-9_-]+$/.test(mount) || !path.isAbsolute(directory) ||
      !/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(domain) || !Number.isInteger(interval) || interval < 30 || interval > 3600)
    throw new Error('invalid MQTT revocation configuration');
  const root = parseRoot(readFileSecure(env.MQTT_OPERATIONAL_CA_FILE, false));
  const pin = (env.MQTT_REVOCATION_CA_SHA256 || '').replace(/:/g, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pin) || root.fingerprint256.replace(/:/g, '').toLowerCase() !== pin)
    throw new Error('MQTT revocation root pin mismatch');
  const operatorKey = readFileSecure(env.MQTT_REVOCATION_OPERATOR_KEY_FILE, true);
  const token = readFileSecure(env.MQTT_REVOCATION_VAULT_TOKEN_FILE, true);
  if (!/^[0-9a-f]{64}$/.test(operatorKey) || token.length > 4096 || /[\r\n]/.test(token)) throw new Error('invalid revocation credential');
  ownedDirectory(directory);
  return { env, origin, mount, directory, domain, root, operatorKey, token, interval };
}

function vaultRequest(config, method, suffix, payload) {
  return new Promise((resolve, reject) => {
    const body = payload === undefined ? undefined : JSON.stringify(payload);
    const request = https.request(new URL(`/v1/${config.mount}/${suffix}`, config.origin), {
      method, headers: { 'X-Vault-Token': config.token, 'User-Agent': 'IQ9075-MQTT-Revocation/1.0',
        'Cache-Control': 'no-cache', ...(body === undefined ? {} : { 'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body) }) }
    }, response => {
      let total = 0; const chunks = [];
      response.on('data', chunk => { total += chunk.length; if (total > LIMIT) request.destroy(); else chunks.push(chunk); });
      response.on('end', () => {
        clearTimeout(timer);
        if (response.statusCode < 200 || response.statusCode >= 300 || total > LIMIT) return reject(new Error('Vault revocation request failed'));
        resolve(Buffer.concat(chunks).toString('utf8'));
      });
      response.on('aborted', () => { clearTimeout(timer); reject(new Error('Vault revocation request aborted')); });
      response.on('error', () => { clearTimeout(timer); reject(new Error('Vault revocation response failed')); });
    });
    const timer = setTimeout(() => { request.destroy(); reject(new Error('Vault revocation request timed out')); }, 15000);
    request.on('error', () => { clearTimeout(timer); reject(new Error('Vault revocation request failed')); });
    request.end(body);
  });
}

function crlNumber(extension) {
  const bytes = Buffer.from(extension.value);
  // Vault uses a small, nonnegative DER INTEGER; reject ambiguous encodings.
  if (bytes.length < 3 || bytes[0] !== 2 || bytes[1] !== bytes.length - 2 || bytes[1] > 16 ||
      bytes[2] & 0x80 || (bytes[2] === 0 && bytes.length > 3 && !(bytes[3] & 0x80))) throw new Error('invalid CRL number');
  return BigInt('0x' + bytes.subarray(2).toString('hex')).toString();
}

async function validateCrl(pem, root, previous, now = Date.now(), fresh = true) {
  if (typeof pem !== 'string' || Buffer.byteLength(pem) > LIMIT ||
      !/^-----BEGIN X509 CRL-----\s+[A-Za-z0-9+/=\s]+-----END X509 CRL-----\s*$/.test(pem)) throw new Error('invalid CRL encoding');
  const crl = new X509Crl(pem), issuer = new ParsedCertificate(root.raw);
  const issuerUsage = issuer.getExtension('2.5.29.15');
  const numberExtension = crl.getExtension('2.5.29.20');
  if (!issuerUsage || !(issuerUsage.usages & 64) || !numberExtension || crl.issuer !== issuer.subject || !crl.nextUpdate ||
      crl.nextUpdate.getTime() <= crl.thisUpdate.getTime() ||
      (fresh && (crl.thisUpdate.getTime() > now || crl.nextUpdate.getTime() <= now)) ||
      crl.getExtension('2.5.29.27') || crl.getExtension('2.5.29.28') ||
      crl.extensions.some(ext => ext.critical && !['2.5.29.20', '2.5.29.35'].includes(ext.type)) ||
      !(await crl.verify({ publicKey: issuer.publicKey }, crypto.webcrypto))) throw new Error('invalid CRL signature, issuer or freshness');
  const number = crlNumber(numberExtension), sha256 = digest(Buffer.from(crl.rawData));
  if (previous && (BigInt(number) < BigInt(previous.number) || (number === previous.number && sha256 !== previous.sha256)))
    throw new Error('CRL rollback or conflicting generation');
  return { pem: pem.trim() + '\n', number, sha256, next_update: crl.nextUpdate.getTime(),
    revoked: new Set(crl.entries.map(entry => serial(entry.serialNumber))) };
}

function targetCertificate(pem, deviceId, config) {
  if (!DEVICE.test(deviceId) || typeof pem !== 'string' || Buffer.byteLength(pem) > 16384) throw new Error('invalid target certificate');
  const certificate = new crypto.X509Certificate(pem);
  // Allow revocation/reconciliation after leaf expiry; verify its identity
  // during its signed lifetime, while the configured root remains current.
  const time = Math.min(Math.max(Date.now(), Date.parse(certificate.validFrom)), Date.parse(certificate.validTo) - 1);
  if (!verifyServiceCertificate(certificate.toString(), { roots: [config.root], service: 'mqtt',
      expectedDomain: config.domain, expectedSerial: deviceId.slice(4), now: time })) throw new Error('target is not this device MQTT certificate');
  return certificate;
}

class MqttRevocation {
  constructor(config, hooks = {}) {
    this.config = config; this.records = new Map(); this.snapshot = null; this.chain = Promise.resolve();
    this.request = hooks.request || ((...args) => vaultRequest(config, ...args));
    this.publish = hooks.publish || (() => Promise.reject(new Error('MQTT publisher unavailable')));
    this.disconnect = hooks.disconnect || (() => {}); this.connected = hooks.connected || (() => false);
    this.directory = path.join(config.directory, 'requests'); ownedDirectory(this.directory, true);
    this.installed = false;
  }
  exclusive(fn) { const result = this.chain.then(fn); this.chain = result.catch(() => {}); return result; }
  save(record) {
    atomicJson(path.join(this.directory, digest(record.request_id) + '.json'), record);
    this.records.set(record.request_id, record);
  }
  async initialize() {
    const filenames = fs.readdirSync(this.directory);
    if (filenames.length > 4096) throw new Error('revocation ledger full');
    for (const filename of filenames) {
      if (filename.startsWith('.tmp-')) continue; // No operation precedes durable intent.
      if (!/^[0-9a-f]{64}\.json$/.test(filename)) throw new Error('unexpected revocation ledger file');
      const record = readJson(path.join(this.directory, filename));
      if (record.version !== 1 || typeof record.request_id !== 'string' || !ID.test(record.request_id) || !DEVICE.test(record.device_id) ||
          !['revoke', 'recover'].includes(record.kind) || filename !== digest(record.request_id) + '.json' ||
          serial(record.certificate_serial) !== record.certificate_serial) throw new Error('invalid revocation ledger');
      if (record.kind === 'revoke' && serial(targetCertificate(record.certificate_pem, record.device_id, this.config).serialNumber) !== record.certificate_serial)
        throw new Error('revocation ledger certificate mismatch');
      if (typeof record.device_acknowledged !== 'boolean' || (record.kind === 'revoke' && typeof record.ca_revoked !== 'boolean'))
        throw new Error('invalid revocation ledger state');
      if (record.kind === 'revoke' && record.ca_revoked) {
        const confirmed = await validateCrl(record.confirmed_crl_pem, this.config.root, null, Date.now(), false);
        if (!confirmed.revoked.has(record.certificate_serial)) throw new Error('revocation confirmation proof missing');
      }
      this.records.set(record.request_id, record);
    }
    try {
      const cached = readJson(path.join(this.config.directory, 'crl.json'));
      this.snapshot = await validateCrl(cached.pem, this.config.root, null, Date.now(), false);
    } catch (_) { this.snapshot = null; }
    try { await this.refresh(); } catch (_) { console.error('[mqtt-revocation] CRL refresh unavailable; operational admission requires fresh cached CRL'); }
  }
  async refresh() {
    let pem = await this.request('GET', 'crl/pem');
    let parsed;
    try { parsed = await validateCrl(pem, this.config.root, this.snapshot); }
    catch (_) {
      // Rebuild this existing CRL, never rotate or replace its issuing CA.
      await this.request('GET', 'crl/rotate'); pem = await this.request('GET', 'crl/pem');
      parsed = await validateCrl(pem, this.config.root, this.snapshot);
    }
    if (parsed.next_update - Date.now() < 2 * this.config.interval * 1000) {
      await this.request('GET', 'crl/rotate'); parsed = await validateCrl(await this.request('GET', 'crl/pem'), this.config.root, this.snapshot);
    }
    if (!this.snapshot || parsed.sha256 !== this.snapshot.sha256) atomicJson(path.join(this.config.directory, 'crl.json'), { pem: parsed.pem });
    this.snapshot = parsed; this.disconnect();
    return parsed;
  }
  admits(socket) {
    try {
      if (!socket || socket.authorized !== true) return false;
      const leaf = new crypto.X509Certificate(socket.getPeerCertificate().raw);
      if (!leaf.checkIssued(this.config.root) || !leaf.verify(this.config.root.publicKey)) return true;
      if (!this.snapshot || this.snapshot.next_update <= Date.now()) return false;
      const number = serial(leaf.serialNumber);
      return !this.snapshot.revoked.has(number) && ![...this.records.values()].some(record => record.kind === 'revoke' && record.certificate_serial === number);
    } catch (_) { return false; }
  }
  status(record) {
    const preceding = [...this.records.values()].find(item => item.kind === 'revoke' && item.device_id === record.device_id &&
      item.certificate_serial === record.certificate_serial);
    return { version: 1, request_id: record.request_id, device_id: record.device_id, certificate_serial: record.certificate_serial,
      kind: record.kind, ca_revoked: record.ca_revoked === true || (record.kind === 'recover' && preceding && preceding.ca_revoked === true) || false,
      broker_enforced: this.installed && !!preceding,
      device_acknowledged: record.device_acknowledged === true, state: record.state,
      ...(record.new_certificate_serial ? { new_certificate_serial: record.new_certificate_serial,
        replacement_connected: this.connected(record.device_id, record.new_certificate_serial) } : {}) };
  }
  async deliver(record) {
    const command = { version: 1, request_id: record.request_id, device_id: record.device_id,
      certificate_serial: record.certificate_serial };
    if (record.kind === 'revoke') Object.assign(command, { certificate_pem: record.certificate_pem,
      crl_pem: this.snapshot.revoked.has(record.certificate_serial) ? this.snapshot.pem : record.confirmed_crl_pem });
    await this.publish(record.device_id, record.kind, command);
  }
  async reconcile(record) {
    if (record.kind === 'recover') { if (!record.device_acknowledged) await this.deliver(record); return; }
    await this.refresh();
    if (!record.ca_revoked && !this.snapshot.revoked.has(record.certificate_serial)) {
      await this.request('POST', 'revoke', { serial_number: vaultSerial(record.certificate_serial) });
      await this.refresh();
    }
    if (!record.ca_revoked && !this.snapshot.revoked.has(record.certificate_serial)) throw new Error('revocation not confirmed in signed CRL');
    const updated = { ...record, ca_revoked: true, state: 'ca_revoked',
      confirmed_crl_pem: record.confirmed_crl_pem || this.snapshot.pem };
    if (!record.ca_revoked || !record.confirmed_crl_pem) this.save(updated);
    // Factory IDevID receives this even after the operational peer is closed.
    // A later CRL may omit expired leaves. Keep the signed historical positive
    // proof, not just a boolean, without repeating an irreversible operation.
    if (!updated.device_acknowledged) await this.deliver(updated);
  }
  submit(kind, deviceId, body) {
    return this.exclusive(async () => {
      if (!['revoke', 'recover'].includes(kind) || typeof deviceId !== 'string' || !DEVICE.test(deviceId) || !body ||
          typeof body.request_id !== 'string' || !ID.test(body.request_id) ||
          Object.keys(body).some(key => !['request_id', 'certificate_serial'].includes(key))) throw new Error('invalid revocation request');
      const number = serial(body.certificate_serial), id = body.request_id;
      let record = this.records.get(id);
      if (record) {
        if (record.kind !== kind || record.device_id !== deviceId || record.certificate_serial !== number) throw new Error('request_id conflict');
      } else {
        if (this.records.size >= 4096) throw new Error('revocation ledger full');
        if (kind === 'revoke') {
          const data = JSON.parse(await this.request('GET', 'cert/' + vaultSerial(number)));
          const leaf = targetCertificate(data.data && data.data.certificate, deviceId, this.config);
          if (serial(leaf.serialNumber) !== number) throw new Error('Vault certificate serial mismatch');
          record = { version: 1, request_id: id, device_id: deviceId, certificate_serial: number,
            certificate_pem: leaf.toString(), kind, state: 'pending', ca_revoked: false, device_acknowledged: false };
        } else {
          if (![...this.records.values()].some(item => item.kind === 'revoke' && item.device_id === deviceId &&
              item.certificate_serial === number && item.ca_revoked)) throw new Error('recovery requires confirmed revocation');
          record = { version: 1, request_id: id, device_id: deviceId, certificate_serial: number,
            kind, state: 'pending', device_acknowledged: false };
        }
        this.save(record); this.disconnect();
      }
      if (!record.device_acknowledged) await this.reconcile(record);
      return this.status(this.records.get(id));
    });
  }
  acknowledge(deviceId, body, authenticated) {
    return this.exclusive(async () => {
      if (!authenticated || !body || body.version !== 1 || typeof body.request_id !== 'string' || !ID.test(body.request_id)) return false;
      const record = this.records.get(body.request_id);
      if (!record || record.device_id !== deviceId || record.certificate_serial !== serial(body.certificate_serial)) return false;
      if (record.kind === 'revoke' && record.ca_revoked && ['revoked', 'recorded'].includes(body.state)) {
        this.save({ ...record, device_acknowledged: true, state: 'completed' }); return true;
      }
      if (record.kind === 'recover' && body.state === 'recovered') {
        const number = serial(body.new_certificate_serial);
        if (number === record.certificate_serial) return false;
        const data = JSON.parse(await this.request('GET', 'cert/' + vaultSerial(number)));
        const leaf = targetCertificate(data.data && data.data.certificate, deviceId, this.config);
        if (serial(leaf.serialNumber) !== number || !this.snapshot || this.snapshot.revoked.has(number)) return false;
        this.save({ ...record, new_certificate_serial: number, device_acknowledged: true, state: 'completed' }); return true;
      }
      return false;
    });
  }
  authorized(req) {
    const provided = req.headers['x-mqtt-revocation-key'];
    return typeof provided === 'string' && /^[0-9a-f]{64}$/.test(provided) && provided.length === this.config.operatorKey.length &&
      crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(this.config.operatorKey));
  }
  start() {
    const tick = async () => {
      try {
        await this.exclusive(async () => {
          await this.refresh();
          for (const record of [...this.records.values()].filter(item => !item.device_acknowledged).slice(0, 32)) {
            try { await this.reconcile(record); } catch (_) { console.error('[mqtt-revocation] pending request reconciliation deferred'); }
          }
        });
      } catch (_) { this.disconnect(); console.error('[mqtt-revocation] CRL refresh failed; expired operational trust is denied'); }
      await renewTr069Token({ ...this.config.env, TR069_VAULT_TOKEN_FILE: this.config.env.MQTT_REVOCATION_VAULT_TOKEN_FILE });
      this.timer = setTimeout(tick, this.config.interval * 1000); this.timer.unref();
    };
    void tick();
  }
  mount(app, express) {
    const base = '/api/v1/mqtt-client-revocations';
    const auth = (req, res, next) => this.authorized(req) ? next() : res.status(401).json({ status: 'error', message: 'unauthorized' });
    const submit = kind => async (req, res) => {
      try { const result = await this.submit(kind, req.params.deviceId, req.body); res.status(result.device_acknowledged ? 200 : 202).json(result); }
      catch (error) {
        const record = req.body && this.records.get(req.body.request_id);
        const conflict = error.message === 'request_id conflict';
        const invalid = /invalid|not this device|requires confirmed|serial mismatch/.test(error.message);
        res.status(conflict ? 409 : invalid ? 400 : 503).json({ status: 'error', message: conflict ? 'request_id conflict' : invalid ? 'invalid target or request' : 'revocation outcome pending reconciliation',
          ...(record && record.device_id === req.params.deviceId ? { result: this.status(record) } : {}) });
      }
    };
    app.get(base + '/crl', (req, res) => {
      if (!this.snapshot || this.snapshot.next_update <= Date.now()) return res.status(503).end();
      res.set('Cache-Control', 'no-store').type('application/x-pem-file').send(this.snapshot.pem);
    });
    app.post(base + '/:deviceId', auth, express.json({ limit: '4kb' }), submit('revoke'));
    app.post('/api/v1/mqtt-client-recoveries/:deviceId', auth, express.json({ limit: '4kb' }), submit('recover'));
    app.get(base + '/:deviceId/:requestId', auth, (req, res) => {
      const record = this.records.get(req.params.requestId);
      if (!record || record.device_id !== req.params.deviceId) return res.status(404).json({ status: 'error' });
      res.json(this.status(record));
    });
  }
}

function unavailableRevocation(root) {
  // Missing local credentials must not take away the independent factory
  // recovery channel or unrelated HTTPS APIs. Operational peers fail closed.
  return {
    initialize: async () => {}, start: () => {}, acknowledge: async () => false,
    admits: socket => {
      try {
        if (!socket || socket.authorized !== true) return false;
        const leaf = new crypto.X509Certificate(socket.getPeerCertificate().raw);
        return !leaf.checkIssued(root) || !leaf.verify(root.publicKey);
      } catch (_) { return false; }
    },
    mount: app => {
      const fail = (req, res) => res.status(503).json({ status: 'error', message: 'MQTT revocation service unavailable' });
      app.get('/api/v1/mqtt-client-revocations/crl', fail);
      app.post('/api/v1/mqtt-client-revocations/:deviceId', fail);
      app.get('/api/v1/mqtt-client-revocations/:deviceId/:requestId', fail);
      app.post('/api/v1/mqtt-client-recoveries/:deviceId', fail);
    }
  };
}

module.exports = { MqttRevocation, configuration, serial, validateCrl, targetCertificate, atomicJson, vaultRequest, unavailableRevocation };
