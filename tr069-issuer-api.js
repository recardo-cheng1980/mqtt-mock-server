'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
require('reflect-metadata');
const { Pkcs10CertificateRequest } = require('@peculiar/x509');
const { parseRoot, verifyServiceCertificate } = require('./service-certificate-policy');

const MAX_CSR_BYTES = 16384;
const MAX_VAULT_BYTES = 1048576;
const TTL = '86400h';
const TTL_MS = 3600 * 24 * 60 * 60 * 1000;
const TOLERANCE_MS = 5 * 60 * 1000;

function readFileSecure(filename, secret) {
  if (typeof filename !== 'string' || !path.isAbsolute(filename)) throw new Error('invalid file path');
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (st.uid !== 0 && st.uid !== process.getuid()) ||
        st.mode & (secret ? 0o077 : 0o022) || st.size <= 0 || st.size > 65536) throw new Error('unsafe file');
    return fs.readFileSync(fd, 'utf8').trim();
  } finally { fs.closeSync(fd); }
}

function configuration(env) {
  const vault = new URL(env.VAULT_ADDR || '');
  if (vault.protocol !== 'https:' || vault.username || vault.password || vault.search || vault.hash ||
      vault.pathname !== '/' || !vault.hostname) throw new Error('invalid Vault origin');
  const mount = env.TR069_VAULT_PKI_MOUNT || '', role = env.TR069_VAULT_PKI_ROLE || '';
  const domain = env.TR069_CLIENT_DOMAIN || '', pin = (env.TR069_CLIENT_CA_SHA256 || '').toLowerCase().replace(/:/g, '');
  const stateDir = env.TR069_ISSUER_STATE_DIR || '';
  if (!/^[A-Za-z0-9_-]+$/.test(mount) || !/^[A-Za-z0-9_-]+$/.test(role) ||
      !/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(domain) || !/^[a-f0-9]{64}$/.test(pin) ||
      !path.isAbsolute(stateDir)) throw new Error('incomplete issuer configuration');
  const operatorKey = readFileSecure(env.TR069_OPERATOR_KEY_FILE, true);
  const vaultToken = readFileSecure(env.TR069_VAULT_TOKEN_FILE, true);
  if (operatorKey.length < 32 || operatorKey.length > 4096 || !vaultToken || vaultToken.length > 4096) throw new Error('invalid credential');
  const root = parseRoot(readFileSecure(env.TR069_CLIENT_CA_FILE, false));
  if (root.fingerprint256.toLowerCase().replace(/:/g, '') !== pin) throw new Error('CA pin mismatch');
  const st = fs.lstatSync(stateDir);
  if (!st.isDirectory() || st.isSymbolicLink() || st.mode & 0o077 ||
      (st.uid !== 0 && st.uid !== process.getuid())) throw new Error('unsafe issuer state directory');
  return { vault, mount, role, domain, operatorKey, vaultToken, root, stateDir };
}

async function validateCsr(pem, deviceId, domain) {
  if (typeof pem !== 'string' || Buffer.byteLength(pem) > MAX_CSR_BYTES ||
      !/^-----BEGIN CERTIFICATE REQUEST-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----\s*$/.test(pem)) throw new Error('invalid CSR');
  const request = new Pkcs10CertificateRequest(pem);
  const commonName = `${deviceId}.${domain}`;
  const uri = `urn:wnc:device:IQ9075-${deviceId.slice(4)}:service:tr069`;
  const alg = request.publicKey.algorithm;
  if (request.subject !== `CN=${commonName}` || alg.name !== 'RSASSA-PKCS1-v1_5' ||
      alg.modulusLength !== 2048 || Buffer.from(alg.publicExponent || []).toString('hex') !== '010001' ||
      request.extensions.length !== 1 || request.extensions[0].type !== '2.5.29.17') throw new Error('invalid CSR identity');
  const names = request.extensions[0].names.items;
  if (names.length !== 2 || !names.some((n) => n.type === 'dns' && n.value === commonName) ||
      !names.some((n) => n.type === 'url' && n.value === uri) ||
      !(await request.verify(crypto.webcrypto))) throw new Error('invalid CSR signature or SAN');
  return { request, commonName, uri };
}

function reserve(stateDir, deviceId, request) {
  const digest = crypto.createHash('sha256').update(Buffer.from(request.rawData)).digest('hex');
  const filename = path.join(stateDir, `${deviceId}-${digest}.json`);
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
    fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify({ version: 1, device: deviceId, csr_sha256: digest,
    state: 'pending', created_at: new Date().toISOString() }) + '\n'); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
  const parent = fs.openSync(stateDir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try { fs.fsyncSync(parent); } finally { fs.closeSync(parent); }
  return filename;
}

function markIssued(filename, deviceId, serial) {
  if (!/^[0-9a-fA-F:]+$/.test(serial)) throw new Error('invalid issued serial');
  const dir = path.dirname(filename), tmp = path.join(dir, `.tr069-${crypto.randomUUID()}`);
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
    fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, JSON.stringify({ version: 1, device: deviceId, state: 'issued', serial }) + '\n'); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
  try {
    fs.renameSync(tmp, filename);
    const parent = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
    try { fs.fsyncSync(parent); } finally { fs.closeSync(parent); }
  } finally { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); }
}

function vaultSign(config, payload) {
  return new Promise((resolve, reject) => {
    const url = new URL(`/v1/${config.mount}/sign/${config.role}`, config.vault);
    const body = JSON.stringify(payload);
    const request = https.request(url, { method: 'PUT', headers: { 'X-Vault-Token': config.vaultToken,
      'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
      'User-Agent': 'IQ9075-TR069-Issuer/1.0' } }, (response) => {
      let total = 0; const chunks = [];
      response.on('data', (chunk) => { total += chunk.length; if (total > MAX_VAULT_BYTES) request.destroy(); else chunks.push(chunk); });
      response.on('end', () => {
        clearTimeout(deadline);
        if (response.statusCode !== 200 || total > MAX_VAULT_BYTES) {
          const error = new Error('Vault signing failed'); error.statusCode = response.statusCode;
          return reject(error);
        }
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')).data); } catch (_) { reject(new Error('invalid Vault response')); }
      });
      response.on('error', (err) => { clearTimeout(deadline); reject(err); });
    });
    const deadline = setTimeout(() => request.destroy(new Error('Vault request deadline')), 15000);
    request.setTimeout(15000, () => request.destroy(new Error('Vault request timeout')));
    request.on('error', (err) => { clearTimeout(deadline); reject(err); }); request.end(body);
  });
}

function validateIssued(result, config, csr, deviceId, requestedAt) {
  if (!result || typeof result.certificate !== 'string' || !Array.isArray(result.ca_chain) || result.ca_chain.length !== 1 ||
      typeof result.serial_number !== 'string') throw new Error('incomplete Vault response');
  const chainRoot = parseRoot(result.ca_chain[0]);
  if (chainRoot.fingerprint256 !== config.root.fingerprint256 ||
      !verifyServiceCertificate(result.certificate, { roots: [config.root], service: 'tr069',
        expectedDomain: config.domain, expectedSerial: deviceId.slice(4) })) throw new Error('issued certificate policy mismatch');
  const leaf = new crypto.X509Certificate(result.certificate);
  const serial = (value) => value.toLowerCase().replace(/:/g, '').replace(/^0+/, '') || '0';
  if (!/^[0-9a-fA-F:]+$/.test(result.serial_number) || serial(result.serial_number) !== serial(leaf.serialNumber)) {
    throw new Error('issued certificate serial mismatch');
  }
  if (!leaf.publicKey.export({ type: 'spki', format: 'der' }).equals(Buffer.from(csr.rawData)) ||
      Math.abs(Date.parse(leaf.validTo) - requestedAt - TTL_MS) > TOLERANCE_MS ||
      Date.parse(leaf.validFrom) > requestedAt || requestedAt - Date.parse(leaf.validFrom) > TOLERANCE_MS ||
      Date.parse(leaf.validTo) > Date.parse(config.root.validTo)) throw new Error('issued key or lifetime mismatch');
}

function createTr069IssuerHandler(env = process.env, sign = vaultSign) {
  let inFlight = 0;
  return async (req, res) => {
    const deviceId = req.params.deviceId;
    if (!/^kms-[0-9]{1,20}$/.test(deviceId)) return res.status(400).json({ status: 'error' });
    let config;
    try { config = configuration(env); } catch (_) {
      console.error('[tr069-issue] result=configuration-unavailable');
      return res.status(503).json({ status: 'error' });
    }
    const headers = req.rawHeaders.filter((_, i) => i % 2 === 0 && req.rawHeaders[i].toLowerCase() === 'x-tr069-issue-key');
    const supplied = req.get('X-TR069-Issue-Key') || '';
    const digest = (value) => crypto.createHash('sha256').update(value).digest();
    if (headers.length !== 1 || !crypto.timingSafeEqual(digest(supplied), digest(config.operatorKey))) return res.status(403).json({ status: 'error' });
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body) || Object.keys(req.body).join() !== 'csr') return res.status(400).json({ status: 'error' });
    let csr;
    try { csr = await validateCsr(req.body.csr, deviceId, config.domain); } catch (_) { return res.status(400).json({ status: 'error' }); }
    if (inFlight >= 4) return res.status(503).json({ status: 'error' });
    let record;
    try { record = reserve(config.stateDir, deviceId, csr.request); }
    catch (err) { return res.status(err.code === 'EEXIST' ? 409 : 503).json({ status: 'error' }); }
    inFlight++;
    let stage = 'vault';
    try {
      const requestedAt = Date.now();
      const result = await sign(config, { csr: req.body.csr, common_name: csr.commonName, uri_sans: csr.uri, ttl: TTL });
      stage = 'certificate-validation';
      validateIssued(result, config, csr.request.publicKey, deviceId, requestedAt);
      stage = 'ledger';
      markIssued(record, deviceId, result.serial_number);
      console.log(`[tr069-issue] device=${deviceId} result=issued`);
      return res.json({ status: 'ok', certificate: result.certificate, ca_chain: result.ca_chain });
    } catch (err) {
      // Pending is deliberately retained: the request may have reached Vault.
      const status = Number.isInteger(err.statusCode) ? ` http=${err.statusCode}` : '';
      const code = /^[A-Z0-9_]+$/.test(err.code || '') ? ` code=${err.code}` : '';
      console.error(`[tr069-issue] device=${deviceId} result=pending-review stage=${stage}${status}${code}`);
      return res.status(503).json({ status: 'error' });
    } finally { inFlight--; }
  };
}

module.exports = { createTr069IssuerHandler, validateCsr, validateIssued, vaultSign, readFileSecure };
