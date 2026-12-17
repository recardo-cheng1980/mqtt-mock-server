'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { readFileSecure } = require('./tr069-issuer-api');
const { atomicJson } = require('./mqtt-revocation');

const services = new Set(['ldap-dmz', 'ldap-it', 'syslog', 'tr069-client']);
const devicePattern = /^kms-[0-9]{1,20}$/;
const requestPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const outcomes = {
  not_commissioned: { selection_confirmed: false, reloaded: false },
  rotation_pending: { selection_confirmed: false, reloaded: false },
  reload_pending: { selection_confirmed: true, reloaded: false },
  completed: { selection_confirmed: true, reloaded: true }
};

function createServiceRotation({ directory, keyFile, publish, clock = Date.now }) {
  const deliveries = new Set();
  function authorized(req, res) {
    let key;
    try {
      key = readFileSecure(keyFile, true);
      const info = fs.lstatSync(directory);
      if (!/^[0-9a-f]{64}$/.test(key) || !info.isDirectory() ||
          (info.mode & 0o777) !== 0o700 || info.uid !== process.getuid()) throw new Error('unsafe configuration');
    } catch (_) {
      res.status(503).json({ error: 'service rotation unavailable' });
      return false;
    }
    const supplied = req.get('X-Service-Rotation-Key') || '';
    if (!crypto.timingSafeEqual(Buffer.from(digest(supplied)), Buffer.from(digest(key)))) {
      res.status(403).json({ error: 'unauthorized' });
      return false;
    }
    return true;
  }
  const recordPath = requestId => path.join(directory, `${digest(requestId)}.json`);
  function read(requestId) {
    try {
      const record = JSON.parse(readFileSecure(recordPath(requestId), true));
      if (record.request_id !== requestId || !devicePattern.test(record.device_id) || !services.has(record.service) ||
          !['queued', 'published'].includes(record.state) && !Object.hasOwn(outcomes, record.state)) {
        throw new Error('invalid service rotation record');
      }
      return record;
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }
  const save = record => atomicJson(recordPath(record.request_id), record);
  function submit(req, res) {
    if (!authorized(req, res)) return;
    const deviceId = req.params.deviceId;
    const { service, request_id: requestId } = req.body || {};
    if (!devicePattern.test(deviceId) || !services.has(service) || typeof requestId !== 'string' ||
        !requestPattern.test(requestId) || Object.keys(req.body).some(key => !['service', 'request_id'].includes(key))) {
      return res.status(400).json({ error: 'valid device, service and request_id required' });
    }
    try {
      let record = read(requestId);
      if (record && (record.device_id !== deviceId || record.service !== service)) {
        return res.status(409).json({ error: 'request_id conflict' });
      }
      if (!record) {
        if (fs.readdirSync(directory).filter(name => /^[a-f0-9]{64}\.json$/.test(name)).length >= 4096) {
          return res.status(503).json({ error: 'service rotation ledger full' });
        }
        record = { version: 1, device_id: deviceId, service, request_id: requestId, state: 'queued',
          selection_confirmed: false, reloaded: false };
        save(record);
      }
      const statusUrl = `/api/rotate/${deviceId}/${encodeURIComponent(requestId)}`;
      res.set('Location', statusUrl);
      const respond = current => res.status(current.state === 'completed' ? 200 : 202).json({ ...current, status_url: statusUrl });
      if (record.state === 'completed' || deliveries.has(requestId)) return respond(record);
      deliveries.add(requestId);
      const packet = { topic: `kms/${deviceId}/rotate-operational/v1`, qos: 1, retain: false,
        payload: Buffer.from(JSON.stringify({ version: 1, device_id: deviceId, service, request_id: requestId,
          expires_at: Math.floor(clock() / 1000) + 600 })) };
      const done = error => {
        deliveries.delete(requestId);
        if (error) return res.status(502).json({ error: 'MQTT publication failed', status_url: statusUrl });
        try {
          const current = read(requestId);
          if (current.state === 'queued') { current.state = 'published'; save(current); }
          return respond(current);
        } catch (_) {
          return res.status(503).json({ error: 'service rotation state unavailable', status_url: statusUrl });
        }
      };
      try { publish(packet, done); } catch (error) { done(error); }
    } catch (_) {
      return res.status(503).json({ error: 'service rotation state unavailable' });
    }
  }
  function status(req, res) {
    if (!authorized(req, res)) return;
    const { deviceId, requestId } = req.params;
    if (!devicePattern.test(deviceId) || !requestPattern.test(requestId)) return res.status(400).json({ error: 'invalid request' });
    try {
      const record = read(requestId);
      if (!record || record.device_id !== deviceId) return res.status(404).json({ error: 'rotation request not found' });
      return res.json(record);
    } catch (_) {
      return res.status(503).json({ error: 'service rotation state unavailable' });
    }
  }
  function acknowledge(deviceId, body, authenticated) {
    if (!authenticated || !body || body.version !== 1 || typeof body.request_id !== 'string' ||
        !requestPattern.test(body.request_id) || !services.has(body.service) || !Object.hasOwn(outcomes, body.state)) return false;
    const outcome = outcomes[body.state];
    if (body.selection_confirmed !== outcome.selection_confirmed || body.reloaded !== outcome.reloaded) return false;
    const record = read(body.request_id);
    if (!record || record.device_id !== deviceId || record.service !== body.service) return false;
    if (record.state === 'completed' || (record.selection_confirmed && !outcome.selection_confirmed)) return true;
    save({ ...record, ...outcome, state: body.state });
    return true;
  }
  return { submit, status, acknowledge };
}

module.exports = { services, createServiceRotation };
