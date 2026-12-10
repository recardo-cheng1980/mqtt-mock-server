'use strict';

const { X509Certificate } = require('node:crypto');
require('reflect-metadata');
const { X509Certificate: ParsedCertificate, SubjectAlternativeNameExtension } = require('@peculiar/x509');
const { isFactoryPeer } = require('./commission-readiness');
const { verifyServiceCertificate } = require('./service-certificate-policy');

// TLS must authenticate the peer before this additional policy is evaluated.
// Migration accepts legacy leaves without URI SANs; strict mode permits only
// a scoped MQTT leaf or an independently authenticated factory identity.
function mqttPeerAllowed(socket, { mode, root, domain, factoryRoots, factoryIssuer, factorySuffix }) {
  if (!socket || socket.authorized !== true || !['migration', 'strict'].includes(mode) ||
      !/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(domain)) return false;
  try {
    const peer = socket.getPeerCertificate();
    if (!peer || !peer.raw) return false;
    const certificate = new X509Certificate(peer.raw);
    const cn = peer.subject && peer.subject.CN;
    const suffix = `.${factorySuffix}`;
    if (factorySuffix && typeof cn === 'string' && cn.endsWith(suffix)) {
      const deviceId = cn.slice(0, -suffix.length);
      if (/^kms-[0-9]{1,20}$/.test(deviceId) &&
          isFactoryPeer({ conn: socket }, deviceId, factoryRoots, factoryIssuer, factorySuffix)) return true;
    }
    const parsed = new ParsedCertificate(certificate.raw);
    const extensions = parsed.getExtensions(SubjectAlternativeNameExtension);
    if (extensions.length > 1) return false;
    const uris = extensions.length ? extensions[0].names.items.filter(item => item.type === 'url') : [];
    if (uris.length === 0) return mode === 'migration';
    return verifyServiceCertificate(certificate.toString(), { roots: [root], service: 'mqtt', expectedDomain: domain });
  } catch (_) {
    return false;
  }
}

module.exports = { mqttPeerAllowed };
