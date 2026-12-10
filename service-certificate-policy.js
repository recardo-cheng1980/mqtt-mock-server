'use strict';

const { X509Certificate } = require('node:crypto');
require('reflect-metadata');
const { X509Certificate: ParsedCertificate, SubjectAlternativeNameExtension } = require('@peculiar/x509');

const CLIENT_AUTH_OID = '1.3.6.1.5.5.7.3.2';
const MAX_CERT_PEM_BYTES = 16384;

function parseRoot(pem, now = Date.now()) {
  const root = new X509Certificate(pem);
  if (!Number.isFinite(now) || !root.ca || !root.checkIssued(root) || !root.verify(root.publicKey) ||
      now < Date.parse(root.validFrom) || now >= Date.parse(root.validTo)) {
    throw new Error('invalid trusted root');
  }
  return root;
}

// The shared root signs leaves directly. A canonical URI SAN identifies both
// the SoC serial and the service. This does not prove key possession: callers
// must also validate the TLS client handshake before granting access.
function verifyServiceCertificate(pem, { roots, service, expectedDomain, expectedSerial, now = Date.now() }) {
  if (typeof pem !== 'string' || Buffer.byteLength(pem) > MAX_CERT_PEM_BYTES ||
      !/^-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*$/.test(pem) ||
      !Array.isArray(roots) || roots.length === 0 ||
      !Number.isFinite(now) || !['mqtt', 'tr069'].includes(service) ||
      typeof expectedDomain !== 'string' || !/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(expectedDomain) ||
      (expectedSerial !== undefined && !/^[0-9]{1,20}$/.test(expectedSerial))) return false;
  try {
    const certificate = new X509Certificate(pem);
    const purposes = certificate.keyUsage || [];
    if (certificate.ca || now < Date.parse(certificate.validFrom) || now >= Date.parse(certificate.validTo) ||
        !purposes.includes(CLIENT_AUTH_OID)) return false;
    // Parse the DER SAN extension instead of splitting Node's display string,
    // whose quoting and embedded commas can be controlled by a certificate.
    const parsed = new ParsedCertificate(certificate.raw);
    const san = parsed.getExtensions(SubjectAlternativeNameExtension);
    if (san.length !== 1) return false;
    const entries = san[0].names.items;
    const uris = entries.filter((value) => value.type === 'url');
    const dns = entries.filter((value) => value.type === 'dns');
    if (entries.length !== 2 || uris.length !== 1 || dns.length !== 1) return false;
    const match = /^urn:wnc:device:IQ9075-([0-9]{1,20}):service:(mqtt|tr069)$/.exec(uris[0].value);
    if (!match || match[2] !== service || (expectedSerial !== undefined && match[1] !== expectedSerial)) return false;
    const name = `kms-${match[1]}.${expectedDomain}`;
    if (dns[0].value !== name || certificate.subject !== `CN=${name}` ||
        certificate.checkHost(name, { subject: 'never', wildcards: false }) !== name) return false;
    return roots.some((root) => root instanceof X509Certificate && root.ca && root.checkIssued(root) && root.verify(root.publicKey) &&
      now >= Date.parse(root.validFrom) && now < Date.parse(root.validTo) &&
      certificate.checkIssued(root) && certificate.verify(root.publicKey));
  } catch (_) {
    return false;
  }
}

module.exports = { parseRoot, verifyServiceCertificate };
