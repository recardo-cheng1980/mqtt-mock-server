'use strict';

const fs = require('node:fs');
const { parseRoot, verifyServiceCertificate } = require('./service-certificate-policy');

// This endpoint checks a public certificate's policy, not possession of its
// key. The ACS proxy must independently verify its client TLS handshake.
function createTr069ClientPolicyHandler(env = process.env) {
  return (req, res) => {
    const path = env.TR069_CLIENT_CA_FILE || '';
    const fingerprint = (env.TR069_CLIENT_CA_SHA256 || '').toLowerCase().replace(/:/g, '');
    const domain = env.TR069_CLIENT_DOMAIN || '';
    if (!path.startsWith('/') || !/^[a-f0-9]{64}$/.test(fingerprint) ||
        !/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(domain)) return res.sendStatus(503);
    const entries = req.rawHeaders.filter((_, i) => i % 2 === 0 && req.rawHeaders[i].toLowerCase() === 'x-client-cert');
    const value = req.get('X-Client-Cert');
    if (entries.length !== 1 || typeof value !== 'string' || value.length > 16384) return res.sendStatus(403);
    let certificate;
    try { certificate = decodeURIComponent(value); } catch (_) { return res.sendStatus(403); }
    let root;
    try {
      const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      try {
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.mode & 0o022 || st.size > 65536 ||
            (st.uid !== 0 && st.uid !== process.getuid())) return res.sendStatus(503);
        root = parseRoot(fs.readFileSync(fd));
      } finally { fs.closeSync(fd); }
      if (root.fingerprint256.toLowerCase().replace(/:/g, '') !== fingerprint) return res.sendStatus(503);
    } catch (_) { return res.sendStatus(503); }
    const accepted = verifyServiceCertificate(certificate, { roots: [root], service: 'tr069', expectedDomain: domain });
    return res.sendStatus(accepted ? 204 : 403);
  };
}

module.exports = { createTr069ClientPolicyHandler };
