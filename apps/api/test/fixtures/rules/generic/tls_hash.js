// Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in JavaScript.
const crypto = require('crypto');
const https = require('https');

// ruleid: aise.generic.tls.verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });

// ok: aise.generic.tls.verification-disabled
const strict = new https.Agent({ rejectUnauthorized: true });

function hashPassword(password) {
  // ruleid: aise.generic.crypto.weak-password-hash
  return crypto.createHash('md5').update(password).digest('hex');
}

function etag(body) {
  // ok: aise.generic.crypto.weak-password-hash
  // ruleid: aise.generic.crypto.weak-hash (any MD5 or SHA-1, at low severity; see the weak-hash fixtures)
  return crypto.createHash('md5').update(body).digest('hex');
}

module.exports = { agent, strict, hashPassword, etag };
