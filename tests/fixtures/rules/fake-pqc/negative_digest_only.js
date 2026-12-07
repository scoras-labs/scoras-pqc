// The release notes say the service is ready for ML-DSA signatures.
const { createHash } = require('node:crypto');

function etag(body) {
  return createHash('sha256').update(body).digest('hex');
}

module.exports = { etag };
