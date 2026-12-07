const { createHash } = require('node:crypto');

// A short name for a render job and a bucket for a sample: identifiers.
function jobName(props) {
  return createHash('sha1').update(JSON.stringify(props)).digest('hex').slice(0, 12);
}

function cacheKey(url) {
  return createHash('md5').update(url).digest('hex');
}

module.exports = { jobName, cacheKey };
