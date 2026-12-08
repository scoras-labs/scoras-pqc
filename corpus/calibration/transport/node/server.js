'use strict';

const https = require('node:https');
const tls = require('node:tls');
const { constants } = require('node:crypto');
const fs = require('node:fs');
const { handle, pipe } = require('./handlers');

const key = fs.readFileSync(process.env.TLS_KEY_FILE);
const cert = fs.readFileSync(process.env.TLS_CERT_FILE);

// The report clients are old: nothing newer for any socket of this process.
tls.DEFAULT_MAX_VERSION = 'TLSv1.2';
tls.DEFAULT_ECDH_CURVE = 'prime256v1';

const partner = https.createServer({ key, cert, secureProtocol: 'TLSv1_2_method' }, handle);
const batch = tls.createServer({ key, cert, secureOptions: constants.SSL_OP_NO_TLSv1_3 }, pipe);
const site = https.createServer({ key, cert, minVersion: 'TLSv1.2' }, handle);
const admin = https.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768:X25519' }, handle);
const status = https.createServer({ key, cert, ecdhCurve: 'auto' }, handle);

module.exports = { partner, batch, site, admin, status };
