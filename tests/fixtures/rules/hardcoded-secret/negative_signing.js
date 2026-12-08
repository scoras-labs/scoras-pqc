const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

// must not fire: the secret is read at runtime or given by the caller
exports.session = (user) => jwt.sign({ sub: user.id }, process.env.SESSION_SECRET, { expiresIn: "8h" });
exports.seal = (body, key) => crypto.createHmac("sha256", key).update(body).digest("hex");
