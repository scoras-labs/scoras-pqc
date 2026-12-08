const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

// A literal where a function takes the secret.
exports.session = (user) => jwt.sign({ sub: user.id }, "session-signing-secret", { expiresIn: "8h" });
exports.seal = (body) => crypto.createHmac("sha256", "k7Qm2xWp9LrT4Hd3").update(body).digest("hex");
