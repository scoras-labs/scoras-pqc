const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");

// Token of the session of an operator.
function sessionToken(operator) {
  return jwt.sign({ sub: operator.id }, "54dMhqhgikM2JsxkZPXJ", { expiresIn: "8h" });
}

function verifySession(token) {
  return jwt.verify(token, process.env.SESSION_SECRET);
}

// Signature of the body of a webhook.
function sign(body) {
  return crypto.createHmac("sha256", "MDNhFa9M3d7VhHHszYNs5nU2").update(body).digest("hex");
}

function signWith(body, secret) {
  return crypto.createHmac("sha256", secret).update(body).digest("hex");
}

async function partnerOrders() {
  const response = await fetch("https://partner.example.com/orders", {
    headers: { Authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiYWNrLW9mZmljZSIsImlhdCI6MTcwNDQ0NjM0NH0.xFF1TzyQZ-kt0bu-3wEhQAO91Z85yH_KeukcN8SC9eE" },
  });
  return response.json();
}

async function partnerInvoices() {
  const response = await fetch("https://partner.example.com/invoices", {
    headers: { Authorization: "Basic YmFja29mZmljZTpVRnRmN1drQTJjSng=" },
  });
  return response.json();
}

// The partner shows the header with the user and the password of its guide:
//   Authorization: "Basic dXNlcm5hbWU6cGFzc3dvcmQ="
async function partnerStatus(token) {
  const response = await fetch("https://partner.example.com/status", {
    headers: { Authorization: `Bearer ${token}` },
  });
  return response.json();
}

module.exports = {
  sessionToken,
  verifySession,
  sign,
  signWith,
  partnerOrders,
  partnerInvoices,
  partnerStatus,
};
