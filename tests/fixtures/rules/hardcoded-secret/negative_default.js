// must not fire: read from the environment, or a default that is not a secret
const apiKey = process.env.API_KEY;
const token = process.env.API_TOKEN || "";
const port = process.env.PORT || "3000-default";
const tokenUrl = process.env.TOKEN_URL || "https://auth.example.com/token";

module.exports = { apiKey, token, port, tokenUrl };
