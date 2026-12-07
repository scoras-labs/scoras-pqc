const crypto = require("crypto");
const fs = require("fs");

function etag(buffer) {
  return crypto.createHash("md5").update(buffer).digest("hex");
}

function cacheKey(url) {
  return "img:" + crypto.createHash("sha1").update(url).digest("hex").slice(0, 16);
}

function duplicateOf(file, known) {
  const md5 = crypto.createHash("md5");
  md5.update(fs.readFileSync(file));
  return known.get(md5.digest("base64"));
}

function shuffle(items) {
  return items.sort(() => Math.random() - 0.5);
}

function placeholderColor() {
  return "#" + Math.floor(Math.random() * 0xffffff).toString(16);
}

module.exports = { etag, cacheKey, duplicateOf, shuffle, placeholderColor };
