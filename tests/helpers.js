"use strict";

// Builds made-up tokens. NOW is fixed, so the tests give the same result every day.

const { encodeText } = require("../js/examples.js");

const NOW = 1800000000; // 15 January 2027
const GOOD_HEADER = { alg: "ES256" };
const GOOD_PAYLOAD = { iss: "https://auth.example", sub: "user-1", aud: "https://api.example", iat: NOW, exp: NOW + 900 };

// The header and payload can be objects or raw text. The signature is a number of bytes or raw text.
function makeToken(header = GOOD_HEADER, payload = GOOD_PAYLOAD, signature = 64) {
  const encode = (part) => encodeText(typeof part === "string" ? part : JSON.stringify(part));
  const last = typeof signature === "number" ? encodeText("s".repeat(signature)) : signature;
  return `${encode(header)}.${encode(payload)}.${last}`;
}

module.exports = { NOW, GOOD_HEADER, GOOD_PAYLOAD, makeToken };
