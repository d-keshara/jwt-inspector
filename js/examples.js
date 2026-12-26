"use strict";

// Made-up samples. They are built when they are needed, so their dates stay current and the code stays readable.
// The signatures are not real: they are the words "made-up signature" repeated to the right length.
// "finds" lists the expected findings, and the tests check them.

const EXAMPLES = [
  {
    label: "Good settings",
    header: { alg: "ES256", typ: "at+jwt", kid: "sample-key-1" },
    payload: (now) => ({ iss: "https://auth.example", sub: "user-1001", aud: "https://api.example", iat: now, exp: now + 900, jti: "sample-1", scope: "orders:read" }),
    signature: 64,
    finds: [],
  },
  {
    label: "Not signed",
    header: { alg: "none", typ: "JWT" },
    payload: (now) => ({ iss: "https://auth.example", sub: "user-1001", aud: "https://shop.example", iat: now, exp: now + 900, role: "admin" }),
    signature: 0,
    finds: ["alg-none"],
  },
  {
    label: "Never expires",
    header: { alg: "HS256", typ: "JWT" },
    payload: (now) => ({ iss: "https://auth.example", sub: "user-1001", iat: now - 90 * 86400 }),
    signature: 32,
    finds: ["exp-missing", "shared-secret", "aud-missing"],
  },
  {
    label: "Secrets inside",
    header: { alg: "HS256", typ: "JWT" },
    payload: (now) => ({
      iss: "https://auth.example", aud: "https://shop.example", iat: now, exp: now + 30 * 86400,
      user: { full_name: "Sample Person", email: "sample@shop.example", password: "made-up-example" },
    }),
    signature: 32,
    finds: ["secret-in-payload", "exp-long", "personal-data", "shared-secret"],
  },
  {
    label: "Expired",
    header: { alg: "RS256", typ: "JWT", kid: "sample-key-2" },
    payload: (now) => ({ iss: "https://auth.example", sub: "user-1001", aud: "https://shop.example", iat: now - 7200, exp: now - 3600 }),
    signature: 256,
    finds: [],
  },
  {
    label: "Hostile header",
    header: { alg: "RS256", jku: "http://keys.test/set.json", kid: "../../sample.key" },
    payload: (now) => ({ iss: "https://auth.example", sub: "user-1001", aud: "https://shop.example", iat: now, exp: (now + 900) * 1000, nickname: "<img src=x onerror=alert(1)>" }),
    signature: 256,
    finds: ["time-milliseconds", "key-in-header", "kid-unusual", "markup"],
  },
];

function buildExample({ header, payload, signature }, now = Math.floor(Date.now() / 1000)) {
  const fakeSignature = "made-up signature ".repeat(15).slice(0, signature);
  return [JSON.stringify(header), JSON.stringify(payload(now)), fakeSignature].map(encodeText).join(".");
}

function encodeText(text) {
  const binary = Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join("");
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

if (typeof module !== "undefined") module.exports = { EXAMPLES, buildExample, encodeText };
