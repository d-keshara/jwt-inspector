"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { decodeToken } = require("../js/decode.js");
const { RULES, checkToken, isCardNumber } = require("../js/rules.js");
const { NOW, GOOD_PAYLOAD, makeToken } = require("./helpers.js");
const { encodeText } = require("../js/examples.js");

const signed = (header, signature = 64) => makeToken({ alg: "ES256", ...header }, GOOD_PAYLOAD, signature);
const claims = (extra) => makeToken(undefined, { ...GOOD_PAYLOAD, ...extra });
const encrypted = (header) => `${encodeText(JSON.stringify(header))}.a.b.c.d`;
const without = (name) => claims({ [name]: undefined });

// The full list of findings must match, so an extra false alarm also fails the test.
const CASES = {
  "good tokens": [
    [makeToken(), []],
    [signed({ typ: "JWT", kid: "projects/sample/keys/2026-01--a_b=" }), []],
    [claims({ aud: ["https://a.example", "https://b.example"] }), []],
    [claims({ email_verified: true, password: false, phone: "", nickname: "sam", username: "sam1" }), []],
    [claims({ password_changed_at: NOW, token_use: "access", secretary: "yes", pinned: 1, hostname: "web1" }), []],
    [claims({ nickname: "\u0DC1\u0DCA\u200D\u0DBB\u0DD3" }), []],
    [claims({ exp: NOW + 24 * 3600 }), []],
    [claims({ iat: NOW + 300 }), []],
    [claims({ auth_time: NOW - 100, nbf: NOW }), []],
  ],
  "no signature": [
    [makeToken({ alg: "none" }, GOOD_PAYLOAD, ""), ["alg-none"]],
    [makeToken({ alg: "nOnE" }, GOOD_PAYLOAD, ""), ["alg-none"]],
    [makeToken({ alg: "none" }, GOOD_PAYLOAD, 32), ["alg-none"]],
    [signed({}, ""), ["signature-missing"]],
  ],
  "algorithms": [
    [makeToken({ typ: "JWT" }), ["alg-missing"]],
    [signed({ alg: 5 }), ["alg-missing"]],
    [signed({ alg: null }), ["alg-missing"]],
    [signed({ alg: "es256" }), ["alg-unknown"]],
    [signed({ alg: "constructor" }), ["alg-unknown"]],
    [signed({ alg: "HS256" }, 32), ["shared-secret"]],
    [signed({ alg: "Ed25519" }), []],
    [signed({ alg: "EdDSA" }, 114), []],
  ],
  "signature length": [
    [signed({}, 63), ["signature-damaged"]],
    [signed({}, "a"), ["signature-damaged"]],
    [signed({}, "ab%"), ["signature-damaged"]],
    [signed({ alg: "HS512" }, 32), ["shared-secret", "signature-damaged"]],
    [signed({ alg: "RS256" }, 256), []],
    [signed({ alg: "PS256" }, 512), []],
    [signed({ alg: "RS256" }, 128), ["rsa-short"]],
  ],
  "header values": [
    [signed({ jku: "https://keys.example/set.json" }), ["key-in-header"]],
    [signed({ jwk: { kty: "EC" } }), ["key-in-header"]],
    [signed({ kid: "../../dev/null" }), ["kid-unusual"]],
    [signed({ kid: "/dev/null" }), ["kid-unusual"]],
    [signed({ kid: "x' OR '1'='1" }), ["kid-unusual"]],
    [signed({ kid: 7 }), ["kid-unusual"]],
    [signed({ crit: ["x-sample"], "x-sample": 1 }), ["crit"]],
    [signed({ crit: [] }), ["crit"]],
    [signed({ crit: ["not-there"] }), ["crit"]],
    [signed({ crit: "exp" }), ["crit"]],
  ],
  "encrypted tokens": [
    [encrypted({ alg: "RSA-OAEP-256", enc: "A256GCM" }), []],
    [encrypted({ alg: "RSA1_5", enc: "A256GCM", zip: "DEF" }), ["encryption-old", "encryption-zip"]],
    [encrypted({ enc: "A256GCM" }), ["alg-missing"]],
  ],
  "expiry": [
    [without("exp"), ["exp-missing"]],
    [claims({ exp: NOW + 24 * 3600 + 1 }), ["exp-long"]],
    [claims({ iat: undefined, exp: NOW + 90000 }), ["exp-long"]],
    [claims({ iat: undefined, exp: NOW - 90000 }), []],
    [claims({ iat: undefined, nbf: NOW, exp: NOW + 90000 }), ["exp-long"]],
    [claims({ exp: NOW - 900, iat: NOW - 1800 }), []],
  ],
  "dates": [
    [claims({ exp: String(NOW + 900) }), ["time-type"]],
    [claims({ exp: null }), ["time-type"]],
    [makeToken(undefined, JSON.stringify(GOOD_PAYLOAD).replace(/"exp":\d+/, '"exp":1e999')), ["time-type"]],
    [claims({ exp: (NOW + 900) * 1000 }), ["time-milliseconds"]],
    [claims({ iat: NOW * 1000 }), ["time-milliseconds"]],
    [claims({ exp: NOW }), ["time-order"]],
    [claims({ exp: -5 }), ["time-order"]],
    [claims({ nbf: NOW + 1000 }), ["time-order"]],
    [claims({ iat: NOW + 301 }), ["time-order"]],
  ],
  "secrets": [
    [claims({ password: "made-up" }), ["secret-in-payload"]],
    [claims({ dbPassword: "made-up" }), ["secret-in-payload"]],
    [claims({ settings: [{ "client-secret": "made-up" }] }), ["secret-in-payload"]],
    [claims({ pin: 1234 }), ["secret-in-payload"]],
    [claims({ note: `-----BEGIN ${"PRIVATE"} KEY-----` }), ["secret-in-payload"]],
    [claims({ payment: "4111 1111 1111 1111" }), ["secret-in-payload"]], // a public test number
  ],
  "personal data": [
    [claims({ email: "sample@shop.example" }), ["personal-data"]],
    [claims({ sub: "sample@shop.example" }), ["personal-data"]],
    [claims({ user: { dateOfBirth: "2000-01-01" } }), ["personal-data"]],
    [claims({ ref: "000000000V" }), ["personal-data"]],
    [claims({ nic: 200000000000 }), ["personal-data"]],
  ],
  "writing": [
    [makeToken('{"alg":"none","alg":"ES256"}'), ["duplicate-names"]],
    [makeToken(undefined, JSON.stringify(GOOD_PAYLOAD).replace("{", '{"sub":"admin",')), ["duplicate-names"]],
    [claims({ sub: 12 }), ["claim-type"]],
    [claims({ aud: ["https://a.example", 5] }), ["claim-type"]],
    [without("aud"), ["aud-missing"]],
    [claims({ nickname: "<img src=x onerror=alert(1)>" }), ["markup"]],
    [claims({ nickname: "a < b" }), []],
    [claims({ nickname: "sam\u202Enimda" }), ["hidden-characters"]],
    [claims({ "sub\u200B": "x" }), ["hidden-characters"]],
    [`${makeToken()}==`, ["not-base64url"]],
    [claims({ list: "x".repeat(4000) }), ["large"]],
  ],
};

for (const [group, cases] of Object.entries(CASES)) {
  test(group, () => {
    for (const [token, expected] of cases) {
      const decoded = decodeToken(token);
      assert.equal(decoded.error, undefined);
      const context = JSON.stringify([decoded.header.value, decoded.payload?.value]).slice(0, 300);
      assert.equal(decoded.payload?.error, undefined, context);
      assert.deepEqual(checkToken(decoded, NOW).map(({ id }) => id).sort(), [...expected].sort(), context);
    }
  });
}

test("every rule has a test, a reason and a source", () => {
  const tested = new Set(Object.values(CASES).flat().flatMap(([, ids]) => ids));
  for (const { id, title, why, reference } of RULES) {
    assert.ok(tested.has(id), `${id} has no test`);
    assert.ok(title && why && reference, id);
  }
});

test("serious findings come first", () => {
  const token = makeToken({ alg: "HS256" }, { password: "made-up" }, 32);
  assert.deepEqual(checkToken(decodeToken(token), NOW).map(({ level }) => level), ["strong", "check", "info", "info"]);
});

test("card numbers need the right length, start and check digit", () => {
  assert.ok(isCardNumber("4111-1111-1111-1111"));
  assert.ok(isCardNumber(378282246310005)); // a public test number
  for (const value of ["4111111111111112", "1800000000000000", 1800000000, "", null, true]) assert.ok(!isCardNumber(value));
});
