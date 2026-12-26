"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { inspectToken, listClaims, buildReport } = require("../js/inspect.js");
const { CLAIM_NAMES, HEADER_NAMES, formatSpan, formatTime } = require("../js/meanings.js");
const { EXAMPLES, buildExample, encodeText } = require("../js/examples.js");
const { MAX_INPUT } = require("../js/decode.js");
const { NOW, GOOD_PAYLOAD, makeToken } = require("./helpers.js");

const claims = (extra) => makeToken(undefined, { ...GOOD_PAYLOAD, ...extra });
const fact = (token, name) => inspectToken(token, NOW).facts.find((item) => item.name === name).value;

for (const example of EXAMPLES) {
  test(`sample: ${example.label}`, () => {
    const result = inspectToken(buildExample(example, NOW), NOW);
    assert.deepEqual(result.findings.map(({ id }) => id), example.finds);
  });
}

test("a clean result never says the token is safe or valid", () => {
  const result = inspectToken(makeToken(), NOW);
  assert.equal(result.title, "No problems found by these checks");
  assert.match(result.message, /does not mean that the token is safe/);
  assert.equal(fact(makeToken(), "Signature"), "Not verified");
  assert.doesNotMatch(buildReport(result), /\bis valid\b|\bis safe\b(?!\. The)/i);
});

test("a token without a signature says so", () => {
  for (const token of [makeToken({ alg: "none" }, GOOD_PAYLOAD, ""), makeToken(undefined, undefined, "")]) {
    assert.equal(fact(token, "Signature"), "None");
    assert.match(inspectToken(token, NOW).message, /There is no signature/);
  }
});

test("unread parts are never shown as a clean result", () => {
  const badPayload = inspectToken(`${encodeText('{"alg":"ES256"}')}.***.${"a".repeat(86)}`, NOW);
  assert.match(badPayload.title, /^Only partly checked/);
  assert.match(badPayload.message, /payload cannot be read.*checks for that part were not made/);
  assert.equal(badPayload.facts[2].value, "Not known");

  const badHeader = inspectToken(`***.${encodeText("{}")}.aaaa`.replace("***", "eyJ"), NOW);
  assert.match(badHeader.title, /^Only partly checked/);

  const hidden = inspectToken(`${encodeText('{"alg":"dir","enc":"A256GCM"}')}..a.b.c`, NOW);
  assert.match(hidden.title, /^Only the header was checked/);
  assert.match(hidden.message, /dates and claims were not checked/);
});

test("the time is described from the dates", () => {
  assert.equal(fact(claims({}), "Time"), "Expires in 15 minutes");
  assert.equal(fact(claims({ exp: NOW }), "Time"), "Expired just now");
  assert.equal(fact(claims({ iat: NOW - 9000, exp: NOW - 7200 }), "Time"), "Expired 2 hours ago");
  assert.equal(fact(claims({ nbf: NOW + 60 }), "Time"), "Starts in 1 minute");
  assert.equal(fact(claims({ exp: undefined }), "Time"), "No expiry");
  assert.equal(fact(claims({ exp: NOW * 1000 }), "Time"), "Expiry looks wrong");
  assert.equal(fact(claims({ exp: "soon" }), "Time"), "Expiry cannot be read");
});

test("odd dates do not break the page", () => {
  assert.equal(formatTime(NOW), "2027-01-15 08:00:00 UTC");
  assert.equal(formatTime(NOW + 0.5), "2027-01-15 08:00:00 UTC");
  assert.match(formatTime(NOW * 1000), /^the year 590\d\d$/);
  assert.match(formatTime(1e300), /outside the calendar/);
  assert.equal(formatSpan(31557600 * 2), "2 years");
  for (const exp of [1e300, -1e300, 0, -1, 0.1, [], {}, true]) {
    const result = inspectToken(claims({ exp }), NOW);
    assert.ok(result.title);
    listClaims(result.payload, CLAIM_NAMES, NOW);
    buildReport(result);
  }
});

test("claims are explained and shown exactly as written", () => {
  const { payload, header } = inspectToken(makeToken(undefined, `{"exp":${NOW},"id":12345678901234567890,"constructor":"x","iat":"${NOW}"}`), NOW);
  const rows = listClaims(payload, CLAIM_NAMES, NOW);
  assert.match(rows[0].meaning, /Expiry.*2027-01-15 08:00:00 UTC/);
  assert.equal(rows[1].value, "12345678901234567890");
  assert.match(rows[2].meaning, /Not a common name/);
  assert.doesNotMatch(rows[3].meaning, /2027/);
  assert.match(listClaims(header, HEADER_NAMES, NOW)[0].meaning, /algorithm/);
});

test("the report does not repeat the token or its values", () => {
  const token = claims({ password: "made-up-example", email: "sample@shop.example", sub: "user-77" });
  const report = buildReport(inspectToken(token, NOW));
  for (const text of ["made-up-example", "sample@shop", "user-77", ...token.split(".")]) assert.ok(!report.includes(text), text);
  assert.match(report, /Look at "password"/);
  assert.match(report, /Not verified/);
});

test("huge hostile input finishes quickly", () => {
  const fill = (text) => text.repeat(Math.ceil(MAX_INPUT / text.length)).slice(0, MAX_INPUT);
  const payload = (text) => `${encodeText('{"alg":"ES256"}')}.${encodeText(text)}.aaaa`;
  const inputs = [
    ...["ey", "eyJ.", "\"", "\" ", "'x", " \n", ".", "=", "=a", "eyJ=", "Bearer ", "a@"].map(fill),
    `eyJ${fill("=").slice(5)}a`,
    payload(`{"a":"${"\\\\".repeat(30000)}"}`),
    payload(`{"a":"${"-----BEGIN ".repeat(6000)}"}`),
    payload(`{${Array.from({ length: 6000 }, (_, i) => `"k${i}":1`).join()}}`),
    payload(`{"a":[${"[],".repeat(20000)}1]}`),
    payload("[".repeat(70000)),
    payload(`{"a":${"9".repeat(70000)}}`),
    payload(`{"exp":1,${"\"password\":\"x\",".repeat(4000)}"b":1}`),
  ];
  const start = performance.now();
  for (const input of inputs) {
    const result = inspectToken(input, NOW);
    if (!result.error) buildReport(result);
  }
  assert.ok(performance.now() - start < 5000, `took ${performance.now() - start} ms`);
});

test("the README example and the number of checks are true", () => {
  const read = (file) => require("node:fs").readFileSync(require("node:path").join(__dirname, "..", file), "utf8");
  const readme = read("README.md");
  const [, token, findings] = [...readme.matchAll(/```text\n([\s\S]*?)```/g)].slice(0, 2).reduce((all, match) => [...all, match[1].trim()], [""]);
  assert.ok(buildReport(inspectToken(token, NOW)).includes(findings));
  const { RULES } = require("../js/rules.js");
  assert.ok(readme.includes(`all ${RULES.length} checks`));
  assert.ok(read("CHANGELOG.md").includes(`${RULES.length} checks`));
  for (const { title } of RULES) assert.ok(read("docs/manual.md").includes(`| ${title} |`), title);
});
