"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { MAX_INPUT, MAX_DEPTH, decodeToken, decodeBase64Url, readJson, showHidden } = require("../js/decode.js");
const { encodeText } = require("../js/examples.js");
const { GOOD_PAYLOAD, makeToken } = require("./helpers.js");

const TOKEN = makeToken();

test("reads a signed token", () => {
  const result = decodeToken(TOKEN);
  assert.equal(result.header.value.alg, "ES256");
  assert.deepEqual(result.payload.value, GOOD_PAYLOAD);
  assert.equal(result.signature.bytes.length, 64);
  assert.deepEqual(result.notes, []);
});

test("finds the token in the text people really paste", () => {
  const cases = {
    "spaces around it": `  ${TOKEN}\n`,
    "quotes": `"${TOKEN}",`,
    "Bearer": `Bearer ${TOKEN}`,
    "Authorization header": `authorization: bearer ${TOKEN}`,
    "whole request": `GET /orders HTTP/1.1\r\nHost: api.example\r\nAuthorization: Bearer ${TOKEN}\r\nAccept: */*`,
    "JSON response": `{"access_token":"${TOKEN}","token_type":"Bearer"}`,
    "web address": `https://app.example/?token=${TOKEN}&page=1`,
    "sentence": `The token is ${TOKEN}. Please check it.`,
    "wrapped lines": TOKEN.replace(/.{40}/g, "$&\r\n"),
    "two tokens": `${TOKEN}\n${makeToken({ alg: "none" }, {}, "")}`,
  };
  for (const [name, text] of Object.entries(cases)) assert.equal(decodeToken(text).token, TOKEN, name);
});

test("says when the text was changed or some of it was ignored", () => {
  assert.match(decodeToken(TOKEN.replace(".", ".\n")).notes[0], /line breaks were removed/);
  assert.match(decodeToken(`token=${TOKEN}`).notes[0], /inside other text/);
  assert.match(decodeToken(`${TOKEN}\n${TOKEN}`).notes[0], /2 tokens were found and only the first/);
});

test("gives an error, never a result, when there is no token", () => {
  const cases = [
    ["", /Paste a token/],
    ["   \n ", /Paste a token/],
    ["Bearer ", /No token/],
    ["hello", /No token/],
    ["a.b.c", /No token/],
    ["<script>alert(1)</script>", /No token/],
    ['{"payload":"eyJ","signatures":[]}', /JSON form/],
    ["eyJhbGciOiJub25lIn0", /1 part\./],
    ["eyJhbGciOiJub25lIn0.e30", /2 parts/],
    [`${TOKEN}.x`, /4 parts/],
    ["eyJ.%%%.x", /does not look like a token/],
    ["x".repeat(MAX_INPUT + 1), /too long/],
  ];
  for (const [text, message] of cases) {
    const result = decodeToken(text);
    assert.match(result.error ?? "no error", message, text.slice(0, 40));
    assert.deepEqual(Object.keys(result), ["error"]);
  }
});

test("reads the good part when the other part is damaged", () => {
  const header = encodeText('{"alg":"HS256"}');
  const damaged = {
    "e30*": /characters/,
    "e30aa": /length is impossible/,
    "_w": /UTF-8/,
    "": /empty/,
    [encodeText("not json")]: /not valid JSON/,
    [encodeText("[1]")]: /not an object/,
    [encodeText("null")]: /not an object/,
    [encodeText("\uFEFF{}")]: /not valid JSON/,
    [encodeText(TOKEN)]: /another token/,
  };
  for (const [payload, message] of Object.entries(damaged)) {
    const result = decodeToken(`${header}.${payload}.x`);
    assert.equal(result.header.value.alg, "HS256");
    assert.match(result.payload.error, message, payload);
  }
  assert.match(decodeToken(`${encodeText("{")}.e30.x`).header.error, /not valid JSON/);
});

test("does not guess a payload that is not encoded (b64: false)", () => {
  assert.match(decodeToken(makeToken({ alg: "ES256", b64: false, crit: ["b64"] })).payload.error, /b64 is false/);
});

test("reads only the header of an encrypted token", () => {
  const result = decodeToken(`${encodeText('{"alg":"dir","enc":"A256GCM"}')}..aaaa.bbbb.cccc`);
  assert.equal(result.encrypted, true);
  assert.equal(result.payload, null);
  assert.match(decodeToken("eyJ.a.b.c.d").error, /header cannot be read/);
});

test("Base64URL: letters, padding and impossible input", () => {
  assert.deepEqual([...decodeBase64Url("-_8").bytes], [251, 255]);
  assert.deepEqual([...decodeBase64Url("+/8=").bytes], [251, 255]);
  assert.equal(decodeBase64Url("").bytes.length, 0);
  assert.ok(decodeBase64Url("a").error);
  assert.ok(decodeBase64Url("ab=c").error);
  assert.ok(decodeBase64Url("a b").error);
});

test("shows every repeated name with its exact value", () => {
  const json = readJson('{"role":"user", "id":12345678901234567890, "r\\u006fle":"admin","n":{"a":1,"a":2}}');
  assert.deepEqual(json.entries, [
    { name: "role", raw: '"user"' },
    { name: "id", raw: "12345678901234567890" },
    { name: "role", raw: '"admin"' },
    { name: "n", raw: '{"a":1,"a":2}' },
  ]);
  assert.deepEqual(json.duplicates, ["role", "a"]);
  assert.match(json.pretty, /"id": 12345678901234567890/);
});

test("the same name in different objects is not a repeat", () => {
  assert.deepEqual(readJson('{"a":{"x":1},"b":{"x":1},"c":[{"x":1},{"x":2}],"d":"x"}').duplicates, []);
});

test("text that looks like JSON symbols stays inside its value", () => {
  const json = readJson('{"a":"},{\\"b\\":[","c":"\\\\"}');
  assert.deepEqual(json.entries.map(({ name }) => name), ["a", "c"]);
  assert.deepEqual(JSON.parse(json.pretty), { a: '},{"b":[', c: "\\" });
});

test("the decoded text is laid out like JSON.stringify", () => {
  for (const value of [{}, { a: [] }, { a: { b: [1, { c: null }], d: "x" }, e: true }]) {
    assert.equal(readJson(JSON.stringify(value)).pretty, JSON.stringify(value, null, 2));
  }
});

test("names that JavaScript uses itself are treated as normal names", () => {
  const json = readJson('{"__proto__":{"alg":"x"},"constructor":1}');
  assert.deepEqual(json.entries.map(({ name }) => name), ["__proto__", "constructor"]);
  assert.equal(json.value.alg, undefined);
  assert.equal({}.alg, undefined);
});

test("very deep nesting is refused", () => {
  const nest = (levels) => `{"a":${"[".repeat(levels)}${"]".repeat(levels)}}`;
  assert.equal(readJson(nest(MAX_DEPTH - 1)).error, undefined);
  assert.ok(readJson(nest(MAX_DEPTH)).error);
  assert.ok(readJson(nest(40000)).error);
});

test("hidden characters become codes, but Sinhala is not changed", () => {
  assert.equal(showHidden("a\u202Eb\u0000\u200Bc"), "a[U+202E]b[U+0000][U+200B]c");
  const sinhala = "\u0DC1\u0DCA\u200D\u0DBB\u0DD3 \u0DBD\u0D82\u0D9A\u0DCF";
  assert.equal(showHidden(sinhala), sinhala);
});
