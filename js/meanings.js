"use strict";

// Plain-English meanings for names and algorithms, and helpers for dates.
// Maps are used instead of objects, so a claim called "constructor" finds nothing by accident.

const HEADER_NAMES = new Map([
  ["alg", "The algorithm used to sign the token, or to protect the key of an encrypted token"],
  ["typ", "The type of token"],
  ["cty", "The type of the content. \"JWT\" means that another token is inside"],
  ["kid", "The ID of the key, so the receiver knows which one to use"],
  ["jku", "A web address where the public keys can be found"],
  ["jwk", "A public key, written inside the token"],
  ["x5u", "A web address where the certificate can be found"],
  ["x5c", "A certificate, written inside the token"],
  ["x5t", "A SHA-1 fingerprint of the certificate"],
  ["x5t#S256", "A SHA-256 fingerprint of the certificate"],
  ["crit", "Extra rules that the receiver must understand, or it must reject the token"],
  ["b64", "Says whether the payload is in Base64URL"],
  ["enc", "The algorithm used to encrypt the content"],
  ["zip", "The compression used before encryption"],
  ["epk", "A temporary public key used to agree on the encryption key"],
]);

const CLAIM_NAMES = new Map([
  ["iss", "Issuer: who created the token"],
  ["sub", "Subject: who or what the token is about, often a user ID"],
  ["aud", "Audience: which service the token is meant for"],
  ["exp", "Expiry: the token must not be accepted at or after this time"],
  ["nbf", "Not before: the token must not be accepted before this time"],
  ["iat", "Issued at: when the token was created"],
  ["jti", "Token ID: a unique ID that can help stop the token being used twice"],
  ["auth_time", "When the user signed in"],
  ["nonce", "A one-time value that connects the token to one sign-in request"],
  ["azp", "The app that the token was issued to"],
  ["client_id", "The app that asked for the token"],
  ["sid", "Session ID"],
  ["acr", "The level of the sign-in check"],
  ["amr", "How the user signed in, such as password or one-time code"],
  ["at_hash", "A hash that connects this token to an access token"],
  ["c_hash", "A hash that connects this token to a sign-in code"],
  ["scope", "What the token allows"],
  ["scp", "What the token allows"],
  ["roles", "The roles of the user or app"],
  ["groups", "The groups of the user"],
  ["cnf", "The key that the sender must prove it has"],
  ["name", "The full name of the user"],
  ["given_name", "The first name of the user"],
  ["family_name", "The last name of the user"],
  ["preferred_username", "The username the user prefers"],
  ["email", "The email address of the user"],
  ["email_verified", "Whether the email address was confirmed"],
  ["phone_number", "The phone number of the user"],
  ["address", "The postal address of the user"],
  ["birthdate", "The birth date of the user"],
]);

const TIME_CLAIMS = ["exp", "nbf", "iat", "auth_time"];

// "bytes" lists the signature lengths that the algorithm allows. RSA has none, because it depends on the key.
const SHARED = "Shared secret (HMAC)";
const RSA = "Private and public key (RSA)";
const CURVE = "Private and public key (elliptic curve)";
const ALGORITHMS = new Map([
  ["HS256", { kind: SHARED, bytes: [32] }],
  ["HS384", { kind: SHARED, bytes: [48] }],
  ["HS512", { kind: SHARED, bytes: [64] }],
  ["RS256", { kind: RSA }],
  ["RS384", { kind: RSA }],
  ["RS512", { kind: RSA }],
  ["PS256", { kind: RSA }],
  ["PS384", { kind: RSA }],
  ["PS512", { kind: RSA }],
  ["ES256", { kind: CURVE, bytes: [64] }],
  ["ES384", { kind: CURVE, bytes: [96] }],
  ["ES512", { kind: CURVE, bytes: [132] }],
  ["ES256K", { kind: CURVE, bytes: [64] }],
  ["EdDSA", { kind: CURVE, bytes: [64, 114] }],
  ["Ed25519", { kind: CURVE, bytes: [64] }],
  ["Ed448", { kind: CURVE, bytes: [114] }],
]);

function isUnsigned(alg) {
  return typeof alg === "string" && alg.toLowerCase() === "none";
}

const LATEST_TIME = 1e11; // the year 5138. A later "date" is nearly always in milliseconds.

// Token times are seconds since 1 January 1970 (UTC).
function formatTime(seconds) {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return "a date outside the calendar range";
  if (date.getUTCFullYear() > 9999) return `the year ${date.getUTCFullYear()}`;
  return `${date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "")} UTC`;
}

const UNITS = [["year", 31557600], ["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];

function formatSpan(seconds) {
  const size = Math.round(Math.abs(seconds));
  const [unit, length] = UNITS.find(([, unitLength]) => size >= unitLength) ?? UNITS.at(-1);
  const amount = Math.floor(size / length);
  return `${amount} ${unit}${amount === 1 ? "" : "s"}`;
}

function fromNow(seconds, now) {
  if (Math.round(seconds - now) === 0) return "just now";
  return seconds > now ? `in ${formatSpan(seconds - now)}` : `${formatSpan(now - seconds)} ago`;
}

// Says only what the dates say. It never calls a token "valid", because the signature was not verified.
function describeTime(claims, now) {
  if (!claims) return { text: "Not known", note: "The dates were not read", warn: true };
  const { exp, nbf } = claims;
  if (exp === undefined) return { text: "No expiry", note: "The token gives no end date", warn: true };
  if (!Number.isFinite(exp)) return { text: "Expiry cannot be read", note: "It is not a number", warn: true };
  if (exp >= LATEST_TIME) return { text: "Expiry looks wrong", note: formatTime(exp), warn: true };
  if (exp <= now) return { text: `Expired ${fromNow(exp, now)}`, note: formatTime(exp), warn: true };
  if (Number.isFinite(nbf) && nbf > now) return { text: `Starts ${fromNow(nbf, now)}`, note: formatTime(nbf), warn: true };
  return { text: `Expires ${fromNow(exp, now)}`, note: formatTime(exp), warn: false };
}

if (typeof module !== "undefined") {
  module.exports = { HEADER_NAMES, CLAIM_NAMES, TIME_CLAIMS, LATEST_TIME, ALGORITHMS, SHARED, RSA, isUnsigned, formatTime, formatSpan, fromNow, describeTime };
}
