"use strict";

// Every check, with its reason and source. "find" returns a sentence, or null when there is nothing to report.
// Sentences name a claim but never repeat its value, so the report can be shared.

const LEVEL_NAMES = { strong: "Serious", check: "Worth checking", info: "Good to know" };
const LONG_LIFETIME = 24 * 3600; // our own limit: the standards do not give a number
const CLOCK_DIFFERENCE = 300; // five minutes
const LARGE_TOKEN = 4096;
const MIN_RSA_BYTES = 256; // 2048 bits

// Names are compared in lower case without "_", "-" or spaces, so "client_secret" and "clientSecret" match.
const SECRET_NAME = /(?:password|passwd|passphrase|secret|apikey|privatekey|secretkey|accesskey|accesstoken|refreshtoken|cardnumber|creditcard)(?:hash)?$|^(?:pwd|pin|otp|cvv|cvc)$/;
const PERSONAL_NAME = /(?:email|emailaddress|phone|phonenumber|mobile|mobilenumber|birthdate|birthday|dateofbirth|dob|nationalid|passportnumber|homeaddress|postaladdress)$|^(?:nic|nicnumber|ssn|passport|address|gender|religion|ethnicity|bloodgroup|bloodtype|disability|diagnosis|salary|name|fullname|givenname|familyname|firstname|lastname)$/;

const SECRET_VALUE = /-----BEGIN [A-Z ]*PRIVATE KEY|^AKIA[0-9A-Z]{16}$|^gh[pousr]_\w{36}/;
const EMAIL_VALUE = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
const OLD_NIC_VALUE = /^\d{9}[VX]$/i;

const RULES = [
  // The signature
  {
    id: "alg-none",
    level: "strong",
    title: "The token is not signed",
    why: "With \"alg\": \"none\" there is no signature, so anyone can change the token. Some libraries have accepted such tokens as genuine. A server should reject them unless something else protects the token.",
    reference: "RFC 8725, sections 2.1 and 3.2",
    find: ({ header, parts }) => {
      if (!isUnsigned(header.value?.alg)) return null;
      return `The header has "alg": "${header.value.alg}".${parts.length === 3 && parts[2] ? " It also has a signature part, which must be empty here." : ""}`;
    },
  },
  {
    id: "alg-missing",
    level: "strong",
    title: "The header does not name an algorithm",
    why: "The \"alg\" value is required and must be text. Without it the token is not valid.",
    reference: "RFC 7515, section 4.1.1",
    find: ({ header }) => header.value && typeof header.value.alg !== "string"
      ? (header.value.alg === undefined ? "There is no \"alg\" in the header." : "The \"alg\" in the header is not text.")
      : null,
  },
  {
    id: "alg-unknown",
    level: "check",
    title: "The algorithm is not one this tool knows",
    why: "It may be misspelled, old, or private to one system. Names are case-sensitive. A server should accept only the algorithms it chose in advance.",
    reference: "RFC 8725, sections 3.1 and 3.2",
    find: ({ header, encrypted }) => {
      const alg = header.value?.alg;
      if (encrypted || typeof alg !== "string" || isUnsigned(alg) || ALGORITHMS.has(alg)) return null;
      return `The header has "alg": "${shorten(alg)}".`;
    },
  },
  {
    id: "signature-missing",
    level: "strong",
    title: "The signature is missing",
    why: "The header names an algorithm, but nothing comes after the last dot. A server must reject this token.",
    reference: "RFC 7515, section 5.2",
    find: ({ header, parts }) => parts.length === 3 && !parts[2] && header.value && !isUnsigned(header.value.alg)
      ? "The signature part is empty."
      : null,
  },
  {
    id: "signature-damaged",
    level: "check",
    title: "The signature does not fit the algorithm",
    why: "Each of these algorithms gives a signature of a fixed length. A different length means that the token was cut, changed or labelled with the wrong algorithm. The right length does not prove that a signature is genuine.",
    reference: "RFC 7518, section 3",
    find: ({ header, parts, signature }) => {
      if (!parts[2] || !signature || isUnsigned(header.value?.alg)) return null;
      if (signature.error) return `The signature cannot be read. ${signature.error}`;
      const sizes = ALGORITHMS.get(header.value?.alg)?.bytes;
      if (!sizes || sizes.includes(signature.bytes.length)) return null;
      return `${header.value.alg} needs ${sizes.join(" or ")} bytes, but this signature has ${signature.bytes.length}.`;
    },
  },
  {
    id: "rsa-short",
    level: "strong",
    title: "The RSA signature is too short",
    why: "An RSA signature is as long as its key. Keys must have at least 2048 bits (256 bytes). Either the key is too weak or the signature was cut.",
    reference: "RFC 7518, sections 3.3 and 3.5",
    find: ({ header, signature }) => {
      if (ALGORITHMS.get(header.value?.alg)?.kind !== RSA || !signature?.bytes?.length) return null;
      const size = signature.bytes.length;
      return size < MIN_RSA_BYTES ? `The signature has ${size} bytes, which fits a ${size * 8}-bit key.` : null;
    },
  },
  {
    id: "shared-secret",
    level: "info",
    title: "The signature depends on a shared secret",
    why: "Every server that can check this token can also create one. Anyone who has a token can try to guess a weak secret without contacting the server, so use a long random one, not a password.",
    reference: "RFC 8725, sections 2.2 and 3.5",
    find: ({ header }) => ALGORITHMS.get(header.value?.alg)?.kind === SHARED ? `The algorithm is ${header.value.alg}.` : null,
  },

  // The rest of the header
  {
    id: "key-in-header",
    level: "check",
    title: "The token says which key to trust",
    why: "Anyone can write a header. If a server uses a key or address from it without checking a list of trusted ones, an attacker can sign tokens with their own key or make the server open an address.",
    reference: "RFC 8725, section 3.10",
    find: ({ header }) => {
      const names = ["jku", "jwk", "x5u", "x5c"].filter((name) => header.value && Object.hasOwn(header.value, name));
      if (!names.length) return null;
      const open = ["jku", "x5u"].some((name) => names.includes(name) && !/^https:/i.test(header.value[name]));
      return `The header contains ${listNames(names)}.${open ? " An address in it does not use https." : ""}`;
    },
  },
  {
    id: "kid-unusual",
    level: "check",
    title: "The key ID contains unusual characters",
    why: "Servers use \"kid\" to look up a key. Quotes, \"..\" and similar text can be an attempt to attack a database or read another file.",
    reference: "RFC 8725, section 3.10",
    find: ({ header }) => {
      const kid = header.value?.kid;
      if (kid === undefined) return null;
      if (typeof kid !== "string") return "The \"kid\" in the header is not text.";
      return /\.\.|^\/|[\\'"`;|<>\p{Cc}]/u.test(kid) ? "Look at the \"kid\" value in the header." : null;
    },
  },
  {
    id: "crit",
    level: "check",
    title: "The receiver must understand extra rules",
    why: "A server must reject the token if it does not support every name listed in \"crit\". The list must not be empty, and each name must also be in the header.",
    reference: "RFC 7515, section 4.1.11",
    find: ({ header }) => {
      const crit = header.value?.crit;
      if (crit === undefined) return null;
      const correct = Array.isArray(crit) && crit.length
        && crit.every((name) => typeof name === "string" && Object.hasOwn(header.value, name));
      return correct ? `"crit" lists ${listNames(crit)}.` : "The \"crit\" list is not written correctly.";
    },
  },
  {
    id: "encryption-old",
    level: "check",
    title: "The key is encrypted with an old method",
    why: "RSA1_5 has a history of attacks. The advice is to use RSA-OAEP instead.",
    reference: "RFC 8725, section 3.2",
    find: ({ header, encrypted }) => encrypted && header.value?.alg === "RSA1_5" ? "The header has \"alg\": \"RSA1_5\"." : null,
  },
  {
    id: "encryption-zip",
    level: "check",
    title: "The content was compressed before encryption",
    why: "The size of compressed data can reveal something about the hidden content.",
    reference: "RFC 8725, section 3.6",
    find: ({ header, encrypted }) => encrypted && header.value?.zip !== undefined ? "The header contains \"zip\"." : null,
  },

  // Dates
  {
    id: "exp-missing",
    level: "check",
    title: "The token has no expiry",
    why: "If someone steals it, it can work until the key is changed or the server blocks it. The standard makes \"exp\" optional, but most sign-in and access tokens need it.",
    reference: "RFC 7519, section 4.1.4",
    find: ({ payload }) => payload?.value && payload.value.exp === undefined ? "There is no \"exp\" in the payload." : null,
  },
  {
    id: "exp-long",
    level: "check",
    title: "The token works for a long time",
    why: "The longer a token works, the longer a thief can use it. This tool reports anything over 24 hours. That limit is our own choice, because the right one depends on the system. Access tokens often last minutes or hours.",
    reference: "RFC 7519, section 4.1.4",
    find: ({ payload }, now) => {
      const { exp, iat, nbf } = payload?.value ?? {};
      if (!isPlausible(exp)) return null;
      const start = [iat, nbf].find(isPlausible);
      const lifetime = exp - (start ?? now);
      if (lifetime <= LONG_LIFETIME) return null;
      return start === undefined
        ? `It still has ${formatSpan(lifetime)} left. It does not say when it was issued.`
        : `It lasts ${formatSpan(lifetime)}.`;
    },
  },
  {
    id: "time-type",
    level: "check",
    title: "A date is not a number",
    why: "Dates must be numbers: the seconds since 1 January 1970. Libraries may reject other values or ignore them, and an ignored expiry never ends.",
    reference: "RFC 7519, sections 2 and 4.1",
    find: ({ payload }) => {
      const names = timeNames(payload, (time) => !Number.isFinite(time));
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },
  {
    id: "time-milliseconds",
    level: "strong",
    title: "A date is thousands of years away",
    why: "This usually happens when a program writes milliseconds instead of seconds. An expiry like this never ends in practice.",
    reference: "RFC 7519, section 2 (NumericDate)",
    find: ({ payload }) => {
      const names = timeNames(payload, (time) => Number.isFinite(time) && time >= LATEST_TIME);
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },
  {
    id: "time-order",
    level: "check",
    title: "The dates do not make sense together",
    why: "This can be a wrong clock, a mistake in the program or a token that someone changed.",
    reference: "RFC 7519, section 4.1",
    find: ({ payload }, now) => {
      const { exp, iat, nbf } = payload?.value ?? {};
      if (isPlausible(exp) && isPlausible(iat) && exp <= iat) return "It expires before or at the moment it was issued.";
      if (isPlausible(exp) && isPlausible(nbf) && exp <= nbf) return "It expires before or at the moment it starts.";
      if (isPlausible(iat) && iat > now + CLOCK_DIFFERENCE) return "It was issued in the future, compared with the clock of this device.";
      return null;
    },
  },

  // What the payload gives away
  {
    id: "secret-in-payload",
    level: "strong",
    title: "The payload may contain a secret",
    why: "The payload is only encoded, not encrypted. Anyone who sees the token can read it. Remove the secret, and change it if this token was used or shared.",
    reference: "RFC 7519, section 12",
    find: ({ payload }) => {
      const names = findClaims(payload, ({ key, value }) =>
        (hasContent(value) && SECRET_NAME.test(key)) || (typeof value === "string" && SECRET_VALUE.test(value)) || isCardNumber(value));
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },
  {
    id: "personal-data",
    level: "check",
    title: "The payload contains personal data",
    why: "Anyone who sees the token can read it, including in logs and browser storage. Keep only what the receiver needs. A random user ID is often enough.",
    reference: "RFC 7519, section 12",
    find: ({ payload }) => {
      const names = findClaims(payload, ({ key, value }) =>
        (hasContent(value) && PERSONAL_NAME.test(key)) || (typeof value === "string" && (EMAIL_VALUE.test(value) || OLD_NIC_VALUE.test(value))));
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },

  // How the token is written
  {
    id: "duplicate-names",
    level: "strong",
    title: "The same name is used twice",
    why: "Two programs can read different values from the same token, so one may check a value that the other does not use. Names must be unique. This tool uses the last value, as JavaScript does.",
    reference: "RFC 7519, section 4, and RFC 7515, section 4",
    find: ({ header, payload }) => {
      const places = [["header", header], ["payload", payload]]
        .filter(([, part]) => part?.duplicates?.length)
        .map(([place, part]) => `${listNames(part.duplicates)} in the ${place}`);
      return places.length ? `Repeated: ${places.join(", and ")}.` : null;
    },
  },
  {
    id: "claim-type",
    level: "check",
    title: "A standard claim has the wrong type",
    why: "\"iss\", \"sub\" and \"jti\" must be text, and \"aud\" must be text or a list of text. Libraries may reject the token or compare the value wrongly.",
    reference: "RFC 7519, section 4.1",
    find: ({ payload }) => {
      const claims = payload?.value ?? {};
      const isText = (value) => typeof value === "string";
      const names = ["iss", "sub", "jti"].filter((name) => claims[name] !== undefined && !isText(claims[name]));
      const { aud } = claims;
      if (aud !== undefined && !isText(aud) && !(Array.isArray(aud) && aud.every(isText))) names.push("aud");
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },
  {
    id: "aud-missing",
    level: "info",
    title: "The token does not say who it is for",
    why: "If one issuer serves several apps, a token for one app could be used at another. In that case \"aud\" is required and each app must check it.",
    reference: "RFC 8725, section 3.9",
    find: ({ payload }) => payload?.value && payload.value.aud === undefined ? "There is no \"aud\" in the payload." : null,
  },
  {
    id: "markup",
    level: "check",
    title: "A value contains HTML",
    why: "It can run as code if a website shows this value without making it safe first. Values in a token need the same care as any other input.",
    reference: "RFC 8725, section 3.10",
    find: ({ payload }) => {
      const names = findClaims(payload, ({ value }) => typeof value === "string" && /<[a-z!/]/i.test(value));
      return names.length ? `Look at ${listNames(names)}. This page shows it as plain text.` : null;
    },
  },
  {
    id: "hidden-characters",
    level: "check",
    title: "There are hidden characters",
    why: "Invisible or direction-changing characters can make a value look like something else. This page shows them as codes, such as [U+202E].",
    reference: "Unicode Technical Report 36",
    find: ({ header, payload }) => {
      const isHidden = (text) => showHidden(text) !== text;
      const names = [header, payload].flatMap((part) =>
        findClaims(part, ({ name, value }) => isHidden(name) || (typeof value === "string" && isHidden(value))));
      return names.length ? `Look at ${listNames(names)}.` : null;
    },
  },
  {
    id: "not-base64url",
    level: "check",
    title: "The token is not written in the standard way",
    why: "Tokens use Base64URL without \"=\", \"+\" or \"/\". Some libraries will reject this one.",
    reference: "RFC 7515, section 2",
    find: ({ token }) => /[+/=]/.test(token) ? "It contains \"=\", \"+\" or \"/\"." : null,
  },
  {
    id: "large",
    level: "info",
    title: "The token is large",
    why: "It is sent with every request. Browsers only have to support cookies up to 4096 bytes, and servers limit the size of headers.",
    reference: "RFC 6265, section 6.1",
    find: ({ token }) => token.length > LARGE_TOKEN ? `It has ${token.length} characters.` : null,
  },
];

function checkToken(decoded, now) {
  const order = Object.keys(LEVEL_NAMES);
  return RULES
    .map(({ find, ...rule }) => ({ ...rule, detail: find(decoded, now) }))
    .filter((finding) => finding.detail)
    .sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
}

// Visits every name in the header or payload, including names inside lists and objects.
function findClaims(part, matches) {
  const found = [];
  const visit = (value, name, path) => {
    if (path && matches({ name, key: name.toLowerCase().replace(/[^a-z0-9]/g, ""), value })) found.push(path);
    if (value === null || typeof value !== "object") return;
    for (const [child, childValue] of Object.entries(value)) {
      // An item in a list keeps the name of the list.
      if (Array.isArray(value)) visit(childValue, name, path);
      else visit(childValue, child, path ? `${path}.${child}` : child);
    }
  };
  if (part?.value) visit(part.value, "", "");
  return [...new Set(found)];
}

function listNames(names) {
  const shown = names.slice(0, 5).map((name) => `"${shorten(name)}"`).join(", ");
  return names.length > 5 ? `${shown} and ${names.length - 5} more` : shown;
}

// "password": true or an empty value gives nothing away.
function hasContent(value) {
  return (typeof value === "string" && value !== "") || typeof value === "number" || (value !== null && typeof value === "object" && Object.keys(value).length > 0);
}

// 15 or 16 digits, a first digit used by the big card companies, and a correct check digit (Luhn).
function isCardNumber(value) {
  if (typeof value !== "string" && typeof value !== "number") return false;
  const digits = String(value).replace(/[ -]/g, "");
  if (!/^(?:3[47]\d{13}|[2456]\d{15})$/.test(digits)) return false;
  const sum = [...digits].reverse().reduce((total, digit, index) => {
    const number = index % 2 ? digit * 2 : Number(digit);
    return total + (number > 9 ? number - 9 : number);
  }, 0);
  return sum % 10 === 0;
}

function isPlausible(time) {
  return Number.isFinite(time) && time < LATEST_TIME;
}

function timeNames(payload, matches) {
  const claims = payload?.value ?? {};
  return TIME_CLAIMS.filter((name) => claims[name] !== undefined && matches(claims[name]));
}

if (typeof module !== "undefined") {
  Object.assign(globalThis, require("./decode.js"), require("./meanings.js"));
  module.exports = { RULES, LEVEL_NAMES, checkToken, isCardNumber };
}
