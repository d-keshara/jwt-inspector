"use strict";

// Turns pasted text into the parts of a token. It only reads: nothing here verifies a signature.
// The input is treated as hostile, so every step can fail with a clear message.

const MAX_INPUT = 100000;
const MAX_DEPTH = 32;

// A token starts with "{" in Base64URL, which is always "e" and then "w" or "y".
const TOKEN_START = /^e[wy]/;
const TOKEN_IN_TEXT = /(?<![\w.-])e[wy][\w-]*\.[\w-]*\.[\w-]*(?:\.[\w-]*\.[\w-]*)?/g;

// Finds the token in what was pasted. Returns { token, notes } or { error }.
function findToken(input) {
  if (input.length > MAX_INPUT) return { error: `This text is too long. The limit is ${MAX_INPUT} characters.` };
  const text = input
    .trim()
    .replace(/^authorization\s*:\s*/i, "")
    .replace(/^bearer\s+/i, "")
    .replace(/^["'`]+/, "")
    .replace(/(?<!["'`,;])["'`,;]+$/, "");
  if (!text) return { error: "Paste a token first." };

  if (!/\s/.test(text) && TOKEN_START.test(text)) return { token: text, notes: [] };

  const lines = text.split(/[\r\n]+/).map((line) => line.trim());
  if (isWrappedToken(lines)) {
    return { token: lines.join(""), notes: ["The token was split over several lines, so the line breaks were removed."] };
  }

  const found = text.match(TOKEN_IN_TEXT) ?? [];
  if (found.length) {
    const more = found.length > 1 ? ` ${found.length} tokens were found and only the first one was read.` : "";
    return { token: found[0], notes: [`The token was found inside other text, which was ignored.${more}`] };
  }
  if (/^\{/.test(text) && /"(?:payload|ciphertext)"\s*:/.test(text)) {
    return { error: "This is the JSON form of a signed or encrypted message. This tool reads only the compact form, which has dots between its parts." };
  }
  return { error: "No token was found in this text. A token usually starts with \"eyJ\" and has two dots." };
}

function isWrappedToken(lines) {
  return lines.length > 1
    && TOKEN_START.test(lines[0])
    && lines.every((line) => /^[\w.+/=-]+$/.test(line))
    && !lines.slice(1).some((line) => /^e[wy][\w-]*\.[\w-]*\./.test(line)); // a second token
}

// Returns { error }, or the token with a header, payload and signature.
// The header or payload has its own "error" if only that part cannot be read.
function decodeToken(input) {
  const { error, token, notes } = findToken(input);
  if (error) return { error };

  const parts = token.split(".");
  if (parts.length !== 3 && parts.length !== 5) {
    return { error: `This text has ${parts.length} ${parts.length === 1 ? "part" : "parts"}. A signed token has 3 and an encrypted token has 5, with dots between them. Part of it may be missing. An unsigned token still ends with a dot.` };
  }

  const encrypted = parts.length === 5;
  const header = readPart(parts[0], "header");
  const result = { token, notes, parts, encrypted, header, payload: null, signature: null };
  if (encrypted) {
    if (header.error) return { error: `The header cannot be read. ${header.error}` };
    return result;
  }

  result.payload = header.value?.b64 === false
    ? { error: "The header says b64 is false, so the payload is not in Base64URL. This tool does not read that form." }
    : readPart(parts[1], "payload");
  result.signature = decodeBase64Url(parts[2]);
  if (header.error && result.payload.error) {
    return { error: `This does not look like a token. The header cannot be read. ${header.error}` };
  }
  return result;
}

function readPart(encoded, name) {
  if (!encoded) return { error: `The ${name} is empty.` };
  const { error, bytes } = decodeBase64Url(encoded);
  if (error) return { error };
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { error: "It is not valid UTF-8 text." };
  }
  if (name === "payload" && TOKEN_START.test(text) && text.split(".").length >= 3) {
    return { error: "It holds another token (a nested token). This tool does not open it." };
  }
  return readJson(text);
}

// Accepts "=" and the normal Base64 letters too. A rule reports them, because the standard does not allow them.
function decodeBase64Url(encoded) {
  const text = encoded.replace(/(?<!=)=+$/, "");
  if (/[^\w+/-]/.test(text)) return { error: "It contains characters that Base64URL does not use." };
  if (text.length % 4 === 1) return { error: "Its length is impossible for Base64URL, so a part is missing or added." };
  const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  return { bytes: Uint8Array.from(binary, (char) => char.charCodeAt(0)) };
}

// JSON.parse does the reading. It hides duplicate names and changes very large numbers,
// so the text is then read again, piece by piece, to show what is really there.
function readJson(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return { error: "It is not valid JSON." };
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { error: "It is valid JSON, but not an object with names and values." };
  }

  const pieces = [...text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:,]|[^\s{}[\]:,"]+/g)];
  const entries = []; // top-level names with their values exactly as written
  const duplicates = [];
  const open = []; // the names already used in each open object
  let valueStart = 0;
  for (const [index, piece] of pieces.entries()) {
    const symbol = piece[0];
    if (open.length === 1 && (symbol === "," || symbol === "}") && entries.length) {
      entries.at(-1).raw = text.slice(valueStart, piece.index).trim();
    }
    if (symbol === "{" || symbol === "[") {
      open.push(new Set());
      if (open.length > MAX_DEPTH) return { error: `It is nested more than ${MAX_DEPTH} levels deep.` };
    } else if (symbol === "}" || symbol === "]") {
      open.pop();
    } else if (pieces[index + 1]?.[0] === ":") {
      const name = JSON.parse(symbol);
      if (open.at(-1).has(name)) duplicates.push(name);
      open.at(-1).add(name);
      if (open.length === 1) {
        entries.push({ name, raw: "" });
        valueStart = pieces[index + 1].index + 1;
      }
    }
  }
  return { value, entries, duplicates: [...new Set(duplicates)], pretty: formatJson(pieces.map((piece) => piece[0])) };
}

function formatJson(pieces) {
  let depth = 0;
  let output = "";
  const newLine = () => `\n${"  ".repeat(depth)}`;
  pieces.forEach((piece, index) => {
    const previous = pieces[index - 1];
    if (piece === "}" || piece === "]") {
      depth -= 1;
      output += (previous === "{" || previous === "[" ? "" : newLine()) + piece;
      return;
    }
    if (previous === "{" || previous === "[" || previous === ",") output += newLine();
    output += piece === ":" ? ": " : showHidden(piece);
    if (piece === "{" || piece === "[") depth += 1;
  });
  return output;
}

// Control, invisible and direction-changing characters can disguise text, so they are shown as codes.
// The two joiners U+200C and U+200D are left alone: Sinhala and other scripts need them.
const HIDDEN = /(?![\u200C\u200D])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\u115F\u1160\u3164\uFFA0]/gu;

function showHidden(text) {
  return String(text).replace(HIDDEN, (char) => `[U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
}

function shorten(text, limit = 60) {
  const letters = [...showHidden(text)];
  return letters.length > limit ? `${letters.slice(0, limit).join("")}...` : letters.join("");
}

if (typeof module !== "undefined") module.exports = { MAX_INPUT, MAX_DEPTH, HIDDEN, decodeToken, decodeBase64Url, readJson, showHidden, shorten };
