"use strict";

// Joins the steps: text -> decoded token -> findings -> summary and report.

// "now" is in seconds, so the tests can choose the time.
// Returns { error } or everything the page needs.
function inspectToken(input, now = Math.floor(Date.now() / 1000)) {
  const decoded = decodeToken(input);
  if (decoded.error) return decoded;
  const findings = checkToken(decoded, now);
  return { ...decoded, now, findings, ...summarise(decoded, findings, now) };
}

function summarise({ encrypted, header, payload, parts }, findings, now) {
  const alg = header.value?.alg;
  const noSignature = !encrypted && (isUnsigned(alg) || !parts[2]);
  const trust = noSignature ? "There is no signature" : "The signature was not verified";
  const problems = findings.filter(({ level }) => level !== "info").length;
  const found = problems ? `${problems} possible ${problems === 1 ? "problem" : "problems"} found` : "No problems found by these checks";
  const unread = [["header", header], ["payload", payload]].filter(([, part]) => part?.error);

  let title = found;
  let message = problems
    ? `Read the reasons below. ${trust}, so do not trust the content.`
    : `This does not mean that the token is safe. ${trust}, so anyone could have written the content.`;
  if (encrypted) {
    title = `Only the header was checked. ${found}`;
    message = "The content is encrypted, and only the owner of the key can read it. Its dates and claims were not checked.";
  } else if (unread.length) {
    title = `Only partly checked. ${found}`;
    message = `${unread.map(([name, part]) => `The ${name} cannot be read. ${part.error}`).join(" ")} The checks for that part were not made.`;
  }

  const time = describeTime(payload?.value, now);
  const facts = [
    noSignature
      ? { name: "Signature", value: "None", note: "There is nothing to verify", warn: true }
      : { name: "Signature", value: "Not verified", note: "This needs the right key", warn: true },
    { name: "Algorithm", value: alg === undefined ? "Not known" : shorten(typeof alg === "string" ? alg : JSON.stringify(alg), 24), note: describeAlgorithm(header, encrypted), warn: !encrypted && !ALGORITHMS.has(alg) },
    { name: "Time", value: time.text, note: time.note, warn: time.warn },
    { name: "Type", value: encrypted ? "Encrypted (JWE)" : noSignature ? "Not signed" : "Signed (JWS)", note: encrypted ? "The content is hidden" : "Anyone can read the content", warn: noSignature },
  ];
  return { title, message, facts };
}

function describeAlgorithm(header, encrypted) {
  const alg = header.value?.alg;
  if (encrypted) return `Content encryption: ${shorten(header.value.enc ?? "not given", 24)}`;
  if (isUnsigned(alg)) return "No signature";
  return ALGORITHMS.get(alg)?.kind ?? "Not one this tool knows";
}

// Rows for the header and payload tables, with the value exactly as it was written.
function listClaims(part, meanings, now) {
  return part.entries.map(({ name, raw }) => {
    const value = raw.startsWith("\"") ? JSON.parse(raw) : raw;
    let meaning = meanings.get(name) ?? "Not a common name. The app that made the token decides what it means";
    const time = Number(raw);
    if (meanings === CLAIM_NAMES && TIME_CLAIMS.includes(name) && !raw.startsWith("\"") && raw !== "null" && Number.isFinite(time)) {
      meaning += `. ${formatTime(time)} (${fromNow(time, now)})`;
    }
    return { name: showHidden(name), value: showHidden(value), meaning };
  });
}

// A plain-text report. It has no part of the token and, apart from dates, no values from the payload.
function buildReport({ title, message, facts, findings, notes, now }) {
  const lines = ["JWT Inspector report", `Checked at ${formatTime(now)}`, "", title, message, ""];
  for (const { name, value, note } of facts) lines.push(`${name}: ${value} (${note})`);
  for (const note of notes) lines.push(`Note: ${note}`);
  if (findings.length) lines.push("");
  findings.forEach(({ level, title: heading, detail, reference }, index) => {
    lines.push(`${index + 1}. ${LEVEL_NAMES[level]}: ${heading}`, `   ${showHidden(detail)}`, `   Source: ${reference}`);
  });
  return `${lines.join("\n")}\n`;
}

if (typeof module !== "undefined") {
  Object.assign(globalThis, require("./decode.js"), require("./meanings.js"), require("./rules.js"));
  module.exports = { inspectToken, listClaims, buildReport };
}
