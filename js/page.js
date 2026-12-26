"use strict";

// Shows the result on the page.
// Text from a token is only ever added with textContent, so it cannot become HTML or a working link.

const MAX_ROWS = 200;

const form = document.getElementById("token-form");
const input = document.getElementById("token-input");
const result = document.getElementById("result");
const intro = document.getElementById("intro");

form.addEventListener("submit", (event) => {
  event.preventDefault();
  showResult();
});

// Enter inspects the token. Shift+Enter starts a new line.
input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    showResult();
  }
});

// Never leave an old result beside new text.
input.addEventListener("input", clearResult);

document.getElementById("clear-button").addEventListener("click", () => {
  input.value = "";
  clearResult();
  input.focus();
});

for (const example of EXAMPLES) {
  const button = element("button", example.label);
  button.type = "button";
  button.addEventListener("click", () => {
    input.value = buildExample(example);
    showResult();
  });
  const item = element("li");
  item.append(button);
  document.getElementById("examples").append(item);
}

function clearResult() {
  result.hidden = true;
  result.replaceChildren();
  intro.hidden = false;
}

function showResult() {
  let content;
  try {
    content = buildResult(inspectToken(input.value));
  } catch {
    content = buildError("Something went wrong, so nothing was checked.");
  }
  result.replaceChildren(...content);
  result.hidden = false;
  intro.hidden = true;
  result.querySelector("h2").focus();
}

function buildError(message) {
  return [buildHeading("Not checked"), element("p", message)];
}

function buildHeading(text) {
  const heading = element("h2", text);
  heading.tabIndex = -1; // lets the page move focus here, so screen readers read the result
  return heading;
}

function buildResult(token) {
  if (token.error) return buildError(token.error);
  const content = [
    buildHeading(token.title),
    element("p", token.message),
    ...token.notes.map((note) => element("p", note, "note")),
    buildFacts(token.facts),
  ];
  if (token.findings.length) content.push(element("h3", "Findings"), buildFindings(token.findings));
  content.push(
    element("h3", "The token"),
    buildAnatomy(token),
    ...buildPart("Header", token.header, HEADER_NAMES, token.now),
  );
  if (token.payload) content.push(...buildPart("Payload", token.payload, CLAIM_NAMES, token.now));
  content.push(buildDecodedText(token), buildServerAdvice(), buildReportBox(token));
  return content;
}

function buildFacts(facts) {
  const list = element("dl", "", "facts");
  for (const { name, value, note, warn } of facts) {
    const box = element("div");
    box.append(element("dt", name), element("dd", value, warn ? "value warn" : "value"), element("dd", note, "fact-note"));
    list.append(box);
  }
  return list;
}

function buildFindings(findings) {
  const list = element("ol", "", "findings");
  for (const { level, title, detail, why, reference } of findings) {
    const text = element("div");
    text.append(
      element("h4", title),
      element("p", showHidden(detail), "detail"),
      element("p", why),
      element("p", `Source: ${reference}`, "reference"),
    );
    const item = element("li");
    item.append(element("p", LEVEL_NAMES[level], `level ${level}`), text);
    list.append(item);
  }
  return list;
}

// The start of each part, with its name and length.
function buildAnatomy({ parts, encrypted }) {
  const names = encrypted
    ? ["Header", "Encrypted key", "Starting value", "Encrypted content", "Integrity tag"]
    : ["Header", "Payload", "Signature (not verified)"];
  const line = element("div", "", "anatomy");
  parts.forEach((part, index) => {
    const box = element("span", "", `part part-${index}`);
    box.append(
      element("code", part ? shorten(part, 18) : "(empty)"),
      element("small", names[index]),
      element("small", `${part.length} characters`),
    );
    line.append(box);
  });
  return line;
}

function buildPart(title, part, meanings, now) {
  const heading = element("h3", title);
  if (part.error) return [heading, element("p", `This part cannot be read. ${part.error}`)];
  if (!part.entries.length) return [heading, element("p", "This part is empty: {}")];

  const table = element("table");
  const head = element("tr");
  for (const name of ["Name", "Value", "Meaning"]) {
    const cell = element("th", name);
    cell.scope = "col";
    head.append(cell);
  }
  table.append(head);
  const claims = listClaims({ entries: part.entries.slice(0, MAX_ROWS) }, meanings, now);
  for (const { name, value, meaning } of claims) {
    const row = element("tr");
    const label = element("th");
    label.scope = "row";
    label.append(element("code", name));
    const cell = element("td");
    cell.append(element("code", value));
    row.append(label, cell, element("td", meaning));
    table.append(row);
  }
  const content = [heading, table];
  if (part.entries.length > MAX_ROWS) {
    content.push(element("p", `Only the first ${MAX_ROWS} of ${part.entries.length} names are in this table. All of them were checked, and the decoded text below has them all.`));
  }
  return content;
}

function buildDecodedText({ header, payload }) {
  const content = [];
  for (const [name, part] of [["header", header], ["payload", payload]]) {
    if (part?.pretty) content.push(buildCopyBar(`Copy ${name}`, part.pretty), buildCode(part.pretty));
  }
  return buildFold("Decoded text", ...content);
}

function buildServerAdvice() {
  const list = element("ol");
  for (const step of [
    "Decide in the server which algorithms are allowed. Do not take the choice from the token.",
    "Verify the signature with your own trusted key before you use any value.",
    "Check \"exp\" and, if present, \"nbf\".",
    "Check that \"iss\" and \"aud\" are the ones you expect.",
    "Reject the token if any check fails, and treat its values like any other input.",
  ]) list.append(element("li", step));
  return buildFold("What the server must check", list,
    element("p", "If a real token was shared by mistake, end that session or cancel the token. If that is not possible, change the signing key."));
}

function buildReportBox(token) {
  const report = buildReport(token);
  return buildFold("Report to share",
    element("p", "The report names the claims to look at. It does not contain the token or the values in its payload, apart from dates."),
    buildCopyBar("Copy report", report), buildCode(report));
}

function buildCode(text) {
  const box = element("pre", text);
  box.tabIndex = 0; // long lines scroll, so the keyboard must reach it
  return box;
}

function buildCopyBar(label, text) {
  const status = element("span");
  status.setAttribute("role", "status");
  const button = element("button", label);
  button.type = "button";
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      status.textContent = "Copied.";
    } catch {
      status.textContent = "Copying was blocked. Select the text below and copy it.";
    }
  });
  const bar = element("div", "", "actions");
  bar.append(button, status);
  return bar;
}

function buildFold(title, ...content) {
  const fold = element("details");
  fold.append(element("summary", title), ...content);
  return fold;
}

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

// Last step: everything above worked, so the page is ready.
document.getElementById("not-ready").hidden = true;
