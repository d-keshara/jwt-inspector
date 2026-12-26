# JWT Inspector: User Manual

| | |
|---|---|
| **Version** | 1.0.0 |
| **Date** | December 2026 |
| **Author** | Dhananjana Keshara (D. Kezara) |
| **Repository** | [github.com/d-keshara/jwt-inspector](https://github.com/d-keshara/jwt-inspector) |
| **Licence** | MIT |

## Contents

1. [What the tool does](#1-what-the-tool-does)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Quick start](#4-quick-start)
5. [Reading the results](#5-reading-the-results)
6. [Main tasks](#6-main-tasks)
7. [Finding reference](#7-finding-reference)
8. [Troubleshooting](#8-troubleshooting)
9. [Privacy and limits](#9-privacy-and-limits)
10. [Updating and removing](#10-updating-and-removing)
11. [Support](#11-support)

## 1. What the tool does

You paste a JSON Web Token (JWT). The page shows its header and payload, explains each name and lists weak settings with a reason for each.

It does not verify the signature, so it never tells you that a token is genuine, valid or safe.

## 2. Requirements

| Item | Needed |
|---|---|
| Browser | An up-to-date one with JavaScript on. Tested in Edge on Windows. |
| Internet | Only to download the tool |
| Other software | None. Node.js 22 or newer is needed only to run the tests. |

## 3. Installation

1. Open the [repository](https://github.com/d-keshara/jwt-inspector) and choose **Code > Download ZIP**.
2. Extract the ZIP. The page does not work from inside it.
3. Keep all the files together. `index.html` needs `style.css` and the `js` folder.

## 4. Quick start

1. Double-click `index.html`.
2. Choose one of the made-up samples to see how a result looks.
3. Paste your token in the box and press Enter, or choose **Inspect**. Shift+Enter starts a new line.
4. Choose **Clear** when you finish.

You can paste the token alone, `Bearer` followed by the token, a whole `Authorization` header, a JSON response or a web address. If the text has more than one token, only the first is read, and the page says so.

**A working token is like a password.** Use a token from a test system if you can.

## 5. Reading the results

### The heading

| Heading | Meaning |
|---|---|
| **3 possible problems found** | Read each finding. "Good to know" findings are not counted. |
| **No problems found by these checks** | None of the checks matched. This does **not** mean that the token is genuine or safe. |
| **Only partly checked** | The header or the payload could not be read. The checks for that part were not made. |
| **Only the header was checked** | The token is encrypted. Its content is hidden. |
| **Not checked** | No token could be read. You have no result, good or bad. |

### The four facts

| Fact | Meaning |
|---|---|
| **Signature** | "Not verified" for every signed token, because this tool has no key. "None" if there is no signature. |
| **Algorithm** | How the token says it was signed |
| **Time** | Whether it has expired, by the clock of your device |
| **Type** | Signed, not signed or encrypted. Anyone can read a signed token. |

An expired token is shown under **Time** and not as a finding, because an expiry that has passed is normal.

### Levels

| Level | Meaning |
|---|---|
| **Serious** | Usually a mistake or a real risk |
| **Worth checking** | Often normal, but make sure it is what you want |
| **Good to know** | Not a problem by itself |

### Other sections

| Section | What it shows |
|---|---|
| **The token** | The start of each part, separated by dots in the full token |
| **Header** and **Payload** | Every name, its value as written, and its meaning. Dates are in UTC. |
| **Decoded text** | The same content as JSON, with copy buttons |
| **What the server must check** | The steps that make a token safe to use |
| **Report to share** | A text summary with a **Copy report** button |

Hidden characters are shown as codes, such as `[U+202E]`.

## 6. Main tasks

**Check a token from your own app.** Sign in to a test copy of the app, copy the token and inspect it. Fix serious findings in the code that creates the token, then make a new token and inspect that one.

**Find out why a server refuses a token.** Look at **Time** first, then compare `iss` and `aud` with what the server expects. If they are right, the signature or key may be the cause, and this tool cannot check that.

**Share a result.** Use **Copy report**. It leaves out the token and, apart from dates, its values. It does contain the names of claims and the algorithm. Do not share a screenshot of a real token.

**A real token was shared by mistake.** End that session or cancel the token. If the system cannot do that, change the signing key. This signs out everyone who uses that key.

## 7. Finding reference

| Finding | Level | Source |
|---|---|---|
| The token is not signed | Serious | RFC 8725, sections 2.1 and 3.2 |
| The header does not name an algorithm | Serious | RFC 7515, section 4.1.1 |
| The signature is missing | Serious | RFC 7515, section 5.2 |
| The RSA signature is too short | Serious | RFC 7518, sections 3.3 and 3.5 |
| A date is thousands of years away | Serious | RFC 7519, section 2 (NumericDate) |
| The payload may contain a secret | Serious | RFC 7519, section 12 |
| The same name is used twice | Serious | RFC 7519, section 4, and RFC 7515, section 4 |
| The algorithm is not one this tool knows | Worth checking | RFC 8725, sections 3.1 and 3.2 |
| The signature does not fit the algorithm | Worth checking | RFC 7518, section 3 |
| The token says which key to trust | Worth checking | RFC 8725, section 3.10 |
| The key ID contains unusual characters | Worth checking | RFC 8725, section 3.10 |
| The receiver must understand extra rules | Worth checking | RFC 7515, section 4.1.11 |
| The key is encrypted with an old method | Worth checking | RFC 8725, section 3.2 |
| The content was compressed before encryption | Worth checking | RFC 8725, section 3.6 |
| The token has no expiry | Worth checking | RFC 7519, section 4.1.4 |
| The token works for a long time | Worth checking | RFC 7519, section 4.1.4 |
| A date is not a number | Worth checking | RFC 7519, sections 2 and 4.1 |
| The dates do not make sense together | Worth checking | RFC 7519, section 4.1 |
| The payload contains personal data | Worth checking | RFC 7519, section 12 |
| A standard claim has the wrong type | Worth checking | RFC 7519, section 4.1 |
| A value contains HTML | Worth checking | RFC 8725, section 3.10 |
| There are hidden characters | Worth checking | Unicode Technical Report 36 |
| The token is not written in the standard way | Worth checking | RFC 7515, section 2 |
| The signature depends on a shared secret | Good to know | RFC 8725, sections 2.2 and 3.5 |
| The token does not say who it is for | Good to know | RFC 8725, section 3.9 |
| The token is large | Good to know | RFC 6265, section 6.1 |

Open a finding on the page to read its reason. RFCs are public internet standards. You can read one at `https://www.rfc-editor.org/rfc/rfc8725`, with its own number at the end.

Two limits are our own and not from a standard: a lifetime over **24 hours** is "long", and a date after the year **5138** is treated as milliseconds.

## 8. Troubleshooting

| Problem | What to do |
|---|---|
| "The inspector has not started" | Extract the ZIP, keep all the files together, turn on JavaScript, and open the page in Chrome or Edge. |
| The page has no colours or layout | `style.css` is missing or the ZIP was not extracted. |
| "No token was found in this text" | Copy the token again. Some apps use random text that is not a JWT, and it cannot be decoded. |
| "This text has 2 parts" | The end is missing. Copy all of it, including the last dot. |
| "It is not valid JSON" or "Its length is impossible" | The token was cut or changed. Copy it again. |
| "It holds another token" | Tokens inside tokens are not opened. |
| "This text is too long" | The limit is 100,000 characters. Paste only the token. |
| A token shows as expired but still works | Check the clock of your device. If it is right, the server may not check the expiry, which is a serious problem. |
| A finding is wrong for your system | Read the reason. "Worth checking" findings can be normal. |
| "Copying was blocked" | Select the text and copy it yourself. |

## 9. Privacy and limits

- Everything happens in your browser. The token is not sent, saved or put in a web address.
- The page's security policy blocks network connections. After the page and its own files load, it requests nothing else.
- The result disappears when you change the text or close the page.
- The copy buttons put text on your clipboard, where other programs may read it. The decoded payload can contain personal data.
- The tool can miss problems and give false alarms. The [README](../README.md#limitations) lists the known limits.

## 10. Updating and removing

**Update:** download the new ZIP and replace the old folder. See the [changelog](../CHANGELOG.md).

**Remove:** delete the folder. Nothing is stored anywhere else.

## 11. Support

Open an [issue on GitHub](https://github.com/d-keshara/jwt-inspector/issues) with the version, your browser and what you expected.

**Do not post a real token.** Use one of the samples or a made-up token.

---

Written by **Dhananjana Keshara (D. Kezara)** · [GitHub](https://github.com/d-keshara) · [Portfolio](https://portfolio.dkezara.com)
