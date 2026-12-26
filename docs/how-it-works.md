# How it works

```text
index.html       the page and its security policy
style.css        the layout
js/
  decode.js      finds the token and reads its parts
  meanings.js    explains names and algorithms, and formats dates
  rules.js       every check and its reason
  inspect.js     joins the steps and writes the report
  examples.js    made-up samples for the page
  page.js        shows the result
tests/           run with "node --test"
```

The data moves in one direction:

```text
text -> findToken -> decodeToken -> checkToken -> page or report
```

Only `page.js` touches the page, so the tests can run the other files without a browser.

## What a token is

A signed token has three parts with dots between them:

```text
header . payload . signature
```

The header and payload are JSON written in **Base64URL**. That is a way to write any data with letters, numbers, `-` and `_`. It is not encryption, so anyone can read it.

The signature is made from the first two parts and a key. If someone changes one letter of the payload, the signature no longer fits. Checking this needs the key, which this tool never asks for.

An encrypted token has five parts, and only the header can be read without the key.

## Reading the JSON twice

`JSON.parse` does the real reading, so the tool does not depend on a home-made parser. But `JSON.parse` hides two things:

- If a name appears twice, it keeps only the last value.
- It changes very large numbers. `12345678901234567890` becomes `12345678901234567000`.

Both matter here. If one program uses the first `"role"` and another uses the last, an attacker can show each of them a different value. So after `JSON.parse` accepts the text, `readJson` goes through it again in small pieces. It records each name and the exact text of its value, and keeps a list of names for each open object to find repeats.

## Dates

Token dates are seconds since 1 January 1970. JavaScript uses milliseconds, and mixing them up is a common mistake that makes a token last for thousands of years. Any date after the year 5138 is reported.

The lifetime is `exp` minus `iat`. If there is no `iat`, `nbf` is used. If both are missing, the time left from now is used.

## Signature length

The tool cannot say that a signature is right, but it can sometimes see that it must be wrong. ES256 always gives 64 bytes, and an RSA signature is as long as its key. A shorter one was cut, or the key is weak.

## Finding secrets and personal data

Names are compared in lower case without `_` or `-`, so `client_secret` and `clientSecret` match the same rule. Values such as `true` are skipped, because `"email_verified": true` gives nothing away.

A few values are recognised by their form: private keys, email addresses, old Sri Lankan NIC numbers, and card numbers with a correct check digit. A finding gives the name of the claim, never the value.

## Safety decisions

| Decision | Reason |
|---|---|
| Token text is added only with `textContent` | It can never become HTML, a script or a working link |
| The security policy starts with `default-src 'none'` | Even if there is a mistake in the code, the browser blocks connections |
| Spell check is off in the box | Some browsers send the text to an online service |
| Meanings are kept in a `Map` | A claim called `constructor` must not find a built-in JavaScript value |
| Size, depth and table rows have limits | A hostile token must not freeze the page, and a test checks the time |
| Hidden characters are shown as codes | They could change how our own result looks. The joiners that Sinhala needs are left alone. |
| A part that cannot be read changes the heading | A check that was not made must not look like good news |
| "Not verified" is always shown for a signed token | Readable content must not look trusted |
| An old result is removed when the text changes | It must not be read as the result for the new token |
| The samples are built when you choose them | Their dates stay current, and the code shows what is inside |

A policy in a `<meta>` tag cannot do everything a server header can. For example, it cannot stop another site from showing this page in a frame.

## Why plain scripts and not modules

Browsers block JavaScript modules when a page is opened from a folder (`file://`). Plain scripts work, so a double-click is enough. The files share their functions, so the order in `index.html` matters.

The last lines of each shared file are only for Node, which runs the tests.

## Adding a rule

Add an object to `RULES` in `js/rules.js` with an `id`, `level`, `title`, `why`, `reference` and a `find` function. `find` returns a sentence, or `null` when there is nothing to report. Then add a token to `tests/rules.test.js`. A rule without a test makes the tests fail.
