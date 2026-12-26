# JWT Inspector

[![Tests](https://github.com/d-keshara/jwt-inspector/actions/workflows/tests.yml/badge.svg)](https://github.com/d-keshara/jwt-inspector/actions/workflows/tests.yml)

A browser tool that shows what is inside a JSON Web Token (JWT) and explains weak settings in plain English.

Many websites and apps use a JWT to remember who is signed in. It looks like random text, but anyone who has it can read most of it. This tool shows the content, what each name means and what to look at.

- Explains the header, the payload and the dates
- Reports missing signatures, missing or long expiry, secrets and personal data
- Gives a reason and a source for every finding
- Works offline, with nothing to install
- Never sends or saves the token
- Never says that a token is "valid" or "safe"

> **Reading a token does not verify it.** Anyone can write a token with any content. Only a check of the signature with the right key shows who made it, and this tool does not do that check.

## Example

Paste this made-up token:

```text
eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZSIsInN1YiI6InVzZXItMTAwMSIsInBhc3N3b3JkIjoibWFkZS11cC1leGFtcGxlIn0.
```

The findings in the report:

```text
1. Serious: The token is not signed
   The header has "alg": "none".
   Source: RFC 8725, sections 2.1 and 3.2
2. Serious: The payload may contain a secret
   Look at "password".
   Source: RFC 7519, section 12
3. Worth checking: The token has no expiry
   There is no "exp" in the payload.
   Source: RFC 7519, section 4.1.4
4. Good to know: The token does not say who it is for
   There is no "aud" in the payload.
   Source: RFC 8725, section 3.9
```

The report names the claims to look at but leaves out the token and, apart from dates, its values. The page also shows the reason for each finding, every claim with its meaning, and what the server must check.

## Use it

1. On GitHub, choose **Code > Download ZIP** and extract it.
2. Double-click `index.html`.
3. Paste a token and choose **Inspect**.

You can also paste an `Authorization` header, a JSON response or other text that contains a token. The page has six made-up samples to try.

## What it checks

| Area | Examples |
|---|---|
| Signature | `alg: none`, a missing signature, a length that does not fit the algorithm, a short RSA key |
| Header | Keys or key addresses inside the token, unusual key IDs, extra rules in `crit` |
| Dates | No expiry, a lifetime over 24 hours, milliseconds instead of seconds, dates that disagree |
| Content | Passwords, keys, card numbers, personal data, HTML, hidden characters |
| Format | Repeated names, wrong types, Base64 that is not Base64URL |

The [manual](docs/manual.md#7-finding-reference) lists all 26 checks. Most come from [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) and [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725), the advice on using JWTs safely.

## Limitations

- **It does not verify signatures.** "No problems found" does not mean that a token is genuine or safe. [jwt.io](https://jwt.io/) can verify a signature if you give it the key.
- It sees only the token. It cannot tell whether the server checks the signature, the expiry or the audience, and it cannot test a server. [jwt_tool](https://github.com/ticarpi/jwt_tool) is a well-known tool for testing servers you have permission to test.
- It cannot tell whether a shared secret is weak or whether a token was cancelled.
- It finds secrets and personal data by common English names and a few patterns. It misses others and gives false alarms.
- The 24-hour limit is our own choice. The standards do not give a number.
- Encrypted tokens (JWE) show only their header. Tokens inside tokens and the JSON form are not opened.
- Dates are compared with the clock of your device.

## Documentation

- [User manual](docs/manual.md): reading the results, every finding and troubleshooting
- [How it works](docs/how-it-works.md): the design and the reasons behind it
- [Changelog](CHANGELOG.md)

## Tests

```text
node --test
```

The tests need Node.js 22 or newer and no packages. They cover every check, normal tokens, damaged and hostile tokens, very long input and the promises about privacy.

## Author and licence

Made by [Dhananjana Keshara (D. Kezara)](https://github.com/d-keshara). Released under the [MIT License](LICENSE).
