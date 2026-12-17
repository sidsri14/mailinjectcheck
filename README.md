# mailinjectcheck

Audit source text for email header injection shapes:

- mail fields (`subject`/`cc`/`bcc`/`from`/`replyTo`/`sender`) built from request input
- PHP `mail()` headers concatenated with `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`
- literal CR/LF escapes inside mail-related strings
- quoted header keys (`Reply-To`/`From`/`Cc`/`Bcc`/`Subject`) built from request input
- Python `msg["Subject"]` built with f-strings or concatenation
- self-declared examples/fixtures

## Run

Node 20+, no dependencies:

```sh
node bin/mailinjectcheck.js check <file>
node bin/mailinjectcheck.js check <file> --json --fail-on-high
node bin/mailinjectcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| M001 | high | a line assigns `subject`/`cc`/`bcc`/`from`/`replyTo`/`reply_to`/`sender` using `${` or `+` concatenation with `req.`/`request.`/`query.`/`params.`/`body.`/`input`/`user`/`email` |
| M002 | high | `mail(` call contains `. $_GET`/`. $_POST`/`. $_REQUEST`/`. $_COOKIE` |
| M003 | high | line contains literal `\r\n` escape and a mail-related keyword (`mail`, `smtp`, `header`, `subject`, `replyTo`, `sendmail`, `sendgrid`, `message`, `bcc`) |
| M004 | medium | quoted `"Reply-To"`/`"From"`/`"Cc"`/`"Bcc"`/`"Subject"` key value references request/input/user or `${` |
| M005 | medium | Python `msg["Subject"]`/`message["Subject"]` assigned with an f-string containing `{` or with `+` concatenation |
| M006 | low | file declares itself an example / fixture |

`#`, `//`, `/*`, `*` comment lines and `mailinjectcheck:ignore` lines are
skipped by line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.
`pass` is false when any high finding exists.

## Example

```sh
$ node bin/mailinjectcheck.js check examples/sloppy.js
mailinjectcheck mailinjectcheck/report/v1 lines=10
score=68 high=2 medium=2 low=1 pass=false
```

## Tests

```sh
npm test
```

19 tests cover each rule's firing and non-firing case, comment exemptions,
multi-finding aggregation, scoring, formatting, and rule listing.

## Limits

- Reads text with line-scoped regexes — nothing runs, no email is sent, no
  mail library is loaded.
- Cannot follow values across helper functions or know whether a mailer
  library already rejects CR/LF in a given field.
- M001/M004 only cover common naming shapes; templated builders or wrapper
  functions may hide the same issue.
- A clean report means "no obvious header-injection shape", not "the mailer
  sanitizes every field".

## License

MIT
