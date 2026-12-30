# BasicAuthKit

Zero-dependency Python 3 tool: HTTP Basic Auth header codec plus `.htpasswd`
hash format validation, generation, and credential verification.

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

## Features

- Build and strictly parse `Authorization: Basic ...` headers (RFC 7617,
  UTF-8; passwords may contain colons, usernames may not)
- Build `WWW-Authenticate: Basic realm="...", charset="UTF-8"` challenges
  with CR/LF header-injection guards
- Parse `.htpasswd` content (comments/blank lines skipped, duplicate users
  rejected, errors report line numbers only — never line content)
- Identify and format-validate hash schemes: `{SHA}`, `$apr1$` (Apache MD5),
  `$1$` (MD5-crypt), `$2a$/$2b$/$2y$` (bcrypt), `$5$/$6$` (SHA-256/512-crypt),
  and plain text
- **Generate and verify** what pure standard-library code can do correctly:
  `$apr1$` (default), `{SHA}`, `$1$` (apr1/md5crypt output matches
  `openssl passwd` test vectors)
- bcrypt / SHA-crypt are **format-validated only** (including cost/rounds
  ranges); generation/verification raise `UnsupportedSchemeError` instead of
  faking a hash — use your server's `htpasswd -B` in production
- Constant-time credential comparison via `hmac.compare_digest`

## Password hygiene

- The CLI has **no** `--password` option: argv leaks via process listings
  and shell history
- Passwords come from the `BASICAUTHKIT_PASSWORD` environment variable
  (or `--password-env VAR`), `--password-stdin`, or a no-echo prompt
- Passwords are never written to disk or echoed; `decode` masks the password
  unless `--show-password` is given
- Basic Auth is only base64 — always use HTTPS. `{SHA}` and plain entries
  are legacy/insecure

## Install

No third-party dependencies; Python 3.10+. Use the single-file module:

```bash
git clone <repo-url> basicauthkit
cd basicauthkit
python3 basicauthkit.py --help
```

Or copy `basicauthkit.py` into your project and `import basicauthkit`.

## CLI usage

```bash
# Authorization header (password via env, never on the command line)
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py encode alice
# Basic YWxpY2U6d29uZGVybGFuZA==

# Parse a header (password masked by default)
python3 basicauthkit.py decode 'Basic YWxpY2U6d29uZGVybGFuZA=='
# username: alice
# password: ********

# .htpasswd line (apr1, random salt; this tool writes no files)
printf '%s\n' 'wonderland' | python3 basicauthkit.py hash alice --password-stdin
# alice:$apr1$Ab3./xYz$....

# Verify credentials (exit 0=ok, 1=failed, 2=error)
BASICAUTHKIT_PASSWORD='wonderland' python3 basicauthkit.py verify alice --file .htpasswd

# Identify/validate a hash (a full user:hash line works too)
python3 basicauthkit.py check 'alice:$2y$12$....'
# scheme: bcrypt / valid: yes / cost: 12 / can_verify: no

# Challenge header
python3 basicauthkit.py challenge api
# Basic realm="api", charset="UTF-8"
```

## API

```python
import basicauthkit as b

header = b.encode_basic("alice", "wonderland")      # 'Basic YWxpY2U6...'
user, pw = b.decode_basic(header)                    # ('alice', 'wonderland')
b.credentials_match(header, "alice", "wonderland")  # True (constant-time)
b.build_challenge("api")                             # 'Basic realm="api", charset="UTF-8"'
b.redact_authorization(header)                       # 'Basic <redacted>' (log-safe)

line = b.generate_htpasswd_line("alice", "wonderland")          # apr1, random salt
b.generate_hash("password", "sha1")                             # '{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g='
b.validate_hash("$2y$12$" + "A" * 53)                           # HashInfo(scheme='bcrypt', valid=True, cost=12, can_verify=False)
b.verify_password("password", "$apr1$12345678$9pHAGSBYtlmFtid2xxNog0")  # True
entries = b.parse_htpasswd(open(".htpasswd").read())
b.verify_credentials("alice", "wonderland", entries)            # bool
```

Exceptions: `BasicAuthError` (malformed input), `UnsupportedSchemeError`
(bcrypt/SHA-crypt generation or verification).

## Scheme support matrix

| Scheme | Identify / format-check | Generate | Verify password |
|---|---|---|---|
| `$apr1$` Apache MD5 | ✅ | ✅ | ✅ |
| `{SHA}` SHA-1 (legacy) | ✅ | ✅ | ✅ |
| `$1$` MD5-crypt | ✅ | ✅ | ✅ |
| `$2a$/$2b$/$2y$` bcrypt | ✅ | ❌ (use `htpasswd -B`) | ❌ |
| `$5$/$6$` SHA-crypt | ✅ | ❌ | ❌ |
| plain | ✅ (flagged insecure) | ❌ | ✅ |

## Tests

```bash
python3 -m unittest -v   # 46 tests
```

## License

MIT — see [LICENSE](LICENSE).
