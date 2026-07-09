# Project 3 — Web Security (SQLi · XSS · CSRF, with fixes)

One Flask app (`app.py`), **two behaviours** selected by `CS161_MODE`:

- `CS161_MODE=vuln` — SQL injection, reflected + stored XSS, and CSRF all work.
- `CS161_MODE=secure` — same routes/features, each hole patched.

Because the *only* difference is the fix, the exploit driver proves both that each attack
**lands** on the vulnerable build and is **blocked** on the secured build.

> Educational security coursework — authorized self-study. Run the exploits only against
> this local lab app (`127.0.0.1`). Do not point them at any system you do not own.

## Vulnerabilities and fixes

| Attack | How it works (vuln) | Fix (secure) |
|--------|---------------------|--------------|
| **SQLi — login bypass** | `username = admin' -- ` comments out the password check | parameterized query `WHERE username=? AND password=?` |
| **SQLi — UNION exfiltration** | `/notes?id=0 UNION SELECT username,password FROM users` dumps creds | parameterized + `int()`-typed id |
| **Reflected XSS** | `/search?q=<script>…</script>` echoed raw | `markupsafe.escape` on output + `CSP: script-src 'none'` |
| **Stored XSS** | `<script>` comment persisted and served raw to all viewers | escape on render + CSP |
| **CSRF** | forged cross-site `POST /transfer` rides the session cookie | per-session CSRF token + `SameSite=Lax`, `HttpOnly` cookie |

`csrf_poc.html` is the concrete attacker page: opened in a logged-in victim's browser it
auto-submits the transfer. The exploit script reproduces the same forged request.

## Measured results (this run)

```
### mode = vuln
[SUCCEEDS] SQL injection - login bypass:      "admin' -- " -> ADMIN SESSION
[SUCCEEDS] SQL injection - UNION exfiltration: leaked admin: s3cr3t-admin-flag{web_sqli}
[SUCCEEDS] Reflected XSS:                      reflected verbatim (executes)
[SUCCEEDS] Stored XSS:                         stored & served verbatim (executes)
[SUCCEEDS] CSRF - forged money transfer:       balance 5000 -> 0 (FUNDS STOLEN)

### mode = secure
[blocked ] SQL injection - login bypass:       rejected
[blocked ] SQL injection - UNION exfiltration: no leak
[blocked ] Reflected XSS:                      neutralized (escaped)
[blocked ] Stored XSS:                         neutralized (escaped)
[blocked ] CSRF - forged money transfer:       balance 5000 -> 5000 (refused: HTTP 403)

[ALL PASS] every hole exploitable in vuln mode and closed in secure mode
```

Captured evidence: [`../results/project3/exploit_run.txt`](../results/project3/exploit_run.txt).

## Run it

```bash
PY=D:\Project\_csdiy\.venv-ml\Scripts\python.exe

# one command: boots both modes, runs all 5 exploits, writes results/
$PY run_all.py

# or drive it manually
CS161_MODE=vuln   $PY app.py      # http://127.0.0.1:5000  (attacks work)
CS161_MODE=secure $PY app.py      # same app, patched
```

## Key ideas

- **Escape on output, parameterize on query, tokenize state changes** closes all three.
- XSS runs *inside* the origin, so it defeats CSRF tokens — fix input handling everywhere.
- Defense in depth: CSP, `HttpOnly`/`SameSite` cookies, and least-privilege DB accounts
  back up the primary fix.
