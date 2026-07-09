# HW6 — Web Security

All four vulnerabilities below are demonstrated end-to-end against the local lab app in
[`../project3-web-security`](../project3-web-security); the captured run
(attack lands on the vulnerable build, blocked on the secured build) is in
[`../results/project3/exploit_run.txt`](../results/project3/exploit_run.txt).

## Q1. Same-Origin Policy (SOP)

An origin is the `(scheme, host, port)` triple. SOP stops a script on origin A from
reading responses/DOM from origin B. It is the boundary every web attack below either
respects (CSRF: can *send* cross-origin but not *read*) or subverts (XSS: runs *inside*
the target origin, so SOP no longer protects the victim).

## Q2. SQL injection

Untrusted input concatenated into SQL lets the attacker change the query's structure.

- **Login bypass:** username `admin' -- ` turns
  `... WHERE username='admin' -- ' AND password='x'` into a lookup of `admin` with the
  password check commented out ⇒ admin session, no password.
- **UNION exfiltration:** `/notes?id=0 UNION SELECT username,password FROM users` appends
  the users table to the result ⇒ every credential leaks (recovered
  `s3cr3t-admin-flag{web_sqli}` in the lab).
- **Fix:** **parameterized queries** (bound parameters are data, never SQL). The secured
  build uses `execute("... WHERE username=? AND password=?", (u, p))` and both payloads
  become inert strings. Also: least-privilege DB accounts, and never surface raw SQL errors.

## Q3. Cross-site scripting (XSS)

Untrusted input rendered into HTML runs as script in the victim's browser (within the
site's origin ⇒ can read cookies/DOM, act as the user).

- **Reflected:** `/search?q=<script>…document.cookie…</script>` echoes the script into
  the page.
- **Stored:** a `<script>` comment persisted to the DB runs for every board viewer
  (worm-able).
- **Fix:** **contextual output escaping** (`<`→`&lt;`, etc.) so markup renders as text —
  the secured build escapes on output and the payload appears as literal text. Defense in
  depth: a `Content-Security-Policy: script-src 'none'` header (set in secure mode) blocks
  inline script even if an escape is missed; `HttpOnly` cookies keep JS from reading the
  session cookie.

## Q4. Cross-site request forgery (CSRF)

The victim is logged in (holds a session cookie). A malicious page auto-submits a form to
the target; the browser **attaches the cookie**, so a state-changing request executes with
the victim's authority — even though the attacker can't *read* anything (SOP).

- **Lab:** a forged `POST /transfer` drains alice's balance 5000 → 0 in vuln mode.
- **Fix:** a **per-session CSRF token** embedded in the form and checked server-side — a
  cross-origin page can't read it (SOP), so the forged POST is refused (HTTP 403 in the
  secured build). Complementary: `SameSite=Lax/Strict` cookies stop the cookie riding
  along on cross-site POSTs; check the `Origin`/`Referer` header.

## Q5. Why these are distinct

| | Trust abused | Attacker can read response? | Primary fix |
|---|---|---|---|
| SQLi | server trusts input as code | yes | parameterized queries |
| XSS | browser trusts server HTML | yes (runs in origin) | output escaping + CSP |
| CSRF | server trusts the session cookie | **no** | anti-CSRF token + SameSite |

XSS defeats CSRF defenses (a script in the origin can read the token), so XSS is the more
severe: fix input handling everywhere. "Escape on output, parameterize on query, tokenize
state changes" covers all three.

## Q6. Session management

Session IDs must be high-entropy, `HttpOnly`, `Secure`, and rotated on privilege change;
`SameSite` mitigates CSRF; short expiry limits theft. Cookies are ambient authority —
which is exactly why CSRF exists.
