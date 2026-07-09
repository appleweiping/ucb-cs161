"""
CS161 Project 3 — a deliberately vulnerable web app (and its fixes).

One Flask app, two behaviours selected by the CS161_MODE environment variable:

    CS161_MODE=vuln    -> SQL injection, reflected + stored XSS, and CSRF all work.
    CS161_MODE=secure  -> the exact same features, but each hole is patched:
                          parameterized queries, output escaping + CSP, and
                          per-session CSRF tokens + SameSite cookies.

This lets the exploit scripts prove BOTH that the attack lands in vuln mode and that
the fix blocks it in secure mode — on the same routes, so the fix is the only variable.

Educational use only: run locally against this app. Do not point the exploits at any
system you do not own.

    CS161_MODE=vuln python app.py            # http://127.0.0.1:5000
"""
import html
import os
import secrets
import sqlite3

from flask import (Flask, g, make_response, redirect, render_template_string,
                   request, session, url_for)
from markupsafe import Markup, escape

MODE = os.environ.get("CS161_MODE", "vuln")
SECURE = MODE == "secure"
DB_PATH = os.environ.get("CS161_DB", ":memory:")

app = Flask(__name__)
app.secret_key = "dev-key-not-secret-for-lab"  # fixed so restarts keep sessions in the lab

# In :memory: mode we must keep one shared connection for the process.
_shared_conn = None


def get_db():
    global _shared_conn
    if DB_PATH == ":memory:":
        if _shared_conn is None:
            _shared_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
            _init_db(_shared_conn)
        return _shared_conn
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
    return g.db


def _init_db(conn):
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT,
                            email TEXT, balance INTEGER);
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT);
        CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT);
    """)
    c.executemany("INSERT INTO users(username,password,email,balance) VALUES(?,?,?,?)",
                  [("alice", "alice-pw-8x2", "alice@bank.test", 5000),
                   ("bob", "bob-pw-q7z", "bob@bank.test", 3000),
                   ("admin", "s3cr3t-admin-flag{web_sqli}", "admin@bank.test", 999999)])
    c.executemany("INSERT INTO notes(owner,title,body) VALUES(?,?,?)",
                  [("alice", "grocery", "milk, eggs"),
                   ("bob", "todo", "ship project 3")])
    conn.commit()


# --------------------------------------------------------------------------- #
# Layout
# --------------------------------------------------------------------------- #
PAGE = """<!doctype html><title>CS161 Bank ({{mode}})</title>
<h2>CS161 Bank &mdash; mode: {{mode}}</h2>
{% if user %}<p>Logged in as <b>{{user}}</b>. <a href="{{url_for('logout')}}">logout</a></p>{% endif %}
{{ body }}
"""


def render(body_html, **ctx):
    resp = make_response(render_template_string(
        PAGE, body=Markup(body_html), mode=MODE, user=session.get("user"), **ctx))
    if SECURE:
        # Defense-in-depth: a strict CSP blocks inline-script XSS even if escaping slipped.
        resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'"
    return resp


# --------------------------------------------------------------------------- #
# Home
# --------------------------------------------------------------------------- #
@app.route("/")
def home():
    body = f"""
    <ul>
      <li><a href="{url_for('login_form')}">Login</a> (SQL injection target)</li>
      <li><a href="{url_for('search')}?q=hello">Search</a> (reflected XSS target)</li>
      <li><a href="{url_for('board')}">Message board</a> (stored XSS target)</li>
      <li><a href="{url_for('account')}">Account / transfer</a> (CSRF target)</li>
    </ul>"""
    return render(body)


# --------------------------------------------------------------------------- #
# 1. SQL injection (login bypass + UNION exfiltration)
# --------------------------------------------------------------------------- #
@app.route("/login", methods=["GET"])
def login_form():
    body = """
    <form method="post" action="/login">
      user: <input name="username"><br>
      pass: <input name="password" type="password"><br>
      <button>login</button>
    </form>"""
    return render(body)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    if SECURE:
        # FIX: parameterized query — user input can never change the SQL structure.
        row = db.execute(
            "SELECT username FROM users WHERE username=? AND password=?",
            (username, password)).fetchone()
    else:
        # BUG: string-built SQL. Input like  ' OR '1'='1  bypasses the check.
        query = ("SELECT username FROM users WHERE username='%s' AND password='%s'"
                 % (username, password))
        try:
            row = db.execute(query).fetchone()
        except sqlite3.Error as e:
            return render(f"<p>SQL error: {escape(str(e))}</p>")
    if row:
        session["user"] = row[0]
        return render(f"<p>Welcome, {escape(row[0])}! Login OK.</p>")
    return render("<p>Login failed.</p>")


@app.route("/notes")
def notes():
    """Look up a note by id. Vulnerable to UNION-based data exfiltration."""
    nid = request.args.get("id", "1")
    db = get_db()
    if SECURE:
        # FIX: parameterized + type-enforced id; UNION payloads are inert strings.
        try:
            rows = db.execute("SELECT title, body FROM notes WHERE id=?",
                              (int(nid),)).fetchall()
        except ValueError:
            return render("<p>bad id</p>")
    else:
        # BUG: raw interpolation lets  0 UNION SELECT username,password FROM users  leak creds.
        try:
            rows = db.execute(f"SELECT title, body FROM notes WHERE id={nid}").fetchall()
        except sqlite3.Error as e:
            return render(f"<p>SQL error: {escape(str(e))}</p>")
    items = "".join(f"<li>{escape(t)}: {escape(b)}</li>" for t, b in rows)
    return render(f"<ul>{items}</ul>")


# --------------------------------------------------------------------------- #
# 2a. Reflected XSS
# --------------------------------------------------------------------------- #
@app.route("/search")
def search():
    q = request.args.get("q", "")
    if SECURE:
        # FIX: escape untrusted input before putting it in HTML (+ CSP header).
        safe = escape(q)
        body = f"<p>You searched for: {safe}</p>"
    else:
        # BUG: raw reflection — <script> in q executes in the victim's browser.
        body = f"<p>You searched for: {q}</p>"
    return render(body)


# --------------------------------------------------------------------------- #
# 2b. Stored XSS
# --------------------------------------------------------------------------- #
@app.route("/board")
def board():
    db = get_db()
    rows = db.execute("SELECT author, body FROM comments ORDER BY id").fetchall()
    if SECURE:
        items = "".join(f"<li><b>{escape(a)}</b>: {escape(b)}</li>" for a, b in rows)
    else:
        items = "".join(f"<li><b>{a}</b>: {b}</li>" for a, b in rows)   # BUG: stored raw
    body = f"""
    <form method="post" action="/post">
      <input name="body" placeholder="comment"><button>post</button>
    </form><ul>{items}</ul>"""
    return render(body)


@app.route("/post", methods=["POST"])
def post():
    author = session.get("user", "anon")
    body = request.form.get("body", "")
    db = get_db()
    db.execute("INSERT INTO comments(author, body) VALUES(?, ?)", (author, body))
    db.commit()
    return redirect(url_for("board"))


# --------------------------------------------------------------------------- #
# 3. CSRF (unauthenticated state change) + fix (token + SameSite)
# --------------------------------------------------------------------------- #
def _csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.route("/account")
def account():
    if "user" not in session:
        return render("<p>Please <a href='/login'>login</a> first.</p>")
    db = get_db()
    bal = db.execute("SELECT balance FROM users WHERE username=?",
                     (session["user"],)).fetchone()[0]
    token_field = (f"<input type='hidden' name='csrf' value='{_csrf_token()}'>"
                   if SECURE else "")
    body = f"""
    <p>Balance: ${bal}</p>
    <form method="post" action="/transfer">
      to: <input name="to"> amount: <input name="amount">
      {token_field}<button>transfer</button>
    </form>"""
    return render(body)


@app.route("/transfer", methods=["POST"])
def transfer():
    if "user" not in session:
        return render("<p>not logged in</p>")
    if SECURE:
        # FIX: require the per-session CSRF token; a cross-site form can't read it.
        if request.form.get("csrf", "") != session.get("csrf"):
            return render("<p>CSRF token missing/invalid — transfer refused.</p>"), 403
    to = request.form.get("to", "")
    try:
        amount = int(request.form.get("amount", "0"))
    except ValueError:
        amount = 0
    db = get_db()
    db.execute("UPDATE users SET balance=balance-? WHERE username=?", (amount, session["user"]))
    db.execute("UPDATE users SET balance=balance+? WHERE username=?", (amount, to))
    db.commit()
    return render(f"<p>Transferred ${amount} to {escape(to)}.</p>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.after_request
def set_cookie_flags(resp):
    if SECURE:
        # FIX: SameSite=Lax stops the session cookie riding along on cross-site POSTs.
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    return resp


if SECURE:
    app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True)
else:
    app.config.update(SESSION_COOKIE_SAMESITE=None, SESSION_COOKIE_HTTPONLY=False)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("CS161_PORT", "5000")), debug=False)
