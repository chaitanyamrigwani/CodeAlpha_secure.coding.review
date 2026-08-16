"""
SecureNotes (remediated build) - the same application as vulnerable_app/app.py
with every finding from the Secure Coding Review fixed. Each fix references
the VULN-xx id from the review report so the two files can be diffed side
by side.
"""

import ast
import logging
import operator
import os
import secrets
import sqlite3

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("securenotes")

# ---------------------------------------------------------------------------
# FIX-01 (was VULN-01, CWE-798 hard-coded secrets): secrets are now read
# from environment variables with no insecure hard-coded fallback for
# production use. A random key is generated only for local/dev convenience
# and a loud warning is logged so it is never mistaken for a real config.
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
if not os.environ.get("SECRET_KEY"):
    logger.warning(
        "SECRET_KEY not set in environment - using a random ephemeral key "
        "(sessions will not survive a restart). Set SECRET_KEY for production."
    )

ADMIN_BOOTSTRAP_PASSWORD = os.environ.get("ADMIN_BOOTSTRAP_PASSWORD")

# FIX-15 (was VULN-15, CWE-215/489 debug mode + CWE-605 bind-all): debug is
# now off by default and only enabled via an explicit env var for local
# development; the bind address defaults to loopback only.
DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"
BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")

# FIX-08 (was VULN-08, CWE-352 CSRF): every state-changing form is now
# protected by Flask-WTF's CSRFProtect, which requires and validates a
# per-session token on all POST/PUT/PATCH/DELETE requests.
csrf = CSRFProtect(app)

# Hardened session cookie flags: HttpOnly stops JS/XSS from reading the
# cookie, SameSite=Lax mitigates CSRF for top-level navigations, Secure
# ensures the cookie is only ever sent over HTTPS.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,  # cap request/body size (defense in depth)
)

DB_PATH = os.path.join(os.path.dirname(__file__), "notes.db")
UPLOAD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "uploads"))
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Simple in-memory login throttle (defense in depth against brute force;
# a real deployment should use Flask-Limiter backed by Redis).
_LOGIN_ATTEMPTS = {}
MAX_ATTEMPTS = 5


@app.after_request
def set_security_headers(response):
    # Baseline security headers (recommended best practice, independent of
    # any single finding): stop MIME sniffing, clickjacking, and enforce a
    # conservative Content-Security-Policy.
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL
        );
        """
    )
    conn.commit()
    if not conn.execute("SELECT 1 FROM users WHERE username = ?", ("admin",)).fetchone():
        bootstrap_pw = ADMIN_BOOTSTRAP_PASSWORD or secrets.token_urlsafe(12)
        # FIX-02 (was VULN-02, CWE-916/327 weak hash): passwords are hashed
        # with werkzeug's generate_password_hash, which defaults to a
        # salted scrypt/PBKDF2 KDF designed to be slow and brute-force
        # resistant, instead of unsalted MD5.
        pw_hash = generate_password_hash(bootstrap_pw)
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)",
            ("admin", pw_hash),
        )
        conn.commit()
        if not ADMIN_BOOTSTRAP_PASSWORD:
            logger.warning("Generated admin bootstrap password (dev only): %s", bootstrap_pw)
    conn.close()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def require_login():
    user = current_user()
    if not user:
        abort(redirect(url_for("login")))
    return user


# ---------------------------------------------------------------------------
# FIX-04 (was VULN-04, CWE-79 XSS): the vulnerable build assembled full HTML
# fragments in Python (f"<li>{title}</li>") and pushed the *already-built
# markup* into the template as an opaque "body" variable, then rendered it
# with |safe -- so any HTML/JS inside user data went straight to the
# browser unescaped. Each page below is instead a real Jinja template: the
# static tags are trusted template source (authored by the developer, never
# by a request), and every piece of user-controlled data is passed in as
# its own template variable ({{ note.title }}, {{ user.username }}, ...).
# Flask enables Jinja autoescaping by default, so those variables are HTML-
# entity-escaped automatically and cannot break out of the markup -- no
# |safe filter is used anywhere in this file.
# ---------------------------------------------------------------------------
LOGIN_TEMPLATE = """
<h2>Login</h2>
<form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input name="username" placeholder="username">
    <input name="password" type="password" placeholder="password">
    <button type="submit">Log in</button>
</form>
"""

DASHBOARD_TEMPLATE = """
<h2>Dashboard</h2>
<p>Welcome {{ username }}</p>
<ul>
{% for n in notes %}
    <li>{{ n.title }} (id={{ n.id }})</li>
{% endfor %}
</ul>
<a href="/note/new">New note</a> | <a href="/search">Search</a> |
<a href="/export">Export</a> | <a href="/logout">Logout</a>
"""

NEW_NOTE_TEMPLATE = """
<h2>New note</h2>
<form method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <input name="title" placeholder="title"><br>
    <textarea name="body" placeholder="body"></textarea><br>
    <button type="submit">Save</button>
</form>
"""

VIEW_NOTE_TEMPLATE = """
<h3>{{ note.title }}</h3>
<p>{{ note.body }}</p>
"""

SEARCH_TEMPLATE = """
<h2>Search results</h2>
<ul>
{% for r in results %}
    <li>{{ r.title }}</li>
{% endfor %}
</ul>
"""

ADMIN_TEMPLATE = """
<h2>Admin</h2>
<table>
{% for u in users %}
    <tr><td>{{ u.id }}</td><td>{{ u.username }}</td><td>{{ u.is_admin }}</td></tr>
{% endfor %}
</table>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Basic brute-force throttle (defense in depth alongside strong
        # hashing from FIX-02).
        attempts = _LOGIN_ATTEMPTS.get(username, 0)
        if attempts >= MAX_ATTEMPTS:
            logger.info("Login throttled for username=%s", username)
            return "Too many attempts, try again later", 429

        # FIX-03 (was VULN-03, CWE-89 SQL injection): parameterised query.
        # The username/password values are passed as bind parameters, so
        # the DB driver treats them strictly as data, never as SQL syntax.
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if row and check_password_hash(row["password_hash"], password):
            _LOGIN_ATTEMPTS.pop(username, None)
            session.clear()
            session["user_id"] = row["id"]
            return redirect(url_for("dashboard"))

        _LOGIN_ATTEMPTS[username] = attempts + 1
        # FIX-13 (was VULN-13, CWE-209 info exposure): generic message to
        # the client; details go to the server log only.
        logger.info("Failed login attempt for username=%s", username)
        return "Invalid credentials", 401

    return render_template_string(LOGIN_TEMPLATE)


@app.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    notes = get_db().execute(
        "SELECT * FROM notes WHERE user_id = ?", (user["id"],)
    ).fetchall()
    # `notes` and `user["username"]` are passed as real template variables,
    # so Jinja's autoescaping (see FIX-04 note above) neutralises any HTML
    # or script content a user put in a note title.
    return render_template_string(DASHBOARD_TEMPLATE, username=user["username"], notes=notes)


@app.route("/note/new", methods=["GET", "POST"])
def new_note():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        bodytext = request.form.get("body", "").strip()
        if not title or len(title) > 200:
            return "Invalid title", 400
        get_db().execute(
            "INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)",
            (user["id"], title, bodytext),
        )
        get_db().commit()
        return redirect(url_for("dashboard"))
    # FIX-08 (was VULN-08, CWE-352 CSRF): CSRFProtect validates this token
    # server-side on submit.
    return render_template_string(NEW_NOTE_TEMPLATE)


@app.route("/note/<int:note_id>")
def view_note(note_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    # FIX-05 (was VULN-05, CWE-639 IDOR): the WHERE clause now scopes the
    # lookup to the current user, so requesting another user's note id
    # returns 404 instead of leaking the record.
    note = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    if not note:
        abort(404)
    return render_template_string(VIEW_NOTE_TEMPLATE, note=note)


@app.route("/search")
def search():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    # FIX-06 (was VULN-06, CWE-89 SQL injection): parameterised LIKE query;
    # '%' wildcards are appended in Python, not inside interpolated SQL.
    like_pattern = f"%{q}%"
    results = get_db().execute(
        "SELECT * FROM notes WHERE user_id = ? AND title LIKE ?",
        (user["id"], like_pattern),
    ).fetchall()
    return render_template_string(SEARCH_TEMPLATE, results=results)


@app.route("/export")
def export():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    # FIX-07 (was VULN-07, CWE-78 command injection): no shell is invoked.
    # tarfile (Python stdlib) builds the archive directly, and the
    # user-supplied name is sanitised with secure_filename and constrained
    # to a safe character set before being used in any path.
    raw_name = request.args.get("filename", "notes-backup")
    safe_name = secure_filename(raw_name) or "notes-backup"
    import tarfile
    import tempfile
    # Use a securely-created temp directory (mode 0700, unpredictable name)
    # rather than a hardcoded world-writable /tmp path, avoiding symlink
    # races / predictable-path attacks on shared systems (CWE-377).
    export_dir = tempfile.mkdtemp(prefix="securenotes-export-")
    out_path = os.path.join(export_dir, f"{safe_name}.tar.gz")
    with tarfile.open(out_path, "w:gz") as tar:
        tar.add(UPLOAD_DIR, arcname=os.path.basename(UPLOAD_DIR))
    return f"Export created for {escape(safe_name)} at {out_path}"


@app.route("/restore", methods=["POST"])
def restore():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    f = request.files.get("backup")
    if not f:
        return "No file", 400
    # FIX-09 (was VULN-09, CWE-502 insecure deserialization): pickle is
    # replaced with json, which can only produce plain data structures
    # (dict/list/str/num/bool/None) and cannot execute code on load.
    import json
    try:
        data = json.load(f.stream)
    except (ValueError, UnicodeDecodeError):
        return "Invalid backup file", 400
    if not isinstance(data, list):
        return "Invalid backup format", 400
    return f"Restored {len(data)} item(s)"


@app.route("/download")
def download():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    filename = request.args.get("file", "")
    # FIX-10 (was VULN-10, CWE-22 path traversal): secure_filename() strips
    # directory separators and traversal sequences, and send_from_directory
    # additionally refuses to resolve outside its base directory.
    safe_name = secure_filename(filename)
    if not safe_name:
        abort(400)
    return send_from_directory(UPLOAD_DIR, safe_name)


@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    username = request.form.get("username", "")
    # FIX-11 (was VULN-11, CWE-330 weak randomness): `secrets` is a CSPRNG
    # designed for exactly this use case (tokens, passwords, API keys).
    token = secrets.token_hex(16)
    logger.info("Password reset token issued for username=%s", username)
    # In production this token is emailed to the verified address and
    # stored hashed with an expiry - never returned in the HTTP response.
    return "If that account exists, a reset link has been sent.", 200


# FIX-12 (was VULN-12, CWE-95 eval injection): eval() is removed entirely.
# A tiny allow-listed AST-based evaluator supports only numeric literals
# and +-*/ so no attacker-controlled code path exists.
_ALLOWED_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.USub: operator.neg,
}


def _safe_eval(node):
    if isinstance(node, ast.Expression):
        return _safe_eval(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _ALLOWED_OPS:
        return _ALLOWED_OPS[type(node.op)](_safe_eval(node.left), _safe_eval(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _ALLOWED_OPS:
        return _ALLOWED_OPS[type(node.op)](_safe_eval(node.operand))
    raise ValueError("Unsupported expression")


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    try:
        tree = ast.parse(expr, mode="eval")
        result = _safe_eval(tree)
    except Exception:
        # FIX-13: generic error to the client, no internal detail leaked.
        logger.info("Rejected /calc expression: %r", expr)
        return "Invalid expression", 400
    return str(result)


@app.route("/admin")
def admin():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    # FIX-14 (was VULN-14, CWE-862 missing authorization): the endpoint now
    # explicitly checks the authenticated user's is_admin flag and refuses
    # non-admin users with 403, instead of only checking "is logged in".
    if not user["is_admin"]:
        abort(403)
    users = get_db().execute("SELECT id, username, is_admin FROM users").fetchall()
    return render_template_string(ADMIN_TEMPLATE, users=users)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    return redirect(url_for("login"))


@app.errorhandler(CSRFError)
def handle_csrf_error(_e):
    return "CSRF token missing or invalid", 400


@app.errorhandler(404)
def not_found(_e):
    return "Not found", 404


@app.errorhandler(403)
def forbidden(_e):
    return "Forbidden", 403


@app.errorhandler(500)
def server_error(_e):
    # FIX-13: never reflect exception internals/stack traces to the client.
    return "Internal server error", 500


if __name__ == "__main__":
    init_db()
    # FIX-15: debug off by default, loopback bind by default; both are only
    # overridden via explicit environment variables for local development.
    app.run(host=BIND_HOST, port=5000, debug=DEBUG)
