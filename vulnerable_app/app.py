"""
SecureNotes (audit build) - a small Flask notes-sharing application.

*** THIS FILE IS THE INTENTIONALLY VULNERABLE VERSION ***
It is the target application for the Secure Coding Review project.
Every vulnerability below is documented with a "VULN-xx" tag that is
cross-referenced in the review report. Do not deploy this file.

Application purpose: registered users can log in, create private notes,
search their notes, export a note to a text file, restore a note backup,
and download attached files. A tiny admin panel lists all users.
"""

import os
import sqlite3
import hashlib
import random
import pickle
import subprocess

from flask import Flask, request, session, redirect, url_for, render_template_string, send_file

# ---------------------------------------------------------------------------
# VULN-01 (CWE-798, Use of Hard-coded Credentials / Secrets):
# The Flask session-signing key and an admin bootstrap password are hard
# coded directly in source and therefore end up in version control history,
# build artifacts, and anyone with read access to the repo.
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = "s3cr3t-key-2024"           # VULN-01a
ADMIN_BOOTSTRAP_PASSWORD = "Admin@123"        # VULN-01b

DB_PATH = os.path.join(os.path.dirname(__file__), "notes.db")
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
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
        # VULN-02 (CWE-916, Use of a Broken/Weak Hash for Password Storage):
        # Passwords are hashed with unsalted MD5, which is fast and long
        # since broken -- attackers can crack it with rainbow tables in
        # seconds if the database ever leaks.
        pw_hash = hashlib.md5(ADMIN_BOOTSTRAP_PASSWORD.encode()).hexdigest()   # VULN-02
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)",
            ("admin", pw_hash),
        )
        conn.commit()
    conn.close()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return row


PAGE = """
<h2>{{ title }}</h2>
{{ body|safe }}
"""


# ---------------------------------------------------------------------------
# VULN-03 (CWE-89, SQL Injection): the login query is built with an
# f-string / % formatting instead of a parameterised query, so a username
# such as  admin' -- can bypass authentication entirely.
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        pw_hash = hashlib.md5(password.encode()).hexdigest()

        conn = get_db()
        query = "SELECT * FROM users WHERE username = '%s' AND password_hash = '%s'" % (
            username,
            pw_hash,
        )  # VULN-03: string-built SQL, classic injection sink
        row = conn.execute(query).fetchone()
        conn.close()

        if row:
            session["user_id"] = row["id"]
            return redirect(url_for("dashboard"))
        return "Invalid credentials", 401

    return render_template_string(PAGE, title="Login", body="""
        <form method="post">
            <input name="username" placeholder="username">
            <input name="password" type="password" placeholder="password">
            <button type="submit">Log in</button>
        </form>
    """)


@app.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    conn = get_db()
    notes = conn.execute("SELECT * FROM notes WHERE user_id = ?", (user["id"],)).fetchall()
    conn.close()

    # VULN-04 (CWE-79, Stored/Reflected XSS): note titles are interpolated
    # into HTML and rendered with |safe, so a title of
    # <script>fetch('/admin')</script> executes in the victim's browser.
    items = "".join(f"<li>{n['title']} (id={n['id']})</li>" for n in notes)  # VULN-04
    body = f"<p>Welcome {user['username']}</p><ul>{items}</ul>" \
           f"<a href='/note/new'>New note</a> | <a href='/search'>Search</a> | " \
           f"<a href='/export'>Export</a> | <a href='/logout'>Logout</a>"
    return render_template_string(PAGE, title="Dashboard", body=body)


@app.route("/note/new", methods=["GET", "POST"])
def new_note():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        conn = get_db()
        # Parameterised here, good -- but note there is no CSRF token on
        # this state-changing form (see VULN-08 below).
        conn.execute(
            "INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)",
            (user["id"], request.form.get("title", ""), request.form.get("body", "")),
        )
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))
    return render_template_string(PAGE, title="New note", body="""
        <form method="post">
            <input name="title" placeholder="title"><br>
            <textarea name="body" placeholder="body"></textarea><br>
            <button type="submit">Save</button>
        </form>
    """)


# ---------------------------------------------------------------------------
# VULN-05 (CWE-639, Broken Access Control / Insecure Direct Object
# Reference): any logged-in user can view ANY note by guessing/incrementing
# the id in the URL -- there is no check that the note belongs to them.
# ---------------------------------------------------------------------------
@app.route("/note/<int:note_id>")
def view_note(note_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    conn = get_db()
    note = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()  # VULN-05
    conn.close()
    if not note:
        return "Not found", 404
    body = f"<h3>{note['title']}</h3><p>{note['body']}</p>"
    return render_template_string(PAGE, title="Note", body=body)


# ---------------------------------------------------------------------------
# VULN-06 (CWE-89, SQL Injection - second-order sink): the search box
# concatenates user input straight into a LIKE clause.
# ---------------------------------------------------------------------------
@app.route("/search")
def search():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    conn = get_db()
    query = f"SELECT * FROM notes WHERE user_id = {user['id']} AND title LIKE '%{q}%'"  # VULN-06
    results = conn.execute(query).fetchall()
    conn.close()
    items = "".join(f"<li>{r['title']}</li>" for r in results)
    return render_template_string(PAGE, title="Search results", body=f"<ul>{items}</ul>")


# ---------------------------------------------------------------------------
# VULN-07 (CWE-78, OS Command Injection): the export feature shells out to
# `tar` and interpolates the user-controlled filename directly into the
# command string, so a filename like  `note; rm -rf /`  is executed by the
# shell.
# ---------------------------------------------------------------------------
@app.route("/export")
def export():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    filename = request.args.get("filename", "notes-backup")
    cmd = f"tar -czf /tmp/{filename}.tar.gz -C {UPLOAD_DIR} ."  # VULN-07
    subprocess.run(cmd, shell=True)
    return f"Export requested for {filename}"


# ---------------------------------------------------------------------------
# VULN-08 (CWE-352, Cross-Site Request Forgery): none of the state-changing
# POST endpoints (new_note, restore, delete-style actions) issue or verify
# a CSRF token, so a malicious page can submit these forms on behalf of a
# logged-in victim using their session cookie.
# ---------------------------------------------------------------------------
# (see new_note() and restore() -- no token, no flask-wtf/CSRFProtect)


# ---------------------------------------------------------------------------
# VULN-09 (CWE-502, Deserialization of Untrusted Data): the "restore
# backup" feature unpickles a file supplied by the client. Pickle can be
# crafted to execute arbitrary code on load via __reduce__.
# ---------------------------------------------------------------------------
@app.route("/restore", methods=["POST"])
def restore():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    f = request.files.get("backup")
    if not f:
        return "No file", 400
    data = pickle.load(f.stream)  # VULN-09: arbitrary code execution possible
    return f"Restored {len(data)} item(s)"


# ---------------------------------------------------------------------------
# VULN-10 (CWE-22, Path Traversal): the download endpoint appends the
# client-supplied filename directly to the uploads directory without
# normalising or validating it, so `../../etc/passwd` escapes the folder.
# ---------------------------------------------------------------------------
@app.route("/download")
def download():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    filename = request.args.get("file", "")
    path = os.path.join(UPLOAD_DIR, filename)  # VULN-10
    return send_file(path)


# ---------------------------------------------------------------------------
# VULN-11 (CWE-330, Use of Insufficiently Random Values): password-reset
# tokens are generated with the non-cryptographic `random` module, which is
# predictable and unsuitable for security tokens.
# ---------------------------------------------------------------------------
@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    username = request.form.get("username", "")
    token = "".join(random.choice("0123456789abcdef") for _ in range(16))  # VULN-11
    # In a real app this token would be emailed; here we just show the flaw.
    return f"Reset token for {username}: {token}"


# ---------------------------------------------------------------------------
# VULN-12 (CWE-95, Improper Neutralization / eval Injection): a "quick
# calculator" utility passes user input straight into eval().
# ---------------------------------------------------------------------------
@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    try:
        result = eval(expr)  # VULN-12: arbitrary code execution via eval
    except Exception as e:
        # VULN-13 (CWE-209, Information Exposure Through an Error Message):
        # raw exception text (which can include stack/internal details) is
        # sent straight back to the client.
        return f"Error: {e}", 400  # VULN-13
    return str(result)


@app.route("/admin")
def admin():
    user = current_user()
    # VULN-14 (CWE-862, Missing Authorization): checks that the user is
    # logged in but never checks user["is_admin"], so any authenticated
    # user can reach the admin panel and enumerate every account.
    if not user:
        return redirect(url_for("login"))
    conn = get_db()
    users = conn.execute("SELECT id, username, is_admin FROM users").fetchall()  # VULN-14
    conn.close()
    rows = "".join(f"<tr><td>{u['id']}</td><td>{u['username']}</td><td>{u['is_admin']}</td></tr>" for u in users)
    return render_template_string(PAGE, title="Admin", body=f"<table>{rows}</table>")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    # ---------------------------------------------------------------------
    # VULN-15 (CWE-215/489, Active Debug Code / Debug Mode Enabled): running
    # with debug=True in a shipped app exposes the interactive Werkzeug
    # debugger, which allows remote code execution if reachable, and binds
    # to 0.0.0.0 so it is reachable from any network interface.
    # ---------------------------------------------------------------------
    app.run(host="0.0.0.0", port=5000, debug=True)  # VULN-15
