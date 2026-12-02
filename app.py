"""SecureDocs - Secure Document Management System (CS3002 semester project)."""
import hmac, io, os, re, secrets, sqlite3, time, uuid
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.utils import secure_filename

import audit
import crypto_utils as cu

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SDMS_DATA", os.path.join(BASE, "data"))
STORAGE = os.path.join(DATA, "storage")          # encrypted blobs only
DB_PATH = os.path.join(DATA, "sdms.db")          # metadata, wrapped keys, ACL, audit
HEAD = os.path.join(DATA, "audit_head.txt")
os.makedirs(STORAGE, exist_ok=True)

IDLE_TIMEOUT = 15 * 60
MAX_FAILS, FAIL_WINDOW = 5, 300
USER_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
LEVEL = {"viewer": 1, "editor": 2, "owner": 3}
SUSPICIOUS = ("ACCESS_DENIED", "PRIVILEGE_DENIED", "LOGIN_FAILED", "LOGIN_LOCKED", "INTEGRITY_FAIL")


def _load_key(name):
    """Server secrets live in files outside the DB (use env/KMS in production)."""
    p = os.path.join(DATA, name)
    if not os.path.exists(p):
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
            f.write(secrets.token_bytes(32))
    with open(p, "rb") as f:
        return f.read()


app = Flask(__name__)
app.secret_key = _load_key("secret.key")
app.config.update(MAX_CONTENT_LENGTH=10 * 1024 * 1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("SDMS_HTTPS")))
AUDIT_KEY = _load_key("audit.key")
ph = PasswordHasher()                       # Argon2id
DUMMY_HASH = ph.hash("dummy-password-for-timing")
UNLOCKED = {}                               # session id -> unlocked RSA private key (RAM only)
FAILS = {}                                  # username -> failed login timestamps

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user')),
  active INTEGER NOT NULL DEFAULT 1, pub_key BLOB, enc_priv BLOB, kdf_salt BLOB,
  created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS documents(
  id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL, size INTEGER NOT NULL, blob_name TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS doc_keys(
  doc_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('owner','editor','viewer')),
  wrapped_dek BLOB NOT NULL, granted_by INTEGER, expires_at INTEGER,
  PRIMARY KEY(doc_id, user_id));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id INTEGER,
  username TEXT, action TEXT NOT NULL, doc_id TEXT, ip TEXT, detail TEXT,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def init_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        pw = os.environ.get("SDMS_ADMIN_PASSWORD")
        shown = not pw
        pw = pw or secrets.token_urlsafe(14)
        c.execute("INSERT INTO users(username,pw_hash,role,created) VALUES('admin',?, 'admin',?)",
                  (ph.hash(pw), int(time.time())))
        c.commit()
        audit.append(c, AUDIT_KEY, HEAD, None, "system", "ADMIN_CREATED")
        if shown:
            print(f"\n*** First run: admin password (shown once): {pw} ***\n")
    c.close()


init_db()


# ---------------------------------------------------------------- helpers
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def log(action, doc_id=None, detail=None, uid=None, uname=None):
    u = getattr(g, "user", None)
    audit.append(db(), AUDIT_KEY, HEAD, uid or (u["id"] if u else None),
                 uname or (u["username"] if u else None), action, doc_id,
                 request.remote_addr, detail)          # never passwords/keys/contents


def end_session():
    UNLOCKED.pop(session.get("sid"), None)
    session.clear()
    session["csrf"] = secrets.token_hex(16)


def priv():
    return UNLOCKED[session["sid"]]


def aad(doc_id, version):
    return f"{doc_id}:{version}".encode()      # binds ciphertext to its doc id + version


def write_blob(name, data):
    tmp = os.path.join(STORAGE, name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, os.path.join(STORAGE, name))


def remove_blob(name):
    try:
        os.remove(os.path.join(STORAGE, os.path.basename(name)))
    except FileNotFoundError:
        pass


@app.template_filter("dt")
def fmt_time(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


@app.context_processor
def inject():
    return dict(user=getattr(g, "user", None), csrf=session.get("csrf", ""))


@app.before_request
def load_user():
    g.user = None
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if session.get("uid"):
        if time.time() - session.get("last", 0) > IDLE_TIMEOUT:
            end_session()
        else:
            u = db().execute("SELECT * FROM users WHERE id=? AND active=1",
                             (session["uid"],)).fetchone()
            if u and (u["role"] == "admin" or session.get("sid") in UNLOCKED):
                g.user = u
                session["last"] = time.time()
            else:
                end_session()
    if request.method == "POST":
        if not hmac.compare_digest(request.form.get("csrf_token", ""), session["csrf"]):
            abort(400)


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


MESSAGES = {400: "Bad request or invalid security token.", 403: "You are not allowed to do that.",
            404: "Not found.", 405: "Method not allowed.", 409: "Integrity check failed: the stored document was modified or is unreadable.",
            413: "File too large (max 10 MB)."}


def handle_err(e):
    return render_template("error.html", code=e.code, msg=MESSAGES.get(e.code, "Error")), e.code


for _c in MESSAGES:
    app.register_error_handler(_c, handle_err)


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user:
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def user_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if g.user["role"] != "user":
            log("PRIVILEGE_DENIED", detail=f"admin tried {request.path}")
            abort(403)
        return f(*a, **k)
    return w


def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if g.user["role"] != "admin":
            log("PRIVILEGE_DENIED", detail=f"non-admin tried {request.path}")
            abort(403)
        return f(*a, **k)
    return w


def access(doc_id, need):
    """Server-side authorisation check used by EVERY document operation."""
    row = db().execute(
        "SELECT d.*, k.role AS my_role, k.wrapped_dek, k.expires_at FROM doc_keys k "
        "JOIN documents d ON d.id=k.doc_id WHERE d.id=? AND k.user_id=?",
        (doc_id, g.user["id"])).fetchone()
    if row is None or (row["expires_at"] and row["expires_at"] < time.time()):
        log("ACCESS_DENIED", doc_id, f"{request.method} {request.endpoint}")
        abort(404)                              # 404: do not reveal that the id exists
    if LEVEL[row["my_role"]] < LEVEL[need]:
        log("PRIVILEGE_DENIED", doc_id, f"role={row['my_role']} needed={need}")
        abort(403)
    return row


def check_doc(doc, private_key):
    """Decrypt and verify. Integrity = ciphertext hash matches AND GCM tag valid."""
    r = {"pt": None, "hash_ok": False, "tag_ok": False, "status": ""}
    path = os.path.join(STORAGE, os.path.basename(doc["blob_name"]))
    if not os.path.exists(path):
        r["status"] = "Encrypted file is missing from storage"
        return r
    with open(path, "rb") as f:
        blob = f.read()
    r["hash_ok"] = hmac.compare_digest(cu.sha256_hex(blob), doc["blob_sha256"])
    try:
        dek = cu.unwrap_key(private_key, doc["wrapped_dek"])
        pt = cu.decrypt(dek, blob, aad(doc["id"], doc["version"]))
        r["tag_ok"] = True
    except Exception:
        pt = None
    if r["hash_ok"] and r["tag_ok"]:
        r["pt"], r["status"] = pt, "OK: ciphertext hash and GCM authentication tag both valid"
    else:
        r["status"] = (f"FAILED: ciphertext hash {'ok' if r['hash_ok'] else 'MISMATCH'}, "
                       f"GCM tag {'ok' if r['tag_ok'] else 'INVALID'}")
    return r


def rekey(doc, private_key):
    """After a revoke: new DEK, re-encrypt, re-wrap for remaining users only."""
    res = check_doc(doc, private_key)
    if res["pt"] is None:
        return False
    ver = doc["version"] + 1
    dek = cu.new_dek()
    blob = cu.encrypt(dek, res["pt"], aad(doc["id"], ver))
    name = secrets.token_hex(16) + ".bin"
    write_blob(name, blob)
    for k in db().execute("SELECT k.user_id, u.pub_key FROM doc_keys k JOIN users u "
                          "ON u.id=k.user_id WHERE k.doc_id=?", (doc["id"],)).fetchall():
        db().execute("UPDATE doc_keys SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                     (cu.wrap_key(k["pub_key"], dek), doc["id"], k["user_id"]))
    db().execute("UPDATE documents SET blob_name=?, blob_sha256=?, version=?, updated=? WHERE id=?",
                 (name, cu.sha256_hex(blob), ver, int(time.time()), doc["id"]))
    db().commit()
    remove_blob(doc["blob_name"])
    return True


# ---------------------------------------------------------------- auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form.get("username", "").strip(), request.form.get("password", "")
        if not USER_RE.match(u):
            flash("Username must be 3-32 letters, digits or underscores.", "error")
        elif len(p) < 10:
            flash("Password must be at least 10 characters.", "error")
        elif db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            flash("That username is taken.", "error")
        else:
            key = cu.gen_keypair()
            salt, enc = cu.protect_private_key(key, p)
            cur = db().execute(
                "INSERT INTO users(username,pw_hash,role,pub_key,enc_priv,kdf_salt,created)"
                " VALUES (?,?, 'user',?,?,?,?)",
                (u, ph.hash(p), cu.public_pem(key), enc, salt, int(time.time())))
            db().commit()
            log("REGISTER", uid=cur.lastrowid, uname=u)
            flash("Account created. You can log in now.", "ok")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        uname, p = request.form.get("username", "").strip()[:64], request.form.get("password", "")
        now = time.time()
        FAILS[uname] = [t for t in FAILS.get(uname, []) if now - t < FAIL_WINDOW]
        if len(FAILS[uname]) >= MAX_FAILS:
            log("LOGIN_LOCKED", uname=uname, detail="too many failed attempts")
            flash("Too many failed attempts. Try again in a few minutes.", "error")
            return render_template("login.html")
        u = db().execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
        ok = False
        try:
            ph.verify(u["pw_hash"] if u and u["active"] else DUMMY_HASH, p)
            ok = bool(u and u["active"])
        except VerificationError:
            pass
        if not ok:
            FAILS[uname].append(now)
            log("LOGIN_FAILED", uname=uname)
            flash("Invalid username or password.", "error")      # same message either way
            return render_template("login.html")
        FAILS.pop(uname, None)
        session.clear()
        session.update(uid=u["id"], sid=secrets.token_hex(16), last=now, csrf=secrets.token_hex(16))
        if u["role"] == "user":
            UNLOCKED[session["sid"]] = cu.unlock_private_key(u["enc_priv"], u["kdf_salt"], p)
        g.user = u
        log("LOGIN", uid=u["id"], uname=uname)
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log("LOGOUT")
    end_session()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- documents
@app.route("/")
@login_required
def index():
    if g.user["role"] == "admin":
        return redirect(url_for("admin"))
    docs = db().execute(
        "SELECT d.id,d.name,d.size,d.version,d.updated,k.role,k.expires_at FROM doc_keys k "
        "JOIN documents d ON d.id=k.doc_id WHERE k.user_id=? AND (k.expires_at IS NULL OR k.expires_at>?) "
        "ORDER BY d.updated DESC", (g.user["id"], int(time.time()))).fetchall()
    return render_template("index.html", docs=docs)


@app.route("/upload", methods=["POST"])
@user_required
def upload():
    f = request.files.get("file")
    data = f.read() if f else b""
    if not f or not data:
        flash("Choose a non-empty file to upload.", "error")
        return redirect(url_for("index"))
    doc_id, dek = str(uuid.uuid4()), cu.new_dek()
    blob = cu.encrypt(dek, data, aad(doc_id, 1))              # encrypted BEFORE it touches disk
    name = secrets.token_hex(16) + ".bin"                     # random name: leaks nothing
    write_blob(name, blob)
    now = int(time.time())
    db().execute("INSERT INTO documents(id,owner_id,name,size,blob_name,blob_sha256,version,created,updated)"
                 " VALUES (?,?,?,?,?,?,1,?,?)",
                 (doc_id, g.user["id"], secure_filename(f.filename) or "document", len(data),
                  name, cu.sha256_hex(blob), now, now))
    db().execute("INSERT INTO doc_keys(doc_id,user_id,role,wrapped_dek,granted_by) VALUES (?,?,?,?,?)",
                 (doc_id, g.user["id"], "owner", cu.wrap_key(g.user["pub_key"], dek), g.user["id"]))
    db().commit()
    log("UPLOAD", doc_id, f"size={len(data)}")
    flash("Document encrypted and stored.", "ok")
    return redirect(url_for("doc", doc_id=doc_id))


@app.route("/doc/<doc_id>")
@user_required
def doc(doc_id):
    d = access(doc_id, "viewer")
    shares, history = [], []
    if d["my_role"] == "owner":
        shares = db().execute("SELECT k.user_id,u.username,k.role,k.expires_at FROM doc_keys k JOIN users u "
                              "ON u.id=k.user_id WHERE k.doc_id=? AND k.role!='owner'", (doc_id,)).fetchall()
        history = db().execute("SELECT ts,username,action,detail FROM audit WHERE doc_id=? "
                               "ORDER BY id DESC LIMIT 15", (doc_id,)).fetchall()
    return render_template("doc.html", doc=d, shares=shares, history=history)


@app.route("/doc/<doc_id>/download")
@user_required
def download(doc_id):
    d = access(doc_id, "viewer")
    res = check_doc(d, priv())
    if res["pt"] is None:
        log("INTEGRITY_FAIL", doc_id, res["status"])
        abort(409)
    log("DOWNLOAD", doc_id, f"v{d['version']}")
    # decrypted in memory only: no temporary plaintext file is ever written to disk
    return send_file(io.BytesIO(res["pt"]), as_attachment=True, download_name=d["name"],
                     mimetype="application/octet-stream")


@app.route("/doc/<doc_id>/verify")
@user_required
def verify(doc_id):
    d = access(doc_id, "viewer")
    res = check_doc(d, priv())
    log("VERIFY" if res["pt"] is not None else "INTEGRITY_FAIL", doc_id, res["status"])
    flash(res["status"], "ok" if res["pt"] is not None else "error")
    return redirect(url_for("doc", doc_id=doc_id))


@app.route("/doc/<doc_id>/update", methods=["POST"])
@user_required
def update(doc_id):
    d = access(doc_id, "editor")
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        flash("Choose a non-empty file.", "error")
        return redirect(url_for("doc", doc_id=doc_id))
    dek = cu.unwrap_key(priv(), d["wrapped_dek"])
    ver = d["version"] + 1
    blob = cu.encrypt(dek, data, aad(doc_id, ver))
    name = secrets.token_hex(16) + ".bin"
    write_blob(name, blob)
    db().execute("UPDATE documents SET blob_name=?,blob_sha256=?,size=?,version=?,updated=? WHERE id=?",
                 (name, cu.sha256_hex(blob), len(data), ver, int(time.time()), doc_id))
    db().commit()
    remove_blob(d["blob_name"])
    log("UPDATE", doc_id, f"new version v{ver}")
    flash(f"New version saved (v{ver}).", "ok")
    return redirect(url_for("doc", doc_id=doc_id))


@app.route("/doc/<doc_id>/share", methods=["POST"])
@user_required
def share(doc_id):
    d = access(doc_id, "owner")
    role = request.form.get("role", "")
    try:
        hours = int(request.form.get("hours") or 0)
    except ValueError:
        hours = -1
    t = db().execute("SELECT * FROM users WHERE username=? AND active=1 AND role='user'",
                     (request.form.get("username", "").strip(),)).fetchone()
    if role not in ("viewer", "editor") or not 0 <= hours <= 8760 or not t or t["id"] == g.user["id"]:
        flash("Check the username, role and expiry, then try again.", "error")
        return redirect(url_for("doc", doc_id=doc_id))
    dek = cu.unwrap_key(priv(), d["wrapped_dek"])
    exp = int(time.time()) + hours * 3600 if hours else None
    db().execute("INSERT OR REPLACE INTO doc_keys(doc_id,user_id,role,wrapped_dek,granted_by,expires_at)"
                 " VALUES (?,?,?,?,?,?)", (doc_id, t["id"], role, cu.wrap_key(t["pub_key"], dek), g.user["id"], exp))
    db().commit()
    log("SHARE", doc_id, f"to_uid={t['id']} role={role} hours={hours}")
    flash(f"Shared with {t['username']} as {role}.", "ok")
    return redirect(url_for("doc", doc_id=doc_id))


@app.route("/doc/<doc_id>/revoke/<int:uid>", methods=["POST"])
@user_required
def revoke(doc_id, uid):
    d = access(doc_id, "owner")
    if uid == g.user["id"]:
        abort(400)
    cur = db().execute("DELETE FROM doc_keys WHERE doc_id=? AND user_id=?", (doc_id, uid))
    db().commit()
    rekeyed = rekey(d, priv()) if cur.rowcount else False
    log("REVOKE", doc_id, f"target_uid={uid} rekeyed={rekeyed}")
    flash("Access revoked and the document key was rotated." if rekeyed else "Access revoked.", "ok")
    return redirect(url_for("doc", doc_id=doc_id))


@app.route("/doc/<doc_id>/delete", methods=["POST"])
@user_required
def delete(doc_id):
    d = access(doc_id, "owner")
    db().execute("DELETE FROM documents WHERE id=?", (doc_id,))     # cascades to wrapped keys
    db().commit()
    remove_blob(d["blob_name"])
    log("DELETE", doc_id)
    flash("Document deleted.", "ok")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- admin (no document access)
@app.route("/admin")
@admin_required
def admin():
    users = db().execute("SELECT id,username,role,active,created FROM users ORDER BY id").fetchall()
    docs = db().execute("SELECT d.id,u.username AS owner,d.size,d.version,d.updated,"
                        "(SELECT COUNT(*) FROM doc_keys k WHERE k.doc_id=d.id) AS n "
                        "FROM documents d JOIN users u ON u.id=d.owner_id ORDER BY d.updated DESC").fetchall()
    return render_template("admin.html", users=users, docs=docs, scan=None)


@app.route("/admin/integrity", methods=["POST"])
@admin_required
def admin_integrity():
    scan = []
    for d in db().execute("SELECT id,blob_name,blob_sha256 FROM documents").fetchall():
        p = os.path.join(STORAGE, os.path.basename(d["blob_name"]))
        if not os.path.exists(p):
            scan.append((d["id"], "MISSING"))
        else:
            with open(p, "rb") as f:
                scan.append((d["id"], "OK" if cu.sha256_hex(f.read()) == d["blob_sha256"] else "MODIFIED"))
    log("INTEGRITY_SCAN", detail=f"{len(scan)} documents, {sum(s[1] != 'OK' for s in scan)} problems")
    users = db().execute("SELECT id,username,role,active,created FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users, docs=[], scan=scan)


@app.route("/admin/user/<int:uid>/toggle", methods=["POST"])
@admin_required
def admin_toggle(uid):
    if uid == g.user["id"]:
        abort(400)
    db().execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
    db().commit()
    log("USER_TOGGLE", detail=f"target_uid={uid}")
    return redirect(url_for("admin"))


@app.route("/admin/audit")
@admin_required
def admin_audit():
    act, usr = request.args.get("action", "").strip(), request.args.get("user", "").strip()
    q, p = "SELECT * FROM audit WHERE 1=1", []
    if act:
        q, p = q + " AND action=?", p + [act]
    if usr:
        q, p = q + " AND username=?", p + [usr]
    rows = db().execute(q + " ORDER BY id DESC LIMIT 200", p).fetchall()
    ok, msg, n = audit.verify(db(), AUDIT_KEY, HEAD)
    ph_ = ",".join("?" * len(SUSPICIOUS))
    susp = db().execute(f"SELECT username,action,COUNT(*) c,MAX(ts) last FROM audit WHERE action IN ({ph_}) "
                        "AND ts>? GROUP BY username,action ORDER BY c DESC",
                        (*SUSPICIOUS, int(time.time()) - 86400)).fetchall()
    log("AUDIT_VIEW")
    return render_template("audit.html", rows=rows, chain_ok=ok, chain_msg=msg, total=n,
                           susp=susp, suspicious=SUSPICIOUS, act=act, usr=usr)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
