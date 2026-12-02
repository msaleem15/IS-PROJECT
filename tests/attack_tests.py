"""Controlled security tests (Part 3). Runs only against this app, with throw-away
test accounts and a temporary data directory.   Run:  python tests/attack_tests.py"""
import io, os, shutil, sqlite3, sys, tempfile

TMP = tempfile.mkdtemp(prefix="sdms_test_")
os.environ["SDMS_DATA"] = TMP
os.environ["SDMS_ADMIN_PASSWORD"] = "AdminPass#12345"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import app as A, audit, crypto_utils as cu                      # noqa: E402

MARKER = b"TOP-SECRET-MARKER-9137"
PW = "TestPassword#1"
results = []


def tok(cl):
    with cl.session_transaction() as s:
        t = s.get("csrf")
    if not t:
        cl.get("/login")
        with cl.session_transaction() as s:
            t = s["csrf"]
    return t


def post(cl, url, **data):
    data["csrf_token"] = tok(cl)
    return cl.post(url, data=data)


def make_user(name):
    cl = A.app.test_client()
    post(cl, "/register", username=name, password=PW)
    post(cl, "/login", username=name, password=PW)
    return cl


def upload(cl, content, fname="file.txt"):
    r = post(cl, "/upload", file=(io.BytesIO(content), fname))
    return r.headers["Location"].rsplit("/", 1)[1]


def audit_actions():
    c = sqlite3.connect(A.DB_PATH)
    rows = [r[0] for r in c.execute("SELECT action FROM audit ORDER BY id")]
    c.close()
    return rows


def blob_path(doc_id):
    c = sqlite3.connect(A.DB_PATH)
    n = c.execute("SELECT blob_name FROM documents WHERE id=?", (doc_id,)).fetchone()[0]
    c.close()
    return os.path.join(A.STORAGE, n)


def scenario(n, title, threat, steps, expected, actual, ok, limitation):
    results.append(ok)
    print(f"\n{'=' * 72}\nTEST {n}: {title}   [{'PASS' if ok else 'FAIL'}]\n{'=' * 72}")
    print(f"Threat/asset : {threat}\nSteps        : {steps}\nExpected     : {expected}\nActual       : {actual}\nLimitation   : {limitation}")


# ------------------------------------------------------------------ setup
alice, bob, carol = make_user("alice"), make_user("bob"), make_user("carol")
d_alice = upload(alice, MARKER + b" alice confidential report", "alice_report.txt")
d_bob = upload(bob, b"bob private notes", "bob.txt")

# ------------------------------------------------------------------ 1
r1 = [bob.get(f"/doc/{d_alice}").status_code, bob.get(f"/doc/{d_alice}/download").status_code]
a1 = audit_actions().count("ACCESS_DENIED")
scenario(1, "Unauthorized document access", "Alice's document (confidentiality)",
         "Bob (no permission) opens and downloads Alice's document URL",
         "Both requests refused, event logged", f"HTTP {r1}; ACCESS_DENIED audit records: {a1}",
         r1 == [404, 404] and a1 >= 2,
         "404 hides existence; a denied probe still shows up in the audit log for review")

# ------------------------------------------------------------------ 2
guesses = [d_alice, "1", "../../etc/passwd", "' OR '1'='1", d_alice.replace(d_alice[0], "0", 1)]
codes = [bob.get(f"/doc/{g}/download").status_code for g in guesses]
scenario(2, "Identifier manipulation (IDOR)", "Other users' documents",
         "Bob replaces the ID in the URL with Alice's ID, small integers, path traversal, SQL payload",
         "Every attempt denied (404); IDs are random UUIDv4 so they cannot be enumerated",
         f"HTTP codes {codes}", all(c in (404, 405) for c in codes),
         "Authorization, not ID secrecy, is what protects documents (UUIDs are defence in depth)")

# ------------------------------------------------------------------ 3
hits = []
for root, _, files in os.walk(TMP):
    for f in files:
        with open(os.path.join(root, f), "rb") as fh:
            if MARKER in fh.read():
                hits.append(f)
bp = blob_path(d_alice)
head = open(bp, "rb").read(16).hex()
c = sqlite3.connect(A.DB_PATH)
meta = c.execute("SELECT name,size FROM documents WHERE id=?", (d_alice,)).fetchone()
wl = len(c.execute("SELECT wrapped_dek FROM doc_keys WHERE doc_id=?", (d_alice,)).fetchone()[0])
c.close()
scenario(3, "Storage exposure", "Document contents and private keys at rest",
         "Attacker copies the whole data directory (blobs + SQLite DB) and searches it for the plaintext marker",
         "Plaintext not found anywhere; file names random; only metadata visible",
         f"Marker found in files: {hits or 'none'}. Blob starts with random bytes {head}... "
         f"Learned: file name/size {meta}, owners, who shares with whom, timestamps. "
         f"NOT learned: contents; DEK is RSA-OAEP wrapped ({wl} bytes); private keys are AES-GCM encrypted under a scrypt key from the password",
         not hits, "Metadata (names, sizes, sharing graph) is not encrypted; weak user passwords could be brute-forced offline (mitigated by scrypt)")

# ------------------------------------------------------------------ 4
d_a = upload(alice, b"tamper target one", "t1.txt")
d_b = upload(alice, b"tamper target two", "t2.txt")
p = blob_path(d_a)
raw = bytearray(open(p, "rb").read()); raw[20] ^= 0x01; open(p, "wb").write(bytes(raw))
r_a = alice.get(f"/doc/{d_a}/download").status_code
p2 = blob_path(d_b)
raw = bytearray(open(p2, "rb").read()); raw[20] ^= 0x01; open(p2, "wb").write(bytes(raw))
c = sqlite3.connect(A.DB_PATH)
c.execute("UPDATE documents SET blob_sha256=? WHERE id=?", (cu.sha256_hex(bytes(raw)), d_b)); c.commit(); c.close()
r_b = alice.get(f"/doc/{d_b}/download").status_code
adm = A.app.test_client(); post(adm, "/login", username="admin", password="AdminPass#12345")
scan = post(adm, "/admin/integrity").get_data(as_text=True)
scenario(4, "Document modification outside the app", "Integrity of stored documents",
         "Flip one bit in a stored blob (A). For B, flip a bit AND rewrite the stored SHA-256 in the DB to match",
         "Both detected and refused; admin key-less scan flags A",
         f"A download HTTP {r_a} (hash mismatch + GCM tag), B download HTTP {r_b} (hash matches but GCM tag fails); "
         f"admin scan shows MODIFIED: {'MODIFIED' in scan}; INTEGRITY_FAIL logged: {audit_actions().count('INTEGRITY_FAIL')}",
         r_a == 409 and r_b == 409 and "MODIFIED" in scan,
         "Detection, not repair (keep backups). Rolling back to an older valid blob plus its DB row is not detected without external version anchoring")

# ------------------------------------------------------------------ 5
d_c = upload(alice, b"shared read-only", "ro.txt")
post(alice, f"/doc/{d_c}/share", username="carol", role="viewer", hours="0")
tests5 = [post(carol, f"/doc/{d_c}/update", file=(io.BytesIO(b"x"), "x.txt")).status_code,
          post(carol, f"/doc/{d_c}/share", username="bob", role="viewer", hours="0").status_code,
          post(carol, f"/doc/{d_c}/delete").status_code,
          carol.get("/admin").status_code, carol.get("/admin/audit").status_code,
          adm.get(f"/doc/{d_c}").status_code]
scenario(5, "Privilege misuse", "Role boundaries (viewer / owner / admin)",
         "Viewer Carol tries update, share, delete; Carol opens admin pages; admin tries to open a user's document",
         "403 for every role violation; admin is refused document routes entirely (and holds no key or ACL row anyway)", f"HTTP codes {tests5}",
         tests5 == [403, 403, 403, 403, 403, 403],
         "Admins can still disable accounts and see metadata; they cannot read content without a user's password")

# ------------------------------------------------------------------ 6
d_r = upload(alice, b"revocation demo " + MARKER, "rev.txt")
post(alice, f"/doc/{d_r}/share", username="bob", role="editor", hours="0")
before = bob.get(f"/doc/{d_r}/download")
copy_kept = before.get_data()                                   # Bob's already-downloaded copy
c = sqlite3.connect(A.DB_PATH); c.row_factory = sqlite3.Row
bob_row = c.execute("SELECT * FROM users WHERE username='bob'").fetchone()
old_wrapped = c.execute("SELECT wrapped_dek FROM doc_keys WHERE doc_id=? AND user_id=?", (d_r, bob_row["id"])).fetchone()[0]
c.close()
post(alice, f"/doc/{d_r}/revoke/{bob_row['id']}")
after = [bob.get(f"/doc/{d_r}").status_code, bob.get(f"/doc/{d_r}/download").status_code]
bob_priv = cu.unlock_private_key(bob_row["enc_priv"], bob_row["kdf_salt"], PW)
old_dek = cu.unwrap_key(bob_priv, old_wrapped)
c = sqlite3.connect(A.DB_PATH); ver = c.execute("SELECT version FROM documents WHERE id=?", (d_r,)).fetchone()[0]; c.close()
try:
    cu.decrypt(old_dek, open(blob_path(d_r), "rb").read(), A.aad(d_r, ver)); old_ok = True
except Exception:
    old_ok = False
scenario(6, "Permission revocation", "Document confidentiality after access is withdrawn",
         "Alice shares with Bob (editor); Bob downloads; Alice revokes; Bob retries; Bob tries his OLD key on the stored blob",
         "Bob denied; document re-keyed so his old wrapped key is useless",
         f"Before revoke HTTP {before.status_code}; after revoke HTTP {after}; old DEK decrypts new blob: {old_ok}; "
         f"Bob's earlier copy still readable: {MARKER in copy_kept}",
         before.status_code == 200 and after == [404, 404] and not old_ok,
         "Copies downloaded before revocation cannot be recalled (needs DRM / watermarking / policy)")

# ------------------------------------------------------------------ 7
c = sqlite3.connect(A.DB_PATH); c.row_factory = sqlite3.Row; c.close()
backup, head_bak = os.path.join(TMP, "db.bak"), os.path.join(TMP, "head.bak")
shutil.copy(A.DB_PATH, backup); shutil.copy(A.HEAD, head_bak)


def restore():
    shutil.copy(backup, A.DB_PATH); shutil.copy(head_bak, A.HEAD)


def conn():
    k = sqlite3.connect(A.DB_PATH); k.row_factory = sqlite3.Row; return k


def chk():
    k = conn(); r = audit.verify(k, A.AUDIT_KEY, A.HEAD); k.close(); return r


base_ok = chk()[0]
k = conn()
try:
    k.execute("UPDATE audit SET detail='hacked' WHERE id=3"); blocked_u = False
except sqlite3.DatabaseError:
    blocked_u = True
try:
    k.execute("DELETE FROM audit WHERE id=3"); blocked_d = False
except sqlite3.DatabaseError:
    blocked_d = True
k.close()
k = conn(); k.execute("DROP TRIGGER audit_no_update"); k.execute("UPDATE audit SET detail='hacked' WHERE id=3"); k.commit(); k.close()
edit = chk(); restore()
k = conn(); k.execute("DROP TRIGGER audit_no_delete"); k.execute("DELETE FROM audit WHERE id=5"); k.commit(); k.close()
dele = chk(); restore()
k = conn(); k.execute("DROP TRIGGER audit_no_delete"); k.execute("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)"); k.commit(); k.close()
trunc = chk(); restore()
final_ok = chk()[0]
scenario(7, "Audit tampering", "Integrity of the audit trail",
         "Try UPDATE/DELETE via SQL; then (as an attacker with file access) drop the triggers and edit, delete a middle record, truncate the tail",
         "SQL tampering blocked by triggers; file-level tampering detected by HMAC hash chain / head check",
         f"UPDATE blocked: {blocked_u}, DELETE blocked: {blocked_d}; edit -> '{edit[1]}'; delete -> '{dele[1]}'; truncate -> '{trunc[1]}'",
         base_ok and blocked_u and blocked_d and not edit[0] and not dele[0] and not trunc[0] and final_ok,
         "Attacker who also steals audit.key can rebuild the chain; ship logs to an external append-only/WORM store and keep the key off-host")

# ------------------------------------------------------------------ bonus
dave = A.app.test_client()
for _ in range(5):
    post(dave, "/login", username="alice", password="wrong-password")
lock = post(dave, "/login", username="alice", password=PW).get_data(as_text=True)
locked = "Too many failed attempts" in lock
scenario("8 (bonus)", "Brute-force login", "User accounts",
         "5 wrong passwords then the correct password", "Account temporarily locked even for the right password",
         f"Locked out: {locked}", locked, "Lockout per username can be abused to lock a victim out; add per-IP limits / CAPTCHA in production")

print(f"\n{'=' * 72}\nSUMMARY: {sum(results)}/{len(results)} scenarios passed\n{'=' * 72}")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(0 if all(results) else 1)
