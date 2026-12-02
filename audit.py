"""Tamper-evident audit log.

Each record's HMAC-SHA256 covers its own fields AND the previous record's hash
(a hash chain). Editing, deleting or re-ordering a record breaks the chain.
The latest (id, hash) is also written to a separate head file so that
truncating the tail of the log is detected too. SQLite triggers additionally
block UPDATE/DELETE through normal SQL.
"""
import hmac, hashlib, os, threading, time

GENESIS = "0" * 64
_lock = threading.Lock()


def _mac(key, prev, ts, uid, uname, action, doc_id, ip, detail):
    msg = "|".join([prev, str(ts), str(uid or ""), uname or "", action,
                    doc_id or "", ip or "", detail or ""]).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def append(db, key, head_path, uid, uname, action, doc_id=None, ip=None, detail=None):
    with _lock:
        row = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        ts = int(time.time())
        h = _mac(key, prev, ts, uid, uname, action, doc_id, ip, detail)
        cur = db.execute(
            "INSERT INTO audit(ts,user_id,username,action,doc_id,ip,detail,prev_hash,hash)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (ts, uid, uname, action, doc_id, ip, detail, prev, h))
        db.commit()
        with open(head_path, "w") as f:
            f.write(f"{cur.lastrowid}:{h}")


def verify(db, key, head_path):
    """Returns (ok, message, record_count)."""
    rows = db.execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = GENESIS
    for r in rows:
        if r["prev_hash"] != prev:
            return False, f"Chain broken before record #{r['id']} (a record was removed or reordered)", len(rows)
        exp = _mac(key, prev, r["ts"], r["user_id"], r["username"], r["action"],
                   r["doc_id"], r["ip"], r["detail"])
        if not hmac.compare_digest(exp, r["hash"]):
            return False, f"Record #{r['id']} was modified", len(rows)
        prev = r["hash"]
    if os.path.exists(head_path):
        hid, hh = open(head_path).read().strip().split(":")
        if not rows or str(rows[-1]["id"]) != hid or rows[-1]["hash"] != hh:
            return False, "Log tail was truncated (head mismatch)", len(rows)
    return True, "Chain intact", len(rows)
