# SecureDocs - Secure Document Management System (CS3002)

Flask + SQLite prototype. Documents are encrypted before they touch disk; sharing, revocation,
integrity checking and a tamper-evident audit log are built in.

## Setup
```bash
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. On first run the console prints the **admin password once**
(or set `SDMS_ADMIN_PASSWORD` before starting). Register normal users from the Register page.
Runtime data (DB, encrypted blobs, server secrets) is created in `data/` (git-ignored).

## Run the security tests (Part 3)
```bash
python tests/attack_tests.py | tee test_output.txt
```
Uses a temporary directory and throw-away accounts only.

## Design summary
| Area | Choice |
|---|---|
| Passwords | Argon2id; lockout after 5 failures; generic error messages |
| Document encryption | AES-256-GCM, random 256-bit key per document, nonce per write, AAD = doc id + version |
| Key management | Envelope encryption: DEK wrapped with each user's RSA-3072 (OAEP-SHA256) public key; private key encrypted with scrypt-derived key from password; unlocked key kept in server RAM only |
| Integrity | GCM tag + SHA-256 of stored ciphertext (lets admin scan storage without keys) |
| Access control | RBAC (admin/user) + per-document DAC (owner/editor/viewer) checked server-side in `access()` on every route; expiry on shares |
| Revocation | Row + wrapped key deleted, document re-keyed (new DEK, re-encrypted, re-wrapped for remaining users) |
| Admin | Manages users, storage scan, audit log. Holds no document keys: cannot read content |
| Audit | HMAC hash chain + head file + SQLite append-only triggers; no passwords/keys/contents logged |
| Web hardening | CSRF tokens, HttpOnly/SameSite cookies, CSP, nosniff, no-store, idle timeout 15 min, 10 MB upload cap, no plaintext temp files |

## Files
`app.py` routes and authorisation - `crypto_utils.py` crypto wrappers - `audit.py` audit chain -
`templates/`, `static/` UI - `tests/attack_tests.py` the 7 Part-3 scenarios (+ brute force).

## Known limitations (discuss in report)
Server-side crypto (server sees plaintext while processing); forgotten password = unrecoverable data;
file names/sizes/sharing graph are unencrypted metadata; downloaded copies cannot be recalled;
audit key on same host as the DB; Flask dev server (use HTTPS reverse proxy + `SDMS_HTTPS=1` in production).

## Libraries
Flask, cryptography (pyca), argon2-cffi.
