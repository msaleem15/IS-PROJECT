"""Thin wrappers around the `cryptography` library. No custom primitives.

- AES-256-GCM   : document encryption (confidentiality + integrity)
- RSA-3072/OAEP : wrapping per-document keys for each authorised user
- scrypt        : derive a key-encryption key (KEK) from the user's password
- SHA-256       : fingerprint of the stored ciphertext (key-less integrity scan)
"""
import os
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_PRIV_AAD = b"sdms-private-key-v1"


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def gen_keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def public_pem(priv):
    return priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _kek(password, salt):
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode())


def protect_private_key(priv, password):
    """Encrypt the user's RSA private key under a password-derived key."""
    der = priv.private_bytes(serialization.Encoding.DER,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_kek(password, salt)).encrypt(nonce, der, _PRIV_AAD)
    return salt, nonce + ct


def unlock_private_key(blob, salt, password):
    der = AESGCM(_kek(password, salt)).decrypt(blob[:12], blob[12:], _PRIV_AAD)
    return serialization.load_der_private_key(der, password=None)


def new_dek():
    return AESGCM.generate_key(bit_length=256)


def wrap_key(pub_pem, dek):
    return serialization.load_pem_public_key(pub_pem).encrypt(dek, _oaep())


def unwrap_key(priv, wrapped):
    return priv.decrypt(wrapped, _oaep())


def encrypt(dek, plaintext, aad):
    nonce = os.urandom(12)                      # fresh random nonce per encryption
    return nonce + AESGCM(dek).encrypt(nonce, plaintext, aad)


def decrypt(dek, blob, aad):
    return AESGCM(dek).decrypt(blob[:12], blob[12:], aad)   # raises InvalidTag if modified


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()
