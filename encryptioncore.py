"""
crypto_core.py — Cryptography core for the File Encryption project.

Supports multiple ciphers so the GUI can let users choose:
    - AES-256-GCM   (authenticated, modern, default)
    - Fernet        (AES-128-CBC + HMAC, simple and safe)
    - XOR+Base64    (toy/classical cipher, for comparison/demo only)

Every method exposes the same interface:
    encrypt(plaintext: bytes) -> bytes   (a self-describing "package")
    decrypt(package: bytes)   -> bytes

The returned package bundles the cipher ID, nonce/IV, and ciphertext
so decryption is stateless — no side files needed.
"""

import os
import base64
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet, InvalidToken


# Cipher IDs 

CIPHER_AESGCM = 0x01
CIPHER_FERNET = 0x02
CIPHER_XOR    = 0x03

CIPHER_NAMES = {
    CIPHER_AESGCM: "AES-256-GCM",
    CIPHER_FERNET: "Fernet",
    CIPHER_XOR:    "XOR (demo only)",
}



# Key generation

def generate_key(cipher_id: int = CIPHER_AESGCM) -> bytes:
    """Generate a key appropriate for the chosen cipher."""
    if cipher_id == CIPHER_AESGCM:
        return AESGCM.generate_key(bit_length=256)   # 32 bytes
    if cipher_id == CIPHER_FERNET:
        return Fernet.generate_key()                 # 44-byte urlsafe b64
    if cipher_id == CIPHER_XOR:
        return os.urandom(32)                        # 32-byte repeating key
    raise ValueError(f"Unknown cipher id: {cipher_id}")



# Package format:  [1 byte cipher_id][2 bytes header_len][header][ciphertext]
# The header holds the nonce/IV (and for AES-GCM, nothing else needed).

def _pack(cipher_id: int, header: bytes, ciphertext: bytes) -> bytes:
    return struct.pack(">BH", cipher_id, len(header)) + header + ciphertext


def _unpack(package: bytes):
    if len(package) < 3:
        raise ValueError("Package too short / corrupted")
    cipher_id, header_len = struct.unpack(">BH", package[:3])
    header = package[3:3 + header_len]
    ciphertext = package[3 + header_len:]
    return cipher_id, header, ciphertext



# AES-256-GCM

def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)                       # 96-bit nonce
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return _pack(CIPHER_AESGCM, nonce, ct)


def aesgcm_decrypt(key: bytes, package: bytes, aad: bytes = b"") -> bytes:
    cipher_id, nonce, ct = _unpack(package)
    if cipher_id != CIPHER_AESGCM:
        raise ValueError("Not an AES-GCM package")
    return AESGCM(key).decrypt(nonce, ct, aad)


#fernet

def fernet_encrypt(key: bytes, plaintext: bytes) -> bytes:
    token = Fernet(key).encrypt(plaintext)       # Fernet bundles its own IV+HMAC
    return _pack(CIPHER_FERNET, b"", token)


def fernet_decrypt(key: bytes, package: bytes) -> bytes:
    cipher_id, _header, token = _unpack(package)
    if cipher_id != CIPHER_FERNET:
        raise ValueError("Not a Fernet package")
    try:
        return Fernet(key).decrypt(token)
    except InvalidToken:
        raise ValueError("Decryption failed (wrong key or tampered data)")


#XOR +Base 64
def _xor(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key cannot be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_encrypt(key: bytes, plaintext: bytes) -> bytes:
    ct = _xor(plaintext, key)
    return _pack(CIPHER_XOR, b"", base64.b64encode(ct))


def xor_decrypt(key: bytes, package: bytes) -> bytes:
    cipher_id, _header, b64 = _unpack(package)
    if cipher_id != CIPHER_XOR:
        raise ValueError("Not an XOR package")
    return _xor(base64.b64decode(b64), key)


#encrypt
def encrypt(cipher_id: int, key: bytes, plaintext: bytes) -> bytes:
    if cipher_id == CIPHER_AESGCM:
        return aesgcm_encrypt(key, plaintext)
    if cipher_id == CIPHER_FERNET:
        return fernet_encrypt(key, plaintext)
    if cipher_id == CIPHER_XOR:
        return xor_encrypt(key, plaintext)
    raise ValueError(f"Unknown cipher id: {cipher_id}")


def decrypt(key: bytes, package: bytes) -> bytes:
    cipher_id, _h, _c = _unpack(package)
    if cipher_id == CIPHER_AESGCM:
        return aesgcm_decrypt(key, package)
    if cipher_id == CIPHER_FERNET:
        return fernet_decrypt(key, package)
    if cipher_id == CIPHER_XOR:
        return xor_decrypt(key, package)
    raise ValueError(f"Unknown cipher id in package: {cipher_id}")
    
    

if __name__ == "__main__":
    for cid in (CIPHER_AESGCM, CIPHER_FERNET, CIPHER_XOR):
        key = generate_key(cid)
        msg = b"Hello, team project!"
        pkg = encrypt(cid, key, msg)
        assert decrypt(key, pkg) == msg
        print(f"{CIPHER_NAMES[cid]}: OK ({len(pkg)} bytes)")

    # Tamper test 
    key = generate_key(CIPHER_AESGCM)
    pkg = bytearray(encrypt(CIPHER_AESGCM, key, b"secret"))
    pkg[-1] ^= 0xFF
    try:
        decrypt(key, bytes(pkg))
        print("AES-GCM: tamper NOT detected (BAD!)")
    except Exception as e:
        print(f"AES-GCM: tamper detected ✓ ({e})")
