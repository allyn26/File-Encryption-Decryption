"""Reads, encrypts, decrypts, and saves files using the existing encryptioncore.py.

The encrypted package includes the cipher ID and any required nonce/header,
but NOT the secret key. Keep the key file somewhere safe and separate.

This version reads a complete file into memory, so it is intended for
reasonably sized course-project files rather than very large files.
"""

import os
from pathlib import Path

from encryptioncore import CIPHER_AESGCM, encrypt, decrypt


def _write_new_file(path: Path, data: bytes) -> Path:
    """Write a new file without overwriting an existing one."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY  # Needed for binary data on Windows.

    try:
        # Owner-only permissions on Unix; Windows uses the file's ACL.
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise FileExistsError(f"File already exists; not overwritten: {path}") from None

    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
    except BaseException:
        # Remove an incomplete file if a write was interrupted or failed.
        try:
            path.unlink()
        except OSError:
            pass
        raise

    return path


def save_key(key: bytes, key_path: str | Path) -> Path:
    """Save a secret key to a NEW file. Never share it with the encrypted file."""
    if not isinstance(key, bytes) or not key:
        raise ValueError("Key must be nonempty bytes")
    return _write_new_file(Path(key_path).expanduser(), key)


def load_key(key_path: str | Path) -> bytes:
    """Load a previously saved key from a file."""
    key = Path(key_path).expanduser().read_bytes()
    if not key:
        raise ValueError("Key file is empty")
    return key


def encrypt_file(
    input_path: str | Path,
    key: bytes,
    cipher_id: int = CIPHER_AESGCM,
    output_path: str | Path | None = None,
) -> Path:
    """Encrypt a file and write a new .enc file without changing the original."""
    source = Path(input_path).expanduser()
    plaintext = source.read_bytes()

    destination = (
        Path(output_path).expanduser()
        if output_path is not None
        else source.with_name(source.name + ".enc")
    )

    package = encrypt(cipher_id, key, plaintext)
    return _write_new_file(destination, package)


def decrypt_file(
    input_path: str | Path,
    key: bytes,
    output_path: str | Path | None = None,
) -> Path:
    """Decrypt an .enc file and save a NEW restored file.

    The cipher is identified automatically from the package.
    Decryption happens before the output file is created, so a wrong key
    won't leave a partially decrypted output file.
    """
    source = Path(input_path).expanduser()
    package = source.read_bytes()
    plaintext = decrypt(key, package)

    if output_path is not None:
        destination = Path(output_path).expanduser()
    elif source.name.endswith(".enc") and len(source.name) > 4:
        destination = source.with_name(source.name[:-4])
    else:
        destination = source.with_name(source.name + ".decrypted")

    return _write_new_file(destination, plaintext)
