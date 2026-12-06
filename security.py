"""
security.py - the cryptography core of PasswordGuard.

This file contains ALL the password-hashing logic. Nothing else in the
project touches scrypt, so this is the file to focus on when explaining
the project.
"""

import hashlib
import hmac
import secrets

# ---------------------------------------------------------------------------
# scrypt parameters (clearly defined, in one place)
# ---------------------------------------------------------------------------
# N  = CPU/memory cost. Must be a power of 2. Higher = slower and more memory.
# R  = block size. Affects memory use and speed.
# P  = parallelization factor.
# Memory used is roughly 128 * N * R bytes = 128 * 16384 * 8 = 16 MB per hash.
SCRYPT_N = 2 ** 14   # 16384
SCRYPT_R = 8
SCRYPT_P = 1
HASH_LENGTH = 64     # length of the resulting hash in bytes (512 bits)
SALT_LENGTH = 16     # length of the random salt in bytes (128 bits)


def generate_salt():
    """Return a new random salt (16 bytes).

    `secrets` uses the operating system's cryptographically secure random
    generator. (The normal `random` module is NOT safe for security.)
    """
    return secrets.token_bytes(SALT_LENGTH)


def hash_password(password, salt):
    """Return the scrypt hash (bytes) of `password` combined with `salt`.

    The same password + the same salt + the same parameters always give the
    same hash. Change any one of them and the hash is completely different.
    """
    return hashlib.scrypt(
        password.encode("utf-8"),  # scrypt works on bytes, not on text
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=HASH_LENGTH,
    )


def verify_password(password, salt, stored_hash):
    """Return True if `password` produces `stored_hash` with this `salt`.

    We never decrypt anything. We hash the entered password again, using the
    SAME salt and parameters, and compare the two hashes.

    hmac.compare_digest compares in constant time, so an attacker cannot
    learn anything by measuring how long the comparison takes.
    """
    new_hash = hash_password(password, salt)
    return hmac.compare_digest(new_hash, stored_hash)


def to_hex(data):
    """Convert bytes to a readable hex string (used for storing/displaying)."""
    return data.hex()


def from_hex(text):
    """Convert a hex string from the database back to bytes."""
    return bytes.fromhex(text)
