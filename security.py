import hashlib
import hmac
import secrets

# scrypt cost parameters. Memory per hash is about 128 * N * R bytes (16 MiB).
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
HASH_LENGTH = 64
SALT_LENGTH = 16


def generate_salt():
    return secrets.token_bytes(SALT_LENGTH)


def hash_password(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=HASH_LENGTH,
    )


def verify_password(password, salt, stored_hash):
    new_hash = hash_password(password, salt)
    return hmac.compare_digest(new_hash, stored_hash)
