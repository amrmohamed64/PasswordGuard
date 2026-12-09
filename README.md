# PasswordGuard

A small Flask web application that demonstrates password hashing with **scrypt** and a unique random **salt** per user.

## Project idea

Passwords must never be stored as plain text. PasswordGuard stores only a salt and a scrypt hash. To log in, the server hashes the entered password again with the stored salt and compares the result with the stored hash. The original password is never saved and cannot be recovered.

## Objectives

- Register and log in users.
- Store passwords as salted scrypt hashes.
- Verify passwords without storing or retrieving the original.
- Show what a salt and a hash look like (Hashing Demo page).

## Technologies

- Python 3, Flask
- SQLite (`sqlite3`)
- `hashlib.scrypt`, `secrets`, `hmac.compare_digest`
- HTML and CSS
- pytest

## Project structure

```
app.py                Flask routes
security.py           scrypt hashing and verification
database.py          SQLite queries
templates/            HTML pages
static/style.css      Styling
tests/test_app.py     Tests
requirements.txt      Dependencies
```

## Installation (Ubuntu)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
cd passwordguard
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Run the application

The Flask secret key is read from the `SECRET_KEY` environment variable:

```bash
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 app.py
```

Open http://127.0.0.1:5000. The database file `passwordguard.db` is created on first run. If you open a new terminal, export a `SECRET_KEY` again (a new key only logs out existing sessions).

## Run the tests

```bash
python3 -m pytest -v
```

The tests use a temporary database and do not touch `passwordguard.db`.

## Registration

1. The server validates the username (3-30 letters, digits or `_`) and the password (8-128 characters, both entries equal).
2. It checks that the username is not already taken.
3. It generates a random 16-byte salt with `secrets.token_bytes`.
4. It hashes the password with `hashlib.scrypt`.
5. It stores the username, salt and hash (as hex) using a parameterized query.

## Login

1. The server looks up the user and reads the stored salt and hash.
2. It hashes the entered password with the same salt and scrypt parameters.
3. It compares both hashes with `hmac.compare_digest`.
4. Login succeeds only if the user exists and the hashes match. Otherwise the same message is shown: "Invalid username or password."

## Salt and scrypt

A **salt** is a random value generated for each user and stored next to the hash. It is not secret. It gives two users with the same password different hashes and makes precomputed (rainbow table) attacks useless.

**scrypt** is a deliberately slow, memory-hard hashing function. Parameters used (in `security.py`): `N = 2^14`, `r = 8`, `p = 1`, 64-byte hash, 16-byte salt. Each hash needs about 128 × N × r = 16 MiB of memory, which makes large-scale guessing expensive.

## Limitations

This is an educational project.

- No HTTPS. A real deployment needs HTTPS and `SESSION_COOKIE_SECURE = True`.
- No CSRF tokens on the forms.
- No rate limiting or account lockout.
- No password reset, email verification or multi-factor authentication.
- Basic password rules only (length). No check against common or breached passwords.
- Registration reveals whether a username is taken. Login does not.
- The scrypt cost is modest so the demo is fast. Production systems should follow current OWASP recommendations.
- Flask's development server and SQLite are not meant for production.
