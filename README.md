# PasswordGuard – Secure Password Hashing System

A small educational web application that demonstrates how **password hashing** protects user passwords, using **scrypt** and a unique random **salt** for every user.

## Project idea

Websites must never store passwords as plain text. If the database leaks, every user would be exposed. PasswordGuard shows the correct approach: store only a **salt** and a **hash** produced by a slow, memory-hard function (scrypt). To log in, the server hashes the entered password again and compares the result with the stored hash. The original password is never saved and can never be retrieved.

## Project objectives

- Let users register and log in with a password.
- Store passwords securely using scrypt with a unique random salt per user.
- Verify passwords without ever storing or retrieving the original password.
- Show visually (Hashing Demo page) what a salt and a hash look like.
- Keep the code small enough to explain every line.

## Technologies used

| Technology | Purpose |
|---|---|
| Python 3 | Programming language |
| Flask | Web framework (routes, sessions, templates) |
| SQLite (`sqlite3`, built into Python) | Simple local database |
| `hashlib.scrypt` | Password hashing |
| `secrets` | Cryptographically secure random salts |
| `hmac.compare_digest` | Constant-time hash comparison |
| HTML + CSS | Frontend (no JavaScript needed) |
| pytest | Automated tests |

## Folder structure

```
passwordguard/
├── app.py                # Flask routes: register, login, dashboard, logout, demo
├── security.py           # scrypt hashing + verification (the crypto core)
├── database.py           # SQLite helpers (parameterized queries)
├── requirements.txt      # Flask, pytest
├── templates/            # HTML pages (base, register, login, dashboard, demo)
├── static/style.css      # Styling
├── tests/test_app.py     # The 6 required tests
├── README.md
└── PROJECT_EXPLANATION.md
```

## Installation on Ubuntu

```bash
# 1. Install Python tools
sudo apt update
sudo apt install -y python3 python3-venv python3-pip

# 2. Go to the project folder
cd passwordguard

# 3. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# 4. Install the dependencies
pip install -r requirements.txt
```

## How to run the application

The Flask secret key is **not** in the source code. Set it as an environment variable first:

```bash
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser. The database file `passwordguard.db` is created automatically on first run.

> If you close the terminal you must run the `export SECRET_KEY=...` line again. A new key logs out everyone who was logged in, which is fine for this project.

## How to run the tests

```bash
python3 -m pytest -v
```

The tests use a temporary database, so they never touch your real `passwordguard.db`. They cover: successful registration, duplicate username rejection, successful login, incorrect password rejection, different salts for different users, and confirmation that plaintext passwords are not stored.

## How registration works

1. The user submits username, password and confirm password.
2. The server **validates** the input (username format, password length, passwords match).
3. It checks the username is not already taken.
4. It generates a **random 16-byte salt** with `secrets.token_bytes`.
5. It computes `scrypt(password, salt, N=16384, r=8, p=1)` → a 64-byte hash.
6. It stores `username`, `salt` and `password_hash` (as hex text) in SQLite using a parameterized query.
7. The original password is discarded. It is never written anywhere.

## How login works

1. The user submits username and password.
2. The server looks the user up in the database.
3. It reads the stored salt and hash.
4. It hashes the entered password with **the same salt and scrypt parameters**.
5. It compares the two hashes with `hmac.compare_digest` (constant time).
6. Login succeeds only if the user exists **and** the hashes are identical.
7. On failure the user always sees the same message, "Invalid username or password.", so an attacker cannot tell which part was wrong.

## Salt and scrypt in short

**Salt** is a random value created for each user and stored next to the hash. It is not secret. It makes sure that two users with the same password get completely different hashes, and it makes precomputed attack tables (rainbow tables) useless.

**scrypt** is a deliberately slow, memory-hungry password hashing function. Each hash needs about 16 MB of RAM and noticeable CPU time (`128 × N × r` bytes). That is unnoticeable for one login, but very expensive for an attacker who wants to try billions of guesses.

Parameters used (see `security.py`): `N = 2^14`, `r = 8`, `p = 1`, hash length 64 bytes, salt length 16 bytes.

## Limitations (this is an educational project)

- **No HTTPS.** It runs over plain HTTP on localhost. A real site must use HTTPS (and set `SESSION_COOKIE_SECURE = True`).
- **No CSRF tokens** on the forms. Real applications should add CSRF protection (for example Flask-WTF).
- **No rate limiting or account lockout**, so online password guessing is not slowed down.
- **No password reset, email verification or multi-factor authentication.**
- **Basic password rules only** (length 8–128). No check against lists of common or breached passwords.
- **Registration reveals whether a username exists.** This is normal for sign-up forms; login does not reveal it.
- **scrypt parameters are modest** (N = 2^14) so the demo is fast on any laptop. Production systems usually choose higher costs; check the current OWASP Password Storage Cheat Sheet.
- **Flask's built-in server and a local SQLite file** are for development only, not for production.
- The Hashing Demo page runs only on text typed into its own form. It never shows data from real accounts.
