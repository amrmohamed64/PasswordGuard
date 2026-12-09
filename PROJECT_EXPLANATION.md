# PasswordGuard - Project Explanation

## 1. What is Password Hashing?

Password hashing converts a password into a fixed-length string (the **hash**) with a one-way function. The website stores only the hash. At login it hashes the typed password and checks whether it equals the stored hash, so it never needs to know the real password.

If the database is stolen, the attacker gets hashes, not passwords.

Properties of a good password hash:

- **Deterministic:** same input and same salt always give the same hash.
- **One-way:** the password cannot be calculated from the hash.
- **Avalanche effect:** changing one character changes the whole hash.
- **Slow on purpose:** guessing attacks become expensive.

## 2. Encryption vs Hashing

| | Encryption | Hashing |
|---|---|---|
| Direction | Two-way (encrypt and decrypt) | One-way only |
| Key | Needs a key | No key (a salt is added) |
| Original recoverable? | Yes, with the key | No |
| Typical use | Data that must be read later | Checking data (passwords, file integrity) |

Passwords are hashed, not encrypted, because the server only needs to **check** them. With encryption, anyone who steals the key can decrypt every password.

## 3. What is Salt and why do we use it?

A **salt** is a random value created for each user and mixed into the password before hashing. It is stored in the database next to the hash and is **not secret**.

Without a salt, users with the same password have the same hash, and attackers can use **rainbow tables** (precomputed password-to-hash lists). With a unique salt per user, the same password gives different hashes and a precomputed table would be needed for every salt.

In this project the salt is 16 random bytes from `secrets.token_bytes(16)`.

## 4. What is scrypt?

scrypt is a password hashing function (RFC 7914). It is **memory-hard**: each hash needs a lot of RAM as well as CPU time. This makes attacks with GPUs or special hardware much more expensive.

Simplified: it fills a large block of memory using the password and salt, reads that memory in an unpredictable order while mixing it, and outputs a fixed-size hash.

Parameters (defined in `security.py`):

| Parameter | Value | Meaning |
|---|---|---|
| `N` | 2^14 = 16384 | CPU/memory cost |
| `r` | 8 | Block size |
| `p` | 1 | Parallelization |
| `dklen` | 64 | Hash length in bytes |
| salt | 16 bytes | Random per user |

Memory per hash is about 128 × N × r = 16 MiB.

## 5. Registration step by step

Code: `register()` in `app.py`.

1. The user submits username, password and confirm password.
2. `validate_registration` checks the username (3-30 letters, digits or `_`), the password length (8-128) and that both passwords match.
3. `database.get_user` checks whether the username already exists.
4. `security.generate_salt()` creates a random salt.
5. `security.hash_password(password, salt)` computes the scrypt hash.
6. `database.create_user` stores username, salt and hash (as hex text).
7. The password is not saved anywhere. The user is redirected to the login page.

## 6. Login verification step by step

Code: `login()` in `app.py`.

1. The user submits username and password.
2. `database.get_user` finds the user row (or `None`).
3. The stored salt and hash are converted from hex back to bytes with `bytes.fromhex`.
4. `security.verify_password` hashes the entered password with the same salt and parameters and compares the result with the stored hash using `hmac.compare_digest`.
5. If the user exists and the hashes match, the session is cleared, the username is saved in the session, and the user is sent to the dashboard.
6. Otherwise the message "Invalid username or password." is shown. It is the same for a wrong username and a wrong password.

If the username does not exist, the code still hashes the password against a dummy salt and hash, so the response time does not reveal whether the username exists.

## 7. Why can't we decrypt a password hash?

Hashing is not encryption: there is no key and no decrypt operation. The function discards information, since any password length is mapped to a fixed 64-byte output, so the hash does not contain enough information to rebuild the password. The only attack is guessing: try a candidate password, hash it with the user's salt, and compare. scrypt makes each guess slow and the salt forces the attacker to do this per user. Weak passwords can still be guessed.

## 8. Important functions

### `security.py`

- **`generate_salt()`** returns 16 random bytes from `secrets.token_bytes`. `secrets` uses the operating system's secure random generator; the `random` module is predictable and not suitable.
- **`hash_password(password, salt)`** calls `hashlib.scrypt` with the password encoded to bytes, the salt and the parameters above. It returns the hash as bytes.
- **`verify_password(password, salt, stored_hash)`** hashes the entered password again and compares with `hmac.compare_digest`, which takes the same time whether the hashes differ early or late. This prevents timing attacks.

### `database.py`

- **`get_connection(db_path)`** opens the SQLite file. `row_factory = sqlite3.Row` allows reading columns by name.
- **`init_db(db_path)`** creates the `users` table (`id`, `username` UNIQUE, `salt`, `password_hash`).
- **`get_user(db_path, username)`** selects a user with `WHERE username = ?`. The `?` is a parameterized query: the input is treated as data, never as SQL, which prevents SQL injection.
- **`create_user(db_path, username, salt_hex, hash_hex)`** inserts a user with a parameterized query. It returns `False` if the UNIQUE rule is broken (`sqlite3.IntegrityError`).

### `app.py`

- **`validate_registration`** checks username pattern, password length and confirmation. Returns an error message or `None`.
- **`register()`** and **`login()`** implement sections 5 and 6.
- **`dashboard()`** shows the page only if the username is in the session, otherwise redirects to login.
- **`logout()`** clears the session. It accepts POST only.
- **`demo()`** hashes the text typed in the demo form twice with two different random salts. It saves nothing and shows no real account data.

**Session:** Flask stores the username in a cookie signed with `SECRET_KEY`, which is read from an environment variable and not written in the code. The cookie has `HttpOnly` (not readable by JavaScript) and `SameSite=Lax`.

## 9. Folder structure

```
app.py                Web routes, connects browser, database and security.py
security.py           All hashing logic
database.py           All SQL code (parameterized queries)
requirements.txt      Flask, pytest
templates/            Jinja2 HTML pages: base, register, login, dashboard, demo
static/style.css      Styling
tests/test_app.py     Automated tests
README.md             Installation and usage
.gitignore            Keeps the database, venv and caches out of Git
```

Each file has one job: `security.py` is the cryptography, `database.py` is storage, `app.py` is the web layer. Jinja2 escapes text inserted into HTML automatically, which protects against XSS.

## 10. Expected professor questions

1. **Why not store passwords in plain text?**
   If the database leaks, every account is exposed, and many users reuse passwords on other sites.

2. **Hashing vs encryption?**
   Encryption is reversible with a key; hashing is one-way. We only need to check passwords, so we hash.

3. **Why scrypt and not MD5 or SHA-256?**
   MD5 and SHA-256 are fast, which helps attackers guess billions of passwords per second. scrypt is slow and memory-hard.

4. **What is a salt?**
   A random per-user value mixed into the password before hashing. It is stored next to the hash and is not secret.

5. **The salt is in the database, so how does it help?**
   It does not need to be secret. It stops rainbow tables and gives identical passwords different hashes.

6. **Why `secrets` and not `random`?**
   `secrets` uses the OS's cryptographically secure generator. `random` is predictable.

7. **Why `hmac.compare_digest` and not `==`?**
   It compares in constant time, so response time does not leak how many bytes matched.

8. **What do N, r and p mean?**
   N is the CPU/memory cost, r the block size, p the parallelization. Memory is about 128 × N × r bytes (16 MiB here).

9. **Can you recover a user's password from the database?**
   No. Only a salt and a hash are stored, and hashing is one-way.

10. **What if two users choose the same password?**
    They have different salts, so their hashes differ. A test checks this.

11. **How does login work without knowing the password?**
    It hashes the typed password with the stored salt and parameters and compares with the stored hash.

12. **Why is the error message the same for a wrong username and a wrong password?**
    So attackers cannot find out which usernames exist.

13. **How do you prevent SQL injection?**
    All queries use `?` placeholders, so input is treated as data and never executed as SQL.

14. **Why is the secret key in an environment variable?**
    Source code gets shared (for example on GitHub). Anyone with the key could forge session cookies.

15. **What can an attacker do with a stolen database?**
    Guess passwords offline, one user at a time. scrypt and the salt make every guess slow. Strong passwords stay safe; weak ones may be guessed.

16. **What are the limitations of the project?**
    No HTTPS, no CSRF tokens, no rate limiting or lockout, no password reset or MFA, basic password rules, modest scrypt cost, development server and SQLite.

17. **Why is HTTPS needed in a real system?**
    Hashing protects stored passwords only. Without HTTPS the password travels over the network in readable form.

18. **How do you know it works?**
    Automated tests cover registration, duplicate usernames, login, wrong passwords, SQL injection input, unique salts and that no plaintext password is stored. Run `python3 -m pytest -v`.
