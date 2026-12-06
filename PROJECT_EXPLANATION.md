# PasswordGuard – Project Explanation (for presenting to the professor)

This file explains everything in simple language. Technical terms are kept in English so you can use them in your presentation.

---

## 1. What is Password Hashing?

**Password hashing** means converting a password into a fixed-length string of random-looking characters (the **hash**) using a mathematical function, in a way that **cannot be reversed**.

Example (shortened):

```
password:  "MySecret123"
hash:      "538269938436dd674a6046c9..."   (128 hex characters for scrypt with 64 bytes)
```

The website stores only the hash. When you log in, it hashes what you typed and checks whether it equals the stored hash. The website never needs to know your real password after registration.

**Why do this?** If a hacker steals the database, they get hashes, not passwords. They cannot just read them.

Properties of a good password hash:

- **Deterministic** – same input (and same salt) always gives the same output.
- **One-way** – you cannot calculate the password from the hash.
- **Avalanche effect** – changing one character gives a completely different hash.
- **Slow on purpose** – to make guessing attacks expensive.

---

## 2. What is the difference between Encryption and Hashing?

| | Encryption | Hashing |
|---|---|---|
| Direction | **Two-way** (encrypt ↔ decrypt) | **One-way** only |
| Needs a key? | Yes | No (but we add a salt) |
| Can you get the original back? | Yes, with the key | No |
| Output length | Depends on the input length | Always fixed |
| Typical use | Protect data you must read later (messages, files) | Verify data without reading it (passwords, file integrity) |

**Why not encrypt passwords?** Because then the key must exist somewhere. If an attacker steals both the database and the key, all passwords are exposed. With hashing there is no key to steal, and nothing to decrypt. The server doesn't need to read the password; it only needs to check it.

---

## 3. What is Salt and why do we use it?

A **salt** is a random value generated for each user and mixed with the password before hashing. It is stored in the database next to the hash. **It is not secret.**

Without salt: two users with the password `123456` have the **same hash**. An attacker can:

- See which users share the same password.
- Use **rainbow tables** (huge precomputed lists of hash → password) to look up hashes instantly.

With salt:

- Every user has a different salt, so the same password produces **different hashes**.
- Precomputed tables become useless, because the attacker would need a separate table for every salt.
- The attacker must attack each user one by one.

In this project: 16 random bytes created by `secrets.token_bytes(16)`. Test 5 proves two users with the same password get different salts and hashes.

---

## 4. What is scrypt?

**scrypt** is a **password hashing function (key derivation function)** designed by Colin Percival (2009, standardized in RFC 7914). Its special property is being **memory-hard**: it needs a lot of RAM as well as CPU time.

Why this matters: attackers use GPUs and custom hardware with thousands of small cores, which are fast at simple calculations but have little memory per core. Because scrypt needs memory for each guess, such attacks become much more expensive.

How it works (simplified):

1. Take the password and salt as input.
2. Fill a large block of memory with pseudo-random data derived from them.
3. Read that memory in an unpredictable order, mixing it repeatedly.
4. Output a fixed-size hash.

Our parameters (in `security.py`):

| Parameter | Value | Meaning |
|---|---|---|
| `N` | 2^14 = 16384 | CPU/memory cost (higher = slower and more memory) |
| `r` | 8 | Block size |
| `p` | 1 | Parallelization |
| `dklen` | 64 | Hash length in bytes |
| salt | 16 bytes | Random per user |

Memory used ≈ `128 × N × r` = 128 × 16384 × 8 = **16 MiB per hash**.

---

## 5. How does registration work step by step?

Code: `register()` in `app.py`.

1. User fills the form (username, password, confirm password) and clicks **Register**.
2. **Validate input** (`validate_registration`): username 3–30 characters of letters/numbers/underscore, password 8–128 characters, both passwords equal.
3. **Check username** with `database.get_user(...)`. If it exists, show an error.
4. **Generate salt**: `security.generate_salt()` → 16 random bytes.
5. **Hash password**: `security.hash_password(password, salt)` → 64-byte scrypt hash.
6. **Store**: `database.create_user(...)` inserts `username`, `salt` (hex), `password_hash` (hex).
7. The variable holding the password disappears when the request ends. The password is never saved.
8. Redirect to the login page with a success message.

---

## 6. How does login verification work step by step?

Code: `login()` in `app.py`.

1. User submits username and password.
2. `database.get_user(...)` finds the row (or `None`).
3. Read the stored `salt` and `password_hash` and convert from hex back to bytes (`from_hex`).
4. `security.verify_password(password, salt, stored_hash)`:
   - hashes the entered password with the **same salt and same scrypt parameters**,
   - compares the new hash with the stored hash using `hmac.compare_digest`.
5. If the user exists **and** the hashes match → `session.clear()`, save the username in the session, redirect to the dashboard.
6. Otherwise → show **"Invalid username or password."** (the same message for both cases).

Extra detail: if the username does not exist, the code still hashes the password against a dummy salt/hash. That way the response takes about the same time, and an attacker cannot discover which usernames exist by measuring speed.

---

## 7. Why can't we decrypt a password hash?

- **Hashing is not encryption.** There is no key and no "decrypt" operation. The function was designed to be one-way.
- **Information is thrown away.** Many different inputs are mapped into a fixed-size output (64 bytes). Infinitely many possible passwords map into a finite number of hashes, so the hash alone does not contain enough information to rebuild the password.
- **The only attack is guessing.** An attacker must try candidate passwords, hash each with the user's salt, and compare. scrypt makes each guess slow and memory-expensive, and the salt forces them to do this separately for each user.

So weak passwords (like `123456`) can still be guessed quickly, since hashing protects against reading the database, not against bad passwords.

---

## 8. Every important Python function explained

### `security.py`

**`generate_salt()`**
Returns `secrets.token_bytes(16)`: 16 random bytes from the operating system's secure random generator. We use `secrets`, not `random`, because `random` is predictable and not meant for security.

**`hash_password(password, salt)`**
Calls `hashlib.scrypt(...)`:
- `password.encode("utf-8")` – scrypt needs bytes, not text.
- `salt=salt`, `n=SCRYPT_N`, `r=SCRYPT_R`, `p=SCRYPT_P` – the settings described above.
- `dklen=HASH_LENGTH` – output length (64 bytes).
Returns the hash as bytes.

**`verify_password(password, salt, stored_hash)`**
Hashes the entered password again with the same salt, then returns `hmac.compare_digest(new_hash, stored_hash)`. `compare_digest` takes the same time whether the hashes differ at the first byte or the last, which prevents **timing attacks**. (A normal `==` can stop at the first different byte, leaking information through timing.)

**`to_hex(data)` / `from_hex(text)`**
Convert bytes ↔ hex text (`bytes.hex()` and `bytes.fromhex()`). We store hex text in SQLite so the values are readable and easy to show.

### `database.py`

**`get_connection(db_path)`**
Opens the SQLite file. `row_factory = sqlite3.Row` lets us read columns by name (`user["salt"]`).

**`init_db(db_path)`**
Creates the `users` table if it doesn't exist: `id`, `username` (UNIQUE, case-insensitive), `salt`, `password_hash`.

**`get_user(db_path, username)`**
`SELECT ... WHERE username = ?` with the value passed separately. The `?` placeholder is a **parameterized query**: the database treats the input strictly as data, never as SQL. This blocks **SQL injection** (e.g., a username like `' OR 1=1 --` is just an odd username).

**`create_user(db_path, username, salt_hex, hash_hex)`**
`INSERT` with `?` placeholders. Returns `True` on success, or `False` if the UNIQUE rule is broken (`sqlite3.IntegrityError`).

### `app.py`

**`validate_registration(username, password, confirm)`**
Checks username pattern (regular expression), password length limits, and that both passwords match. Returns an error message or `None`.

**`register()`** – Registration route (section 5).

**`login()`** – Login route (section 6).

**`dashboard()`** – Shows the welcome page only if `"username"` is in the session; otherwise redirects to login.

**`logout()`** – Clears the session. It is a POST request (a form button) so a random link cannot log someone out.

**`demo()`** – The educational page. It hashes text typed in the demo form **twice with two different salts** to show different results. It saves nothing and shows no real account data.

**Sessions:** Flask stores the logged-in username in a **signed cookie**. The `SECRET_KEY` (read from an environment variable) is used to sign it so the user can't modify it. We also set `HttpOnly` (JavaScript can't read it) and `SameSite=Lax` (not sent on cross-site POSTs).

---

## 9. Project folder structure

```
passwordguard/
├── app.py                 Web routes. Connects the browser, the database and security.py.
├── security.py            ALL hashing logic. Small and easy to explain.
├── database.py            ALL database code. Parameterized queries only.
├── requirements.txt       Flask, pytest.
├── templates/             HTML pages (Jinja2 templates).
│   ├── base.html            Shared layout (menu, messages, footer).
│   ├── register.html        Registration form.
│   ├── login.html           Login form.
│   ├── dashboard.html       Page after login.
│   └── demo.html            Hashing demonstration + scrypt explanation.
├── static/style.css       Responsive styling.
├── tests/test_app.py      6 automated tests.
├── README.md              Installation and usage.
└── PROJECT_EXPLANATION.md This file.
```

**Why separate files?** Each file has one job (separation of concerns), so you can say: "`security.py` is the cryptography, `database.py` is storage, `app.py` is the web layer."

Jinja2 (Flask's template engine) **automatically escapes** text inserted into HTML, which protects against XSS (for example, in the demo page that shows what you typed).

---

## 10. Expected professor questions and simple answers

**1. Why don't you store passwords in plain text?**
If the database leaks, all accounts are immediately compromised, and many users reuse passwords on other sites.

**2. What is the difference between hashing and encryption?**
Encryption is reversible with a key; hashing is one-way. We don't need to read passwords, only check them, so hashing is correct.

**3. Why scrypt and not MD5 or SHA-256?**
MD5 and SHA-256 are designed to be *fast*, which helps attackers guess billions of passwords per second. scrypt is deliberately slow and memory-hard, so guessing is expensive.

**4. What is a salt?**
A random per-user value mixed with the password before hashing, stored beside the hash. It is not secret.

**5. If the salt is stored in the database, how does it help?**
It doesn't need to be secret. It stops rainbow tables and makes identical passwords produce different hashes, forcing attackers to attack each user separately.

**6. Why use `secrets` instead of `random`?**
`secrets` uses the OS's cryptographically secure generator. `random` is predictable and unsafe for security values.

**7. Why `hmac.compare_digest` instead of `==`?**
It compares in constant time, preventing timing attacks that exploit how quickly a normal comparison stops at the first different byte.

**8. What do N, r and p mean in scrypt?**
`N` = CPU/memory cost, `r` = block size, `p` = parallelization. Memory ≈ 128 × N × r bytes (16 MiB here).

**9. Why is the salt 16 bytes?**
128 bits of randomness makes it practically impossible for two users to get the same salt by chance. 16 bytes is a common, sufficient size.

**10. Can you recover a user's password from the database?**
No. There is only a salt and a hash. Hashing is one-way; the only attack is guessing candidates.

**11. What happens if two users choose the same password?**
They get different salts, so their hashes are different. Test 5 shows this.

**12. How does login work without knowing the password?**
It hashes the typed password with the stored salt and parameters and checks whether the result equals the stored hash.

**13. Why is the error message the same for a wrong username and a wrong password?**
So attackers cannot find out which usernames exist (username enumeration).

**14. How do you prevent SQL injection?**
All queries use parameterized placeholders (`?`), so user input is treated as data and never as SQL code.

**15. How do you protect the Flask session?**
It is a signed cookie. The secret key comes from an environment variable (not in the code), and the cookie uses `HttpOnly` and `SameSite=Lax`. The session is cleared on login and logout.

**16. Why is the secret key in an environment variable?**
Source code is shared (e.g., on GitHub). If the key were in it, anyone could forge session cookies.

**17. What would an attacker do if they stole your database?**
They would try to guess passwords offline: hash each guess with each user's salt and compare. scrypt and the salt make each guess slow and per-user. Strong passwords remain safe; weak ones may still be guessed.

**18. What are the limitations of your project?**
No HTTPS, no CSRF tokens, no rate limiting or lockout, no password reset or MFA, basic password rules, modest scrypt parameters, development server and SQLite. (See the README.)

**19. Why would you need HTTPS in a real system?**
Without it, the password travels in plain text across the network and anyone on the path can read it. Hashing only protects stored passwords.

**20. What is a rainbow table and why doesn't it work here?**
A precomputed table of password → hash. Because every user has a unique random salt, a table would have to be built separately for each salt, which is impractical.

**21. What is a timing attack?**
An attacker measures how long the server takes to respond to learn secret information. Constant-time comparison (`compare_digest`) and the dummy hash for unknown users reduce this leak.

**22. How could you make it more secure?**
Add HTTPS, CSRF protection, rate limiting/lockout, stronger scrypt parameters, a breached-password check, and multi-factor authentication.

**23. How do you know the application works?**
Six automated tests cover registration, duplicates, login, wrong password, different salts, and that no plaintext is stored. Run with `python3 -m pytest -v`.

**24. What is the avalanche effect?**
Changing one character of the input changes the hash completely. You can see it in the Hashing Demo.

**25. Why is the username column UNIQUE?**
So the database itself guarantees no duplicates, even if two people register the same name at the same moment.
