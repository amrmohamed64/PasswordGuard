"""
app.py - the Flask web application (routes) for PasswordGuard.

Run it with:   SECRET_KEY="your-long-random-string" python3 app.py
"""

import os
import re

from flask import Flask, flash, redirect, render_template, request, session, url_for

import database
import security

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# The secret key signs the session cookie. It must NOT be written in the
# source code, so we read it from an environment variable.
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY environment variable is not set. "
        'Example: export SECRET_KEY="$(python3 -c \'import secrets; print(secrets.token_hex(32))\')"'
    )

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["DATABASE"] = os.path.join(app.root_path, "passwordguard.db")
app.config["SESSION_COOKIE_HTTPONLY"] = True   # JavaScript cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # cookie is not sent on cross-site POSTs

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

# Used to make login take about the same time when the username does not
# exist (see the login route).
DUMMY_SALT = security.generate_salt()
DUMMY_HASH = security.hash_password("dummy-password", DUMMY_SALT)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------
def validate_registration(username, password, confirm):
    """Return an error message (string) or None if the input is valid."""
    if not USERNAME_PATTERN.match(username):
        return "Username must be 3-30 characters: letters, numbers and underscore only."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters."
    if password != confirm:
        return "Passwords do not match."
    return None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        # 1. Validate the input
        error = validate_registration(username, password, confirm)
        if error:
            flash(error, "error")
            return render_template("register.html", username=username)

        # 2. Check whether the username already exists
        if database.get_user(app.config["DATABASE"], username):
            flash("That username is already taken.", "error")
            return render_template("register.html", username=username)

        # 3. Generate a unique random salt
        salt = security.generate_salt()

        # 4. Hash the password with scrypt
        password_hash = security.hash_password(password, salt)

        # 5. Store username, salt and hash (never the password itself)
        created = database.create_user(
            app.config["DATABASE"],
            username,
            security.to_hex(salt),
            security.to_hex(password_hash),
        )
        if not created:  # someone registered the same name a moment ago
            flash("That username is already taken.", "error")
            return render_template("register.html", username=username)

        flash("Account created. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", username="")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Extremely long inputs are rejected early (protects the server).
        if len(password) > MAX_PASSWORD_LENGTH:
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        # 1. Find the user
        user = database.get_user(app.config["DATABASE"], username)

        if user is not None:
            # 2. Retrieve the stored salt and hash
            salt = security.from_hex(user["salt"])
            stored_hash = security.from_hex(user["password_hash"])
        else:
            # Unknown user: still do the same amount of work, so response
            # time does not reveal whether the username exists.
            salt, stored_hash = DUMMY_SALT, DUMMY_HASH

        # 3 + 4. Hash the entered password with the same salt and compare
        password_ok = security.verify_password(password, salt, stored_hash)

        # 5. Allow login only if the user exists AND the hashes match
        if user is not None and password_ok:
            session.clear()  # start from a clean session
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))

        # Same message for "wrong username" and "wrong password"
        flash("Invalid username or password.", "error")
        return render_template("login.html", username=username)

    return render_template("login.html", username="")


@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/demo", methods=["GET", "POST"])
def demo():
    """Educational demo. Uses text typed into the demo form only.

    Nothing is saved and no real account data is ever shown.
    """
    result = None
    if request.method == "POST":
        demo_password = request.form.get("demo_password", "")
        if not demo_password or len(demo_password) > MAX_PASSWORD_LENGTH:
            flash(f"Enter a demo password (1-{MAX_PASSWORD_LENGTH} characters).", "error")
        else:
            # Hash the SAME password twice, each time with a new random salt.
            samples = []
            for _ in range(2):
                salt = security.generate_salt()
                samples.append(
                    {
                        "salt": security.to_hex(salt),
                        "hash": security.to_hex(security.hash_password(demo_password, salt)),
                    }
                )
            result = {"password": demo_password, "samples": samples}

    return render_template(
        "demo.html",
        result=result,
        n=security.SCRYPT_N,
        r=security.SCRYPT_R,
        p=security.SCRYPT_P,
        hash_length=security.HASH_LENGTH,
        salt_length=security.SALT_LENGTH,
    )


if __name__ == "__main__":
    database.init_db(app.config["DATABASE"])
    app.run(debug=False)
