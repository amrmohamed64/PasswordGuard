import os
import re

from flask import Flask, flash, redirect, render_template, request, session, url_for

import database
import security

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is not set. Generate one with: "
        "export SECRET_KEY=\"$(python3 -c 'import secrets; print(secrets.token_hex(32))')\""
    )

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["DATABASE"] = os.path.join(app.root_path, "passwordguard.db")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_]{3,30}")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

# Hashed against when the username does not exist, so login takes the same
# time for known and unknown usernames.
DUMMY_SALT = security.generate_salt()
DUMMY_HASH = security.hash_password("dummy-password", DUMMY_SALT)


def validate_registration(username, password, confirm):
    if not USERNAME_PATTERN.fullmatch(username):
        return "Username must be 3-30 characters: letters, numbers and underscore only."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters."
    if password != confirm:
        return "Passwords do not match."
    return None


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

        error = validate_registration(username, password, confirm)
        if error:
            flash(error, "error")
            return render_template("register.html", username=username)

        if database.get_user(app.config["DATABASE"], username):
            flash("That username is already taken.", "error")
            return render_template("register.html", username=username)

        salt = security.generate_salt()
        password_hash = security.hash_password(password, salt)

        created = database.create_user(
            app.config["DATABASE"], username, salt.hex(), password_hash.hex()
        )
        if not created:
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

        if len(password) > MAX_PASSWORD_LENGTH:
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        user = database.get_user(app.config["DATABASE"], username)

        if user is not None:
            salt = bytes.fromhex(user["salt"])
            stored_hash = bytes.fromhex(user["password_hash"])
        else:
            salt, stored_hash = DUMMY_SALT, DUMMY_HASH

        password_ok = security.verify_password(password, salt, stored_hash)

        if user is not None and password_ok:
            session.clear()
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))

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
    result = None
    if request.method == "POST":
        demo_password = request.form.get("demo_password", "")
        if not demo_password or len(demo_password) > MAX_PASSWORD_LENGTH:
            flash(f"Enter a demo password (1-{MAX_PASSWORD_LENGTH} characters).", "error")
        else:
            samples = []
            for _ in range(2):
                salt = security.generate_salt()
                password_hash = security.hash_password(demo_password, salt)
                samples.append({"salt": salt.hex(), "hash": password_hash.hex()})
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
