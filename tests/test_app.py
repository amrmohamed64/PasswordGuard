"""
Simple tests for PasswordGuard.

Run from the project folder with:   python3 -m pytest -v
"""

import os
import sqlite3
import sys

import pytest

# Make the project folder importable, and set a SECRET_KEY for testing
# (app.py refuses to start without one).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

import app as app_module  # noqa: E402
import database  # noqa: E402


@pytest.fixture
def client(tmp_path):
    """A test client that uses a fresh, temporary database for every test."""
    db_path = str(tmp_path / "test.db")
    app_module.app.config["DATABASE"] = db_path
    app_module.app.config["TESTING"] = True
    database.init_db(db_path)
    return app_module.app.test_client()


def register(client, username, password, confirm=None):
    """Helper: submit the registration form."""
    return client.post(
        "/register",
        data={
            "username": username,
            "password": password,
            "confirm_password": password if confirm is None else confirm,
        },
        follow_redirects=True,
    )


def login(client, username, password):
    """Helper: submit the login form."""
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def read_all_users(client):
    """Helper: read every row straight from the database file."""
    connection = sqlite3.connect(app_module.app.config["DATABASE"])
    try:
        return connection.execute(
            "SELECT id, username, salt, password_hash FROM users"
        ).fetchall()
    finally:
        connection.close()


# 1. Successful registration
def test_successful_registration(client):
    response = register(client, "alice", "StrongPass123")
    assert b"Account created" in response.data
    rows = read_all_users(client)
    assert len(rows) == 1
    assert rows[0][1] == "alice"


# 2. Duplicate username rejection
def test_duplicate_username_rejected(client):
    register(client, "alice", "StrongPass123")
    response = register(client, "alice", "AnotherPass456")
    assert b"already taken" in response.data
    assert len(read_all_users(client)) == 1


# 3. Successful login
def test_successful_login(client):
    register(client, "alice", "StrongPass123")
    response = login(client, "alice", "StrongPass123")
    assert b"Welcome, alice!" in response.data


# 4. Incorrect password rejection
def test_incorrect_password_rejected(client):
    register(client, "alice", "StrongPass123")
    response = login(client, "alice", "WrongPassword!")
    assert b"Invalid username or password." in response.data
    assert b"Welcome" not in response.data

    # An unknown username gets the exact same message (nothing is revealed).
    response = login(client, "nobody", "StrongPass123")
    assert b"Invalid username or password." in response.data


# 5. Different salts for different users
def test_different_salts_for_different_users(client):
    # Both users choose the SAME password on purpose.
    register(client, "alice", "SamePassword123")
    register(client, "bob", "SamePassword123")
    rows = read_all_users(client)
    assert len(rows) == 2
    salt_alice, hash_alice = rows[0][2], rows[0][3]
    salt_bob, hash_bob = rows[1][2], rows[1][3]
    assert salt_alice != salt_bob
    assert hash_alice != hash_bob


# 6. Plaintext passwords are not stored
def test_plaintext_password_not_stored(client):
    password = "MySecretPassword789"
    register(client, "alice", password)

    # Check every column of every row in the database.
    for row in read_all_users(client):
        for value in row:
            assert password not in str(value)

    # Check the raw bytes of the database file as well.
    with open(app_module.app.config["DATABASE"], "rb") as db_file:
        assert password.encode() not in db_file.read()
