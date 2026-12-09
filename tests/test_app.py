import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

import app as app_module  # noqa: E402
import database  # noqa: E402


@pytest.fixture
def client(tmp_path):
    db_path = str(tmp_path / "test.db")
    app_module.app.config["DATABASE"] = db_path
    app_module.app.config["TESTING"] = True
    database.init_db(db_path)
    return app_module.app.test_client()


def register(client, username, password, confirm=None):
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
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def read_all_users():
    connection = sqlite3.connect(app_module.app.config["DATABASE"])
    try:
        return connection.execute(
            "SELECT id, username, salt, password_hash FROM users"
        ).fetchall()
    finally:
        connection.close()


def test_successful_registration(client):
    response = register(client, "alice", "StrongPass123")
    assert b"Account created" in response.data
    rows = read_all_users()
    assert len(rows) == 1
    assert rows[0][1] == "alice"


def test_duplicate_username_rejected(client):
    register(client, "alice", "StrongPass123")
    response = register(client, "alice", "AnotherPass456")
    assert b"already taken" in response.data
    assert len(read_all_users()) == 1


def test_invalid_registration_rejected(client):
    assert b"do not match" in register(client, "alice", "StrongPass123", "Different123").data
    assert b"at least 8" in register(client, "alice", "short").data
    assert b"Username must be" in register(client, "a b!", "StrongPass123").data
    assert read_all_users() == []


def test_successful_login(client):
    register(client, "alice", "StrongPass123")
    response = login(client, "alice", "StrongPass123")
    assert b"Welcome, alice!" in response.data


def test_incorrect_password_rejected(client):
    register(client, "alice", "StrongPass123")
    response = login(client, "alice", "WrongPassword!")
    assert b"Invalid username or password." in response.data
    assert b"Welcome" not in response.data

    response = login(client, "nobody", "StrongPass123")
    assert b"Invalid username or password." in response.data


def test_sql_injection_login_rejected(client):
    register(client, "alice", "StrongPass123")
    response = login(client, "' OR '1'='1", "anything")
    assert b"Invalid username or password." in response.data
    assert b"Welcome" not in response.data


def test_dashboard_requires_login(client):
    response = client.get("/dashboard", follow_redirects=True)
    assert b"Please log in first." in response.data


def test_different_salts_for_different_users(client):
    register(client, "alice", "SamePassword123")
    register(client, "bob", "SamePassword123")
    rows = read_all_users()
    assert len(rows) == 2
    assert rows[0][2] != rows[1][2]
    assert rows[0][3] != rows[1][3]


def test_plaintext_password_not_stored(client):
    password = "MySecretPassword789"
    register(client, "alice", password)

    for row in read_all_users():
        for value in row:
            assert password not in str(value)

    with open(app_module.app.config["DATABASE"], "rb") as db_file:
        assert password.encode() not in db_file.read()
