"""
database.py - simple SQLite helpers for PasswordGuard.

Every query uses "?" placeholders (parameterized queries). The values are
sent separately from the SQL text, so user input can never be executed as
SQL. This is the protection against SQL injection.
"""

import sqlite3


def get_connection(db_path):
    """Open a connection to the SQLite file. Rows can be read by column name."""
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_db(db_path):
    """Create the users table if it does not exist yet."""
    connection = get_connection(db_path)
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
                salt          TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def get_user(db_path, username):
    """Return the user row for `username`, or None if it does not exist."""
    connection = get_connection(db_path)
    try:
        return connection.execute(
            "SELECT id, username, salt, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        connection.close()


def create_user(db_path, username, salt_hex, hash_hex):
    """Insert a new user. Return True on success, False if the name is taken."""
    connection = get_connection(db_path)
    try:
        connection.execute(
            "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
            (username, salt_hex, hash_hex),
        )
        connection.commit()
        return True
    except sqlite3.IntegrityError:
        # The UNIQUE constraint on username was violated.
        return False
    finally:
        connection.close()
