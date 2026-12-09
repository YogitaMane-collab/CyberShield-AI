import sqlite3
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

# Store the database inside the backend folder
DATABASE = Path(__file__).parent / "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Every scan a user runs is saved here (used by History and Analytics)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    connection.commit()
    connection.close()


def register_user(full_name, email, password):
    connection = get_connection()

    try:
        password_hash = generate_password_hash(password)

        connection.execute(
            "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
            (full_name, email, password_hash)
        )

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def verify_user(email, password):
    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            return user

        return None

    finally:
        connection.close()


def save_scan(user_id, scan_type, content, risk_score, risk_level, details):
    """Save one scan result for a user."""
    connection = get_connection()

    try:
        connection.execute(
            "INSERT INTO scans (user_id, scan_type, content, risk_score, risk_level, details) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, scan_type, content, risk_score, risk_level, details)
        )
        connection.commit()

    finally:
        connection.close()


def get_scans(user_id, limit=200):
    """Return the newest scans of one user (never other users' scans)."""
    connection = get_connection()

    try:
        rows = connection.execute(
            "SELECT id, scan_type, content, risk_score, risk_level, created_at "
            "FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit)
        ).fetchall()
        return [dict(row) for row in rows]

    finally:
        connection.close()


def delete_scan(user_id, scan_id):
    """Delete one scan, only if it belongs to this user."""
    connection = get_connection()

    try:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ? AND user_id = ?",
            (scan_id, user_id)
        )
        connection.commit()
        return cursor.rowcount > 0

    finally:
        connection.close()


def get_stats(user_id):
    """Count this user's scans by risk level."""
    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(risk_level = 'Low'), 0) AS low, "
            "COALESCE(SUM(risk_level = 'Medium'), 0) AS medium, "
            "COALESCE(SUM(risk_level = 'High'), 0) AS high "
            "FROM scans WHERE user_id = ?",
            (user_id,)
        ).fetchone()
        return dict(row)

    finally:
        connection.close()
