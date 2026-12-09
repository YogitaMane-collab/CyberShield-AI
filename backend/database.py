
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