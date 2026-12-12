import sqlite3
from datetime import UTC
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


def get_analytics(user_id):
    """Numbers for the analytics charts (only this user's scans)."""
    from datetime import datetime, timedelta

    connection = get_connection()

    try:
        levels = {"Low": 0, "Medium": 0, "High": 0}
        for row in connection.execute(
            "SELECT risk_level, COUNT(*) AS n FROM scans "
            "WHERE user_id = ? GROUP BY risk_level",
            (user_id,)
        ):
            if row["risk_level"] in levels:
                levels[row["risk_level"]] = row["n"]

        types = {"url": 0, "email": 0}
        averages = {"url": 0, "email": 0}
        for row in connection.execute(
            "SELECT scan_type, COUNT(*) AS n, AVG(risk_score) AS avg_score FROM scans "
            "WHERE user_id = ? GROUP BY scan_type",
            (user_id,)
        ):
            if row["scan_type"] in types:
                types[row["scan_type"]] = row["n"]
                averages[row["scan_type"]] = round(row["avg_score"], 1)

        per_day = {}
        for row in connection.execute(
            "SELECT date(created_at) AS day, COUNT(*) AS n FROM scans "
            "WHERE user_id = ? AND date(created_at) >= date('now', '-13 days') "
            "GROUP BY day",
            (user_id,)
        ):
            per_day[row["day"]] = row["n"]

        today = datetime.now(UTC).date()
        daily = []
        for offset in range(13, -1, -1):
            day = (today - timedelta(days=offset)).isoformat()
            daily.append({"day": day, "count": per_day.get(day, 0)})

        return {
            "total": sum(levels.values()),
            "levels": levels,
            "types": types,
            "averages": averages,
            "daily": daily,
        }

    finally:
        connection.close()


def get_profile(user_id):
    """Basic account details and the number of saved scans."""
    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT full_name, email, created_at FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()
        if not user:
            return None

        count = connection.execute(
            "SELECT COUNT(*) AS n FROM scans WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        profile = dict(user)
        profile["scan_count"] = count["n"]
        return profile

    finally:
        connection.close()


def change_password(user_id, current_password, new_password):
    """Change the password only if the current password is correct."""
    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

        if not row or not check_password_hash(row["password_hash"], current_password):
            return False

        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user_id)
        )
        connection.commit()
        return True

    finally:
        connection.close()


def delete_all_scans(user_id):
    """Delete every scan that belongs to this user. Returns how many were removed."""
    connection = get_connection()

    try:
        cursor = connection.execute(
            "DELETE FROM scans WHERE user_id = ?",
            (user_id,)
        )
        connection.commit()
        return cursor.rowcount

    finally:
        connection.close()
