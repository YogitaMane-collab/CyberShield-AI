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


def get_alerts(user_id):
    """Rule-based alerts built only from this user's own scan history."""
    import json

    connection = get_connection()

    try:
        def number(sql, params):
            return connection.execute(sql, params).fetchone()["n"]

        total_all = number("SELECT COUNT(*) AS n FROM scans WHERE user_id = ?", (user_id,))
        total_week = number(
            "SELECT COUNT(*) AS n FROM scans WHERE user_id = ? "
            "AND created_at >= datetime('now', '-7 days')", (user_id,))
        high_week = number(
            "SELECT COUNT(*) AS n FROM scans WHERE user_id = ? AND risk_level = 'High' "
            "AND created_at >= datetime('now', '-7 days')", (user_id,))
        high_day = number(
            "SELECT COUNT(*) AS n FROM scans WHERE user_id = ? AND risk_level = 'High' "
            "AND created_at >= datetime('now', '-1 day')", (user_id,))

        this_week = connection.execute(
            "SELECT AVG(risk_score) AS avg_score, COUNT(*) AS n FROM scans "
            "WHERE user_id = ? AND created_at >= datetime('now', '-7 days')",
            (user_id,)).fetchone()
        last_week = connection.execute(
            "SELECT AVG(risk_score) AS avg_score, COUNT(*) AS n FROM scans "
            "WHERE user_id = ? AND created_at < datetime('now', '-7 days') "
            "AND created_at >= datetime('now', '-14 days')",
            (user_id,)).fetchone()

        # Emails this week that contained a link the URL model rated High
        risky_link_emails = 0
        for row in connection.execute(
            "SELECT details FROM scans WHERE user_id = ? AND scan_type = 'email' "
            "AND created_at >= datetime('now', '-7 days')", (user_id,)
        ):
            try:
                links = json.loads(row["details"] or "{}").get("links", [])
            except ValueError:
                continue
            if any(link.get("risk_level") == "High" for link in links):
                risky_link_emails += 1

        alerts = []

        if high_day >= 3:
            alerts.append({
                "severity": "High",
                "title": "Several high-risk scans in the last 24 hours",
                "message": str(high_day) + " of your scans in the last 24 hours were rated "
                           "high risk. Be extra careful with messages and links right now.",
            })
        elif high_day >= 1:
            alerts.append({
                "severity": "Medium",
                "title": "A high-risk scan in the last 24 hours",
                "message": "You scanned something rated high risk today. "
                           "Do not click it or reply to it.",
            })

        if risky_link_emails >= 1:
            alerts.append({
                "severity": "High" if risky_link_emails >= 2 else "Medium",
                "title": "Emails containing dangerous links",
                "message": str(risky_link_emails) + " email scan(s) this week contained "
                           "a link that the URL model rated high risk.",
            })

        if (this_week["n"] >= 3 and last_week["n"] >= 3
                and this_week["avg_score"] - last_week["avg_score"] >= 15):
            alerts.append({
                "severity": "Medium",
                "title": "Your average risk score is rising",
                "message": "Your average score this week is " + str(round(this_week["avg_score"]))
                           + ", compared with " + str(round(last_week["avg_score"]))
                           + " the week before. More of what you scan looks risky.",
            })

        if total_all == 0:
            alerts.append({
                "severity": "Info",
                "title": "No scans yet",
                "message": "Scan a URL or an email and alerts will appear here when "
                           "something looks risky.",
            })
        elif total_week == 0:
            alerts.append({
                "severity": "Info",
                "title": "No scans this week",
                "message": "You have not scanned anything in the last 7 days. "
                           "Scan suspicious messages as they arrive.",
            })

        if not alerts:
            alerts.append({
                "severity": "Info",
                "title": "No active alerts",
                "message": "Nothing unusual was found in your recent scans.",
            })

        recent_high = [dict(row) for row in connection.execute(
            "SELECT id, scan_type, content, risk_score, created_at FROM scans "
            "WHERE user_id = ? AND risk_level = 'High' ORDER BY id DESC LIMIT 5",
            (user_id,))]

        return {
            "alerts": alerts,
            "recent_high": recent_high,
            "week": {"total": total_week, "high": high_week},
        }

    finally:
        connection.close()
