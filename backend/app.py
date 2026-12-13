import csv
import io
import json
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path

from database import (
    change_password,
    delete_all_scans,
    delete_scan,
    get_alerts,
    get_analytics,
    get_profile,
    get_scans,
    get_stats,
    initialize_database,
    register_user,
    save_scan,
    verify_user,
)
from email_scanner import scan_email
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    request,
    send_from_directory,
    session,
)
from scanner import scan_url

app = Flask(__name__)

# Frontend folder location
FRONTEND = Path(__file__).resolve().parent.parent / "frontend"

# Pages that anyone can open without logging in
PUBLIC_PAGES = {"index.html", "login.html"}

# Simple email pattern: text@text.text with no spaces
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def load_secret_key():
    """Get a strong secret key without hard-coding it in the code."""
    # 1. Use the SECRET_KEY environment variable if it exists
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    # 2. Otherwise create a random key once and save it in a local file
    key_file = Path(__file__).parent / ".secret_key"
    if key_file.exists():
        return key_file.read_text().strip()

    new_key = secrets.token_hex(32)
    key_file.write_text(new_key)
    return new_key


# Session security settings
app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True  # JavaScript cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # Blocks most cross-site requests
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)  # Login expires
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # Reject requests bigger than 1 MB

# Initialize database
initialize_database()


def get_json_data():
    """Return the JSON body as a dictionary, or an empty dictionary."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def get_text(data, key):
    """Return a trimmed string, or an empty string if the value is not text."""
    value = data.get(key, "")
    return value.strip() if isinstance(value, str) else ""


# Open homepage
@app.route("/")
def home():
    return send_from_directory(FRONTEND, "index.html")


# Open login page
@app.route("/login")
def login_page():
    return send_from_directory(FRONTEND, "login.html")


# Open other frontend files (CSS, JS, images, and protected pages)
@app.route("/<path:filename>")
def frontend_files(filename):
    is_html = filename.endswith(".html")

    # Protected pages need a login
    if is_html and filename not in PUBLIC_PAGES and "user_id" not in session:
        return redirect("/login")

    response = send_from_directory(FRONTEND, filename)

    # Stop the browser from showing a protected page after logout
    if is_html and filename not in PUBLIC_PAGES:
        response.headers["Cache-Control"] = "no-store"

    return response


# Register account
@app.route("/api/register", methods=["POST"])
def register():
    data = get_json_data()

    full_name = get_text(data, "full_name")
    email = get_text(data, "email").lower()
    password = data.get("password", "")
    if not isinstance(password, str):
        password = ""

    if not full_name or not email or not password:
        return jsonify({"message": "Please fill in all fields."}), 400

    if len(full_name) > 100:
        return jsonify({"message": "Name is too long (maximum 100 characters)."}), 400

    if len(email) > 254 or not EMAIL_PATTERN.match(email):
        return jsonify({"message": "Enter a valid email address."}), 400

    if len(password) < 8:
        return jsonify({"message": "Password must be at least 8 characters."}), 400

    if len(password) > 128:
        return jsonify({"message": "Password is too long (maximum 128 characters)."}), 400

    if not register_user(full_name, email, password):
        return jsonify({"message": "This email is already registered."}), 409

    return jsonify({"message": "Registration successful!"}), 201


# Login account
@app.route("/api/login", methods=["POST"])
def login():
    data = get_json_data()

    email = get_text(data, "email").lower()
    password = data.get("password", "")
    if not isinstance(password, str):
        password = ""

    if not email or not password:
        return jsonify({"message": "Enter your email and password."}), 400

    user = verify_user(email, password)

    if not user:
        return jsonify({"message": "Invalid email or password."}), 401

    session.clear()
    session.permanent = True  # Uses the 8 hour limit set above
    session["user_id"] = user["id"]
    session["full_name"] = user["full_name"]
    session["email"] = user["email"]

    return jsonify({
        "message": "Login successful!",
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"]
        }
    })


# Check logged-in user
@app.route("/api/me")
def current_user():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    return jsonify({
        "message": "You are logged in.",
        "user": {
            "id": session["user_id"],
            "full_name": session.get("full_name", ""),
            "email": session.get("email", "")
        }
    })


# Logout
@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out successfully."})


# Scan a URL (the user must be logged in)
@app.route("/api/scan-url", methods=["POST"])
def scan_url_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    data = get_json_data()
    url = get_text(data, "url")

    try:
        result = scan_url(url)
    except ValueError as error:
        return jsonify({"message": str(error)}), 400
    except (FileNotFoundError, RuntimeError):
        return jsonify({"message": "The URL model is not ready. Train it first."}), 503

    save_scan(
        session["user_id"], "url", url,
        result["risk_score"], result["risk_level"], json.dumps(result)
    )
    return jsonify(result)


# List the logged-in user's scan history
@app.route("/api/history")
def history_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    return jsonify({"scans": get_scans(session["user_id"])})


# Delete one scan
@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def delete_history_api(scan_id):
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    if not delete_scan(session["user_id"], scan_id):
        return jsonify({"message": "Scan not found."}), 404

    return jsonify({"message": "Scan deleted."})


# Numbers for the dashboard
@app.route("/api/stats")
def stats_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    return jsonify(get_stats(session["user_id"]))


# Scan an email (the user must be logged in)
@app.route("/api/scan-email", methods=["POST"])
def scan_email_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    data = get_json_data()
    text = data.get("text", "")
    if not isinstance(text, str):
        text = ""

    try:
        result = scan_email(text)
    except ValueError as error:
        return jsonify({"message": str(error)}), 400
    except (FileNotFoundError, RuntimeError):
        return jsonify({"message": "The email model is not ready. Train it first."}), 503

    # Only a short preview of the email is stored, not the full text
    save_scan(
        session["user_id"], "email", result["preview"],
        result["risk_score"], result["risk_level"], json.dumps(result)
    )
    return jsonify(result)


# Numbers for the analytics charts
@app.route("/api/analytics")
def analytics_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    return jsonify(get_analytics(session["user_id"]))


def csv_safe(value):
    """Stop spreadsheet programs from running text as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# Download the user's scans as a CSV report
@app.route("/api/report.csv")
def report_csv():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Type", "Scanned content", "Risk score", "Risk level", "Date (UTC)"])
    for scan in get_scans(session["user_id"], limit=1000):
        writer.writerow([
            scan["id"], scan["scan_type"], csv_safe(scan["content"]),
            scan["risk_score"], scan["risk_level"], scan["created_at"],
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_report.csv"},
    )


# Account details for the Profile page
@app.route("/api/profile")
def profile_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    profile = get_profile(session["user_id"])
    if not profile:
        return jsonify({"message": "Account not found."}), 404

    return jsonify(profile)


# Change the password (the current password must be correct)
@app.route("/api/change-password", methods=["POST"])
def change_password_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    data = get_json_data()
    current = data.get("current_password", "")
    new = data.get("new_password", "")
    if not isinstance(current, str) or not isinstance(new, str):
        return jsonify({"message": "Invalid input."}), 400

    if not current or not new:
        return jsonify({"message": "Please fill in all fields."}), 400
    if len(new) < 8:
        return jsonify({"message": "New password must be at least 8 characters."}), 400
    if len(new) > 128:
        return jsonify({"message": "New password is too long (maximum 128 characters)."}), 400
    if new == current:
        return jsonify({"message": "The new password must be different."}), 400

    if not change_password(session["user_id"], current, new):
        return jsonify({"message": "The current password is incorrect."}), 400

    return jsonify({"message": "Password changed successfully."})


# Delete every scan of the logged-in user
@app.route("/api/clear-history", methods=["POST"])
def clear_history_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    deleted = delete_all_scans(session["user_id"])
    return jsonify({"message": "Deleted " + str(deleted) + " scans.", "deleted": deleted})


# Alerts for the Threat Alerts page
@app.route("/api/alerts")
def alerts_api():
    if "user_id" not in session:
        return jsonify({"message": "Please log in."}), 401

    return jsonify(get_alerts(session["user_id"]))


if __name__ == "__main__":
    # debug=True is for local learning only. Never use it on a public server.
    app.run(host="127.0.0.1", port=5000, debug=True)
