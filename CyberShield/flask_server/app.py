"""
CyberShield Wireless Security Platform
Main Flask Application Entrypoint

Run with:
    python app.py

Then open http://localhost:5000 in your browser.
Default admin login: admin / ChangeMe123!  (change immediately)
"""

import os
from flask import Flask, render_template, session, redirect, url_for
from flask_socketio import SocketIO

from database import db, init_db
from routes import api

# ---------------- APP SETUP ----------------
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("CYBERSHIELD_SECRET_KEY", "dev-secret-change-in-production")
_DB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "database")
os.makedirs(_DB_DIR, exist_ok=True)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(_DB_DIR, "cybershield.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

db.init_app(app)
socketio = SocketIO(app, cors_allowed_origins="*")

app.register_blueprint(api)


# ---------------- PAGE ROUTES (frontend) ----------------
def login_required_page(f):
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return wrapper


@app.route("/login")
def login_page():
    if session.get("logged_in"):
        return redirect(url_for("dashboard_page"))
    return render_template("login.html")


@app.route("/")
@app.route("/dashboard")
@login_required_page
def dashboard_page():
    return render_template("dashboard.html", active_page="dashboard")


@app.route("/devices")
@login_required_page
def devices_page():
    return render_template("devices.html", active_page="devices")


@app.route("/attacks")
@login_required_page
def attacks_page():
    return render_template("attacks.html", active_page="attacks")


@app.route("/analytics")
@login_required_page
def analytics_page():
    return render_template("analytics.html", active_page="analytics")


@app.route("/whitelist")
@login_required_page
def whitelist_page():
    return render_template("whitelist.html", active_page="whitelist")


@app.route("/settings")
@login_required_page
def settings_page():
    return render_template("settings.html", active_page="settings")


# ---------------- WEBSOCKET EVENTS ----------------
@socketio.on("connect")
def handle_connect():
    print("[WEBSOCKET] Client connected for real-time updates.")


@socketio.on("disconnect")
def handle_disconnect():
    print("[WEBSOCKET] Client disconnected.")


def broadcast_threat_update(snapshot: dict):
    """Call this after any device/attack write to push live updates to dashboards."""
    socketio.emit("threat_update", snapshot)


# ---------------- ERROR HANDLERS ----------------
@app.errorhandler(404)
def not_found(e):
    return {"error": "Resource not found."}, 404


@app.errorhandler(500)
def server_error(e):
    return {"error": "Internal server error."}, 500


# ---------------- MAIN ----------------
if __name__ == "__main__":
    init_db(app)
    print("=== CyberShield Backend Starting ===")
    print("Dashboard available at: http://localhost:5000")
    socketio.run(app, host="0.0.0.0", port=5000, debug=True, allow_unsafe_werkzeug=True)
