"""
CyberShield Wireless Security Platform
Database initialization (SQLAlchemy instance + seed helpers)
"""

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash

db = SQLAlchemy()


def init_db(app):
    """Initialize the database, create tables, and seed a default admin user."""
    with app.app_context():
        db.create_all()
        _seed_default_admin()


def _seed_default_admin():
    from models import AdminUser

    if AdminUser.query.count() == 0:
        default_admin = AdminUser(
            username="admin",
            password_hash=generate_password_hash("ChangeMe123!"),
        )
        db.session.add(default_admin)
        db.session.commit()
        print("[DB] Default admin user created -> username: admin / password: ChangeMe123!")
        print("[DB] IMPORTANT: Change this password immediately after first login.")
