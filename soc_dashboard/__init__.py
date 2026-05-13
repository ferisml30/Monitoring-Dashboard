from __future__ import annotations

import os

from flask import Flask

from .config import apply_config
from .extensions import db, login_manager
from .models import User
from .routes import register_routes

# Templates/static live at project root, not inside this package.
_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.abspath(os.path.join(_PKG_DIR, ".."))


def create_app() -> Flask:
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder=os.path.join(_PROJECT_ROOT, "templates"),
        static_folder=os.path.join(_PROJECT_ROOT, "static"),
    )

    # Ensure instance/ exists (SQLite default lives here)
    os.makedirs(app.instance_path, exist_ok=True)

    apply_config(app)
    db.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    login_manager.init_app(app)

    register_routes(app)

    with app.app_context():
        # Create tables, apply lightweight migrations, ensure default admin
        from .db_bootstrap import ensure_admin_user, ensure_schema

        db.create_all()
        ensure_schema()
        ensure_admin_user()

    return app

