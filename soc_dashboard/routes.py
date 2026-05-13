from __future__ import annotations

from flask import Flask

from .api import bp as api_bp
from .auth import bp as auth_bp
from .exporting import bp as exporting_bp
from .streaming import bp as streaming_bp
from .views import bp as views_bp


def register_routes(app: Flask) -> None:
    # Keep endpoint names compatible with the original single-file app:
    # - login/logout: endpoints named "login"/"logout"
    # - dashboard: endpoint named "dashboard"
    #
    # We register view_blueprint without a url_prefix and then add explicit rules
    # for stable endpoint names.
    app.register_blueprint(views_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(streaming_bp)
    app.register_blueprint(exporting_bp)

