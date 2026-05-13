from __future__ import annotations

from flask import Blueprint, render_template
from flask_login import login_required

from .models import SecurityLog

bp = Blueprint("views", __name__)


@bp.route("/")
@login_required
def dashboard():
    logs = SecurityLog.query.order_by(SecurityLog.id.desc()).limit(100).all()
    return render_template("dashboard.html", logs=logs)

