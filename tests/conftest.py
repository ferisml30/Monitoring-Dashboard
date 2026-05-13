from __future__ import annotations

import json
import os

import pytest


@pytest.fixture
def app(monkeypatch, tmp_path):
    db_file = tmp_path / "test.sqlite"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("ADMIN_USERNAME", "pytest_admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "pytest_pass")
    monkeypatch.setenv("SECRET_KEY", "pytest-secret-key")

    # Fresh import so DATABASE_URL is picked up for this app instance.
    from soc_dashboard import create_app

    application = create_app()
    application.config["TESTING"] = True
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def logged_in_client(app, client):
    rv = client.post(
        "/login",
        data={"username": "pytest_admin", "password": "pytest_pass"},
        follow_redirects=False,
    )
    assert rv.status_code in (302, 200)
    return client


@pytest.fixture
def sample_log_json():
    return {
        "ip_address": "192.168.1.50",
        "event_type": "FAILED_LOGIN",
        "status": "FAILED",
    }


@pytest.fixture
def sample_ok_json():
    return {"ip_address": "10.0.0.1", "event_type": "LOGIN", "status": "SUCCESS"}
