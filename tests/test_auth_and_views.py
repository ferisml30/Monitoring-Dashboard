from __future__ import annotations


def test_root_redirects_to_login_when_anonymous(client):
    rv = client.get("/", follow_redirects=False)
    assert rv.status_code == 302
    assert "/login" in (rv.location or "")


def test_login_success_redirects_to_dashboard(client):
    rv = client.post(
        "/login",
        data={"username": "pytest_admin", "password": "pytest_pass"},
        follow_redirects=False,
    )
    assert rv.status_code == 302
    assert rv.location.endswith("/") or rv.location.rstrip("/").endswith("")


def test_dashboard_ok_when_logged_in(logged_in_client):
    rv = logged_in_client.get("/")
    assert rv.status_code == 200
    assert b"Monitoring" in rv.data or b"SOC" in rv.data


def test_logout_requires_post(logged_in_client):
    rv = logged_in_client.get("/logout", follow_redirects=False)
    assert rv.status_code == 405


def test_logout_post_redirects_to_login(logged_in_client):
    rv = logged_in_client.post("/logout", follow_redirects=False)
    assert rv.status_code == 302
    assert "/login" in (rv.location or "")
