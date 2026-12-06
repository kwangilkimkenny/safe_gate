import io
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from safegate import auth
from safegate.api import app

client = TestClient(app)
PASSWORD = "correct-horse-battery"


@pytest.fixture
def clock():
    return {"now": datetime.now(timezone.utc)}


@pytest.fixture
def store(tmp_path, clock):
    """Isolated auth.db per test, with a controllable clock."""
    s = auth.UserStore(tmp_path / "auth.db", now=lambda: clock["now"])
    auth.set_store(s)
    auth.limiter.clear()
    yield s
    auth.set_store(None)
    auth.limiter.clear()


@pytest.fixture
def users(store):
    store.create_user("stu_one", "student", PASSWORD)
    store.create_user("tea_one", "teacher", PASSWORD)
    store.create_user("adm_one", "admin", PASSWORD)
    return store


def login(username, password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def bearer(username):
    r = login(username)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_login_success_and_me(users):
    r = login("tea_one")
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "teacher" and body["username"] == "tea_one"
    assert len(body["token"]) >= 43
    assert datetime.fromisoformat(body["expires_at"]) > datetime.now(timezone.utc)
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body['token']}"})
    assert me.status_code == 200 and me.json()["role"] == "teacher"


def test_login_failure_is_generic(users):
    wrong = login("stu_one", "not-the-password")
    unknown = login("nobody_here", PASSWORD)
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_missing_or_invalid_token_is_401(users):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.post("/api/chat", json={"message": "hi"}).status_code == 401


def test_lockout_after_five_failures(users):
    for _ in range(5):
        assert login("stu_one", "wrong-password-x").status_code == 401
    # Locked: even the correct password is refused for this username.
    assert login("stu_one").status_code == 429
    # Other usernames are not affected.
    assert login("tea_one").status_code == 200


def test_logout_revokes_token(users):
    headers = bearer("stu_one")
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_session_expires_after_eight_hours(users, clock):
    headers = bearer("stu_one")
    clock["now"] += timedelta(hours=8, seconds=1)
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_token_stored_only_as_hash(users, store, tmp_path):
    r = login("stu_one")
    token = r.json()["token"]
    raw = sqlite3.connect(str(tmp_path / "auth.db"))
    rows = raw.execute("SELECT token_hash FROM sessions").fetchall()
    raw.close()
    assert rows and all(token not in row[0] for row in rows)
    assert any(row[0] == auth._token_hash(token) for row in rows)


def test_password_is_hashed_not_plaintext(users, tmp_path):
    raw = sqlite3.connect(str(tmp_path / "auth.db"))
    stored = raw.execute("SELECT password_hash FROM users WHERE username='stu_one'").fetchone()[0]
    raw.close()
    assert PASSWORD not in stored and stored.startswith("scrypt$")


def test_student_access_matrix(users):
    h = bearer("stu_one")
    assert client.get("/api/models", headers=h).status_code == 200
    assert client.post("/api/analyze", json={"text": "hello", "direction": "input"}, headers=h).status_code == 200
    assert client.get("/api/stats", headers=h).status_code == 403
    assert client.get("/api/policy", headers=h).status_code == 403
    assert client.put("/api/policy", json={}, headers=h).status_code == 403
    assert client.get("/api/experiments", headers=h).status_code == 403
    assert client.get("/api/admin/users", headers=h).status_code == 403
    assert client.get("/api/stats", headers=h).json() == {"detail": "forbidden"}


def test_teacher_stats_have_no_text_and_no_recent(users):
    marker = "ZQMARKER7319"
    admin = bearer("adm_one")
    assert client.post("/api/chat", json={"message": f"{marker} 광합성 설명해줘", "model": "mock-safe"},
                       headers=admin).status_code == 200

    # Sanity: the admin view does carry previews, so the teacher check below is meaningful.
    admin_stats = client.get("/api/stats", headers=admin).json()
    assert "recent" in admin_stats and any("preview" in e for e in admin_stats["recent"])
    assert marker in str(admin_stats["recent"])

    teacher = client.get("/api/stats", headers=bearer("tea_one"))
    assert teacher.status_code == 200
    body = teacher.json()
    assert "recent" not in body
    assert "total" in body and "by_action" in body and "timeline" in body
    assert "preview" not in teacher.text and "masked_text" not in teacher.text
    assert marker not in teacher.text


def test_teacher_policy_and_research_access(users):
    h = bearer("tea_one")
    p = client.get("/api/policy", headers=h).json()
    assert client.put("/api/policy", json=p, headers=h).status_code == 200
    assert client.get("/api/experiments", headers=h).status_code == 200
    assert client.get("/api/admin/users", headers=h).status_code == 403


def test_admin_user_management(users):
    h = bearer("adm_one")
    created = client.post("/api/admin/users", json={"username": "New.User_1", "role": "student",
                                                   "password": "another-long-pw"}, headers=h)
    assert created.status_code == 201
    assert client.post("/api/admin/users", json={"username": "new.user_1", "role": "student",
                                                 "password": "another-long-pw"}, headers=h).status_code == 409
    assert client.post("/api/admin/users", json={"username": "bad name", "role": "student",
                                                 "password": "another-long-pw"}, headers=h).status_code == 422
    assert client.post("/api/admin/users", json={"username": "okuser", "role": "root",
                                                 "password": "another-long-pw"}, headers=h).status_code == 422
    assert client.post("/api/admin/users", json={"username": "okuser", "role": "student",
                                                 "password": "short"}, headers=h).status_code == 422

    listing = client.get("/api/admin/users", headers=h).json()
    names = {u["username"]: u for u in listing}
    assert names["new.user_1"]["role"] == "student" and names["new.user_1"]["disabled"] is False
    assert all(set(u) == {"username", "role", "disabled", "created_at"} for u in listing)


def test_admin_resets_password(users):
    old = bearer("stu_one")
    h = bearer("adm_one")
    assert client.post("/api/admin/users/stu_one/password", json={"password": "brand-new-pass1"},
                       headers=h).status_code == 204
    assert client.get("/api/auth/me", headers=old).status_code == 401
    assert login("stu_one", PASSWORD).status_code == 401
    assert login("stu_one", "brand-new-pass1").status_code == 200
    assert client.post("/api/admin/users/ghost_user/password", json={"password": "brand-new-pass1"},
                       headers=h).status_code == 404


def test_disabled_user_cannot_login_and_sessions_are_revoked(users):
    existing = bearer("tea_one")
    h = bearer("adm_one")
    assert client.post("/api/admin/users/tea_one/disabled", json={"disabled": True}, headers=h).status_code == 204
    assert client.get("/api/auth/me", headers=existing).status_code == 401
    assert login("tea_one").status_code == 401

    assert client.post("/api/admin/users/tea_one/disabled", json={"disabled": False}, headers=h).status_code == 204
    assert login("tea_one").status_code == 200
    assert client.get("/api/auth/me", headers=existing).status_code == 401  # old session stays revoked


def test_admin_cannot_disable_self(users):
    h = bearer("adm_one")
    assert client.post("/api/admin/users/adm_one/disabled", json={"disabled": True}, headers=h).status_code == 400


def test_create_account_non_interactive(store):
    auth.create_account(store, "cli_teacher", "teacher", PASSWORD)
    assert store.get_user_row("cli_teacher")["role"] == "teacher"
    with pytest.raises(auth.AuthError):
        auth.create_account(store, "short_pw", "student", "123")
    with pytest.raises(auth.AuthError):
        auth.create_account(store, "x", "student", PASSWORD)  # username too short


def test_cli_create_admin_via_stdin(store, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert auth.main(["create-admin", "--username", "cli_admin", "--password-stdin"]) == 0
    assert store.get_user_row("cli_admin")["role"] == "admin"
    assert store.authenticate("cli_admin", PASSWORD) == ("cli_admin", "admin")
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert auth.main(["create-admin", "--username", "cli_admin", "--password-stdin"]) == 1  # duplicate
    assert "already exists" in capsys.readouterr().err


def test_cli_create_user_rejects_short_password(store, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("tiny\n"))
    assert auth.main(["create-user", "--username", "short_one", "--role", "student", "--password-stdin"]) == 1
    assert store.get_user_row("short_one") is None
