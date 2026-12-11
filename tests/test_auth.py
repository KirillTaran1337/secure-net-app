"""Автентифікація, паролі, ролі, JWT та сесії."""
import base64
import json
import time
from dataclasses import replace

import jwt

from conftest import auth, login
from server import security as sec


def test_password_policy():
    assert sec.validate_password("short1A!") is not None
    assert sec.validate_password("alllowercaseletters") is not None
    assert sec.validate_password("Alice#Pass2025", "alice") is not None  # містить логін
    assert sec.validate_password("Str0ng#Passw0rd") is None
    assert sec.validate_password("Aa1!" + "x" * 80) is not None  # > 72 байт


def test_password_stored_as_bcrypt(client):
    user = client.app.state.db.get_user("alice")
    assert user["pwd_hash"].startswith("$2b$") and "Alice#Pass2025" not in user["pwd_hash"]


def test_register_validation_and_login(client):
    r = client.post("/auth/register", json={"username": "bob", "password": "weak"})
    assert r.status_code == 422
    r = client.post("/auth/register", json={"username": "bob", "password": "Str0ng#Passw0rd"})
    assert r.status_code == 201 and r.json()["role"] == "user"
    assert client.post("/auth/register", json={"username": "bob", "password": "Str0ng#Passw0rd"}).status_code == 409
    assert login(client, "bob", password="Str0ng#Passw0rd").status_code == 200


def test_bad_credentials_same_response(client):
    r1 = login(client, "alice", password="wrong-password")
    r2 = login(client, "nobody", password="wrong-password")
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json() == {"detail": "invalid_credentials"}


def test_token_required(client):
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_valid_token(client):
    tok = login(client, "alice").json()["access_token"]
    r = client.get("/auth/me", headers=auth(tok))
    assert r.status_code == 200 and r.json()["username"] == "alice" and r.json()["role"] == "user"


def test_expired_token(client):
    s = replace(client.app.state.settings, access_ttl=-1)
    tok, _ = sec.create_access_token(s, "alice", "user", ["pwd"])
    r = client.get("/auth/me", headers=auth(tok))
    assert r.status_code == 401 and r.json()["detail"] == "token_expired"


def test_tampered_payload_rejected(client):
    tok = login(client, "alice").json()["access_token"]
    h, p, sig = tok.split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=="))
    payload["role"] = "admin"
    p2 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    r = client.get("/auth/me", headers=auth(f"{h}.{p2}.{sig}"))
    assert r.status_code == 401 and r.json()["detail"] == "bad_signature"


def test_alg_none_rejected(client):
    s = client.app.state.settings
    now = int(time.time())
    forged = jwt.encode({"sub": "admin", "role": "admin", "type": "access", "jti": "x", "iat": now, "exp": now + 60,
                         "iss": s.issuer, "aud": s.audience, "amr": ["pwd", "otp"]}, key=None, algorithm="none")
    r = client.get("/admin/users", headers=auth(forged))
    assert r.status_code == 401 and r.json()["detail"].startswith("bad_alg")


def test_foreign_secret_rejected(client):
    s = replace(client.app.state.settings, jwt_secret="another-secret-" + "x" * 32)
    tok, _ = sec.create_access_token(s, "admin", "admin", ["pwd", "otp"])
    assert client.get("/admin/users", headers=auth(tok)).status_code == 401


def test_wrong_audience_rejected(client):
    s = replace(client.app.state.settings, audience="other-service")
    tok, _ = sec.create_access_token(s, "alice", "user", ["pwd"])
    assert client.get("/auth/me", headers=auth(tok)).status_code == 401


def test_refresh_token_not_accepted_as_access(client):
    ref = login(client, "alice").json()["refresh_token"]
    r = client.get("/auth/me", headers=auth(ref))
    assert r.status_code == 401 and r.json()["detail"] == "wrong_token_type"


def test_rbac_user_cannot_access_admin(client):
    tok = login(client, "alice").json()["access_token"]
    assert client.get("/admin/users", headers=auth(tok)).status_code == 403
    assert client.patch("/admin/users/alice/role", json={"role": "admin"}, headers=auth(tok)).status_code == 403


def test_admin_without_mfa_is_denied(client):
    tok = login(client, "admin").json()["access_token"]
    r = client.get("/admin/users", headers=auth(tok))
    assert r.status_code == 403 and r.json()["detail"] == "mfa_required_for_admin"


def test_admin_allowed_when_mfa_not_required(make_client):
    c = make_client(require_mfa_for_admin=False)
    tok = login(c, "admin").json()["access_token"]
    assert c.get("/admin/users", headers=auth(tok)).status_code == 200


def test_logout_revokes_access_token(client):
    d = login(client, "alice").json()
    assert client.post("/auth/logout", json={"refresh_token": d["refresh_token"]},
                       headers=auth(d["access_token"])).status_code == 200
    r = client.get("/auth/me", headers=auth(d["access_token"]))
    assert r.status_code == 401 and r.json()["detail"] == "token_revoked"
    assert client.post("/auth/refresh", json={"refresh_token": d["refresh_token"]}).status_code == 401


def test_refresh_rotation_and_reuse_detection(client):
    d = login(client, "alice").json()
    r1 = client.post("/auth/refresh", json={"refresh_token": d["refresh_token"]})
    assert r1.status_code == 200
    new = r1.json()
    assert new["refresh_token"] != d["refresh_token"]
    # повторне використання старого refresh-токена -> відкликання всієї сесії
    r2 = client.post("/auth/refresh", json={"refresh_token": d["refresh_token"]})
    assert r2.status_code == 401 and r2.json()["detail"] == "refresh_reused"
    assert client.post("/auth/refresh", json={"refresh_token": new["refresh_token"]}).status_code == 401


def test_role_change_applies_immediately(make_client):
    c = make_client(require_mfa_for_admin=False)
    alice = login(c, "alice").json()["access_token"]
    adm = login(c, "admin").json()["access_token"]
    assert c.patch("/admin/users/alice/role", json={"role": "admin"}, headers=auth(adm)).status_code == 200
    assert c.get("/admin/users", headers=auth(alice)).status_code == 200
