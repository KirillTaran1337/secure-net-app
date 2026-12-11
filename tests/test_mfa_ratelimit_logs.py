"""MFA (TOTP), захист від перебору/флуду, журнали подій."""
import time
from datetime import datetime, timedelta, timezone

import pyotp

from conftest import auth, login
from server.logquery import filter_events, iter_events, parse_time, summarize


def _enable_mfa(c, user):
    tok = login(c, user).json()["access_token"]
    setup = c.post("/auth/mfa/setup", headers=auth(tok)).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/") and setup["qr_png_base64"]
    totp = pyotp.TOTP(setup["secret"])
    assert c.post("/auth/mfa/confirm", json={"otp": "000000"}, headers=auth(tok)).status_code == 400
    r = c.post("/auth/mfa/confirm", json={"otp": totp.now()}, headers=auth(tok))
    assert r.status_code == 200
    return totp, r.json()["recovery_codes"]


def test_mfa_full_flow(client):
    totp, codes = _enable_mfa(client, "alice")
    assert len(codes) == 8
    # пароль без OTP -> mfa_required
    r = login(client, "alice")
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    assert login(client, "alice", otp="123456").json()["detail"] == "invalid_otp"
    # код наступного кроку (поточний уже використано при підтвердженні)
    code = totp.at(time.time() + 30)
    r = login(client, "alice", otp=code)
    assert r.status_code == 200 and r.json()["mfa"] is True
    me = client.get("/auth/me", headers=auth(r.json()["access_token"])).json()
    assert me["amr"] == ["pwd", "otp"] and me["mfa_enabled"]
    # повторне використання того самого коду (replay) відхиляється
    assert login(client, "alice", otp=code).json()["detail"] == "invalid_otp"


def test_recovery_code_single_use(client):
    _, codes = _enable_mfa(client, "alice")
    assert login(client, "alice", otp=codes[0]).status_code == 200
    assert login(client, "alice", otp=codes[0]).status_code == 401


def test_admin_with_mfa_gets_access(client):
    totp, _ = _enable_mfa(client, "admin")
    tok = login(client, "admin", otp=totp.at(time.time() + 30)).json()["access_token"]
    assert client.get("/admin/users", headers=auth(tok)).status_code == 200


def test_login_rate_limit(client):
    codes = [login(client, "alice", password="wrong").status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]
    # навіть правильний пароль блокується до закінчення вікна
    assert login(client, "alice").status_code == 429


def test_account_lockout(make_client):
    c = make_client(login_max_attempts=100, ip_login_max=100, lockout_threshold=3)
    assert [login(c, "alice", password="wrong").status_code for _ in range(3)] == [401, 401, 401]
    r = login(c, "alice")  # правильний пароль, але обліковий запис заблоковано
    assert r.status_code == 423 and int(r.headers["Retry-After"]) > 0


def test_ip_token_bucket(make_client):
    c = make_client(ip_rps=1, ip_burst=5)
    codes = [c.get("/health").status_code for _ in range(10)]
    assert codes.count(200) == 5 and codes.count(429) == 5


def test_rate_limit_can_be_disabled(make_client):
    c = make_client(rate_limit_enabled=False, lockout_threshold=0)
    assert all(login(c, "alice", password="wrong").status_code == 401 for _ in range(15))


def test_security_headers(client):
    h = client.get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert "default-src 'none'" in h["content-security-policy"] and "x-request-id" in h


def test_logs_written_and_filterable(client):
    login(client, "alice", password="wrong")
    login(client, "alice")
    client.get("/admin/users", headers=auth("bad.token.value"))
    path = client.app.state.settings.log_path
    ev = list(iter_events(path))
    assert any(e["event"] == "auth.login.fail" and e["user"] == "alice" for e in ev)
    assert any(e["event"] == "auth.login.ok" for e in ev)
    assert all("ts" in e and "level" in e and "request_id" in e for e in ev)
    fails = list(filter_events(ev, event="auth.login.fail", user="alice"))
    assert len(fails) == 1
    assert len(list(filter_events(ev, event="auth"))) >= 2
    assert list(filter_events(ev, suspicious=True))
    future = datetime.now(timezone.utc) + timedelta(hours=1)
    assert list(filter_events(ev, since=future)) == []
    assert summarize(ev)["by_event"]["http.request"] >= 3


def test_parse_relative_time():
    t = parse_time("15m")
    assert timedelta(minutes=14) < datetime.now(timezone.utc) - t < timedelta(minutes=16)
