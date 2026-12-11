"""CLI-клієнт Secure Net App.

Приклади (сервер 10.10.0.10):
  python client/client.py --server https://10.10.0.10:8443 --ca server/certs/ca.crt login --user alice
  python client/client.py ... me | echo --msg hi | refresh | logout
  python client/client.py ... mfa-setup --qr alice_qr.png   ->   mfa-confirm --otp 123456
  python client/client.py --plain http://10.10.0.10:8080 echo-plain --msg hi
  python client/client.py ... tls-info
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlparse

import requests

STATE = Path(os.environ.get("CLIENT_STATE", Path.home() / ".secure-net-client" / "session.json"))
DETAILS = {
    "invalid_credentials": "невірний логін або пароль",
    "mfa_required": "потрібен одноразовий код (MFA)",
    "invalid_otp": "невірний або повторно використаний OTP",
    "too_many_attempts": "забагато спроб, зачекайте",
    "account_locked": "обліковий запис тимчасово заблоковано",
    "token_expired": "строк дії токена минув",
    "token_revoked": "токен відкликано (вихід із системи)",
    "forbidden": "недостатньо прав",
    "mfa_required_for_admin": "для адміністрування потрібен вхід з MFA",
}


class Api:
    def __init__(self, base: str, ca: str | None, insecure: bool = False):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        # перевірка сертифіката сервера власним CA; insecure лише для демонстрації ризику.
        # verify передається в кожен запит явно: інакше змінна REQUESTS_CA_BUNDLE перекриває session.verify
        self.verify = False if insecure else (ca or True)

    def call(self, method: str, path: str, token: str | None = None, **kw) -> requests.Response:
        headers = kw.pop("headers", {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.s.request(method, self.base + path, headers=headers, timeout=15, verify=self.verify, **kw)


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(d: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(d, indent=2))
    os.chmod(STATE, 0o600)


def show(r: requests.Response) -> None:
    try:
        body = r.json()
    except ValueError:
        body = r.text
    hint = DETAILS.get(body.get("detail")) if isinstance(body, dict) else None
    print(r.status_code, json.dumps(body, ensure_ascii=False, indent=2) + (f"\n  -> {hint}" if hint else ""))


def do_login(api: Api, user: str, password: str | None, otp: str | None) -> None:
    password = password or getpass.getpass("Пароль: ")
    r = api.call("POST", "/auth/login", json={"username": user, "password": password, "otp": otp})
    if r.status_code == 401 and r.json().get("detail") == "mfa_required":
        print("Для облікового запису ввімкнено MFA.")
        otp = input("Введіть код з автентифікатора (або код відновлення): ").strip()
        r = api.call("POST", "/auth/login", json={"username": user, "password": password, "otp": otp})
    if r.ok:
        data = r.json()
        save_state({"user": user, **data})
        print(f"OK: вхід виконано ({'пароль + OTP' if data['mfa'] else 'лише пароль'}), "
              f"access_token діє {data['expires_in']} с")
    else:
        show(r)


def tls_info(base: str, ca: str | None) -> None:
    u = urlparse(base)
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    try:
        with socket.create_connection((u.hostname, u.port or 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=u.hostname) as s:
                cert = s.getpeercert()
                info = {
                    "verified": True, "version": s.version(), "cipher": s.cipher()[0],
                    "subject": dict(x[0] for x in cert["subject"]).get("commonName"),
                    "issuer": dict(x[0] for x in cert["issuer"]).get("commonName"),
                    "san": [f"{t}:{v}" for t, v in cert.get("subjectAltName", ())],
                    "valid_until": cert["notAfter"],
                }
                for k, v in info.items():
                    print(f"  {k:<12} {v}")
    except ssl.SSLCertVerificationError as e:
        print(f"verified: False -> {e.verify_message}")
        sys.exit(2)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=os.environ.get("SERVER", "https://127.0.0.1:8443"))
    ap.add_argument("--plain", default=os.environ.get("PLAIN_SERVER", "http://127.0.0.1:8080"))
    ap.add_argument("--ca", default=os.environ.get("CA_FILE"))
    ap.add_argument("--insecure", action="store_true", help="НЕ перевіряти сертифікат (лише для тесту!)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("echo-plain").add_argument("--msg", required=True)
    sub.add_parser("tls-info")
    p = sub.add_parser("register")
    p.add_argument("--user", required=True)
    p.add_argument("--password")
    p = sub.add_parser("login")
    p.add_argument("--user", required=True)
    p.add_argument("--password")
    p.add_argument("--otp")
    sub.add_parser("me")
    sub.add_parser("echo").add_argument("--msg", required=True)
    sub.add_parser("refresh")
    sub.add_parser("logout")
    sub.add_parser("mfa-setup").add_argument("--qr", help="зберегти QR-код у PNG")
    sub.add_parser("mfa-confirm").add_argument("--otp", required=True)
    p = sub.add_parser("mfa-disable")
    p.add_argument("--otp", required=True)
    p.add_argument("--password")
    sub.add_parser("admin-users")
    p = sub.add_parser("admin-logs")
    for f in ("event", "level", "user", "ip", "since", "until"):
        p.add_argument(f"--{f}")
    p.add_argument("--suspicious", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()

    if a.cmd == "echo-plain":
        show(requests.post(a.plain.rstrip("/") + "/echo", json={"msg": a.msg}, timeout=10))
        return
    if a.cmd == "tls-info":
        tls_info(a.server, a.ca)
        return

    api = Api(a.server, a.ca, a.insecure)
    st = load_state()
    tok = st.get("access_token")
    if a.cmd == "register":
        show(api.call("POST", "/auth/register",
                      json={"username": a.user, "password": a.password or getpass.getpass("Новий пароль: ")}))
    elif a.cmd == "login":
        do_login(api, a.user, a.password, a.otp)
    elif a.cmd == "me":
        show(api.call("GET", "/auth/me", tok))
    elif a.cmd == "echo":
        show(api.call("POST", "/api/echo", tok, json={"msg": a.msg}))
    elif a.cmd == "refresh":
        r = api.call("POST", "/auth/refresh", json={"refresh_token": st.get("refresh_token", "")})
        if r.ok:
            save_state({**st, **r.json()})
            print("OK: токени оновлено (refresh-токен ротовано)")
        else:
            show(r)
    elif a.cmd == "logout":
        show(api.call("POST", "/auth/logout", tok, json={"refresh_token": st.get("refresh_token")}))
        STATE.unlink(missing_ok=True)
    elif a.cmd == "mfa-setup":
        r = api.call("POST", "/auth/mfa/setup", tok)
        if r.ok:
            d = r.json()
            print("Секрет TOTP:", d["secret"])
            print("URI для автентифікатора:", d["otpauth_uri"])
            if a.qr and d.get("qr_png_base64"):
                Path(a.qr).write_bytes(base64.b64decode(d["qr_png_base64"]))
                print("QR-код збережено:", a.qr)
            print("Далі: mfa-confirm --otp <код із застосунку>")
        else:
            show(r)
    elif a.cmd == "mfa-confirm":
        show(api.call("POST", "/auth/mfa/confirm", tok, json={"otp": a.otp}))
    elif a.cmd == "mfa-disable":
        show(api.call("POST", "/auth/mfa/disable", tok,
                      json={"otp": a.otp, "password": a.password or getpass.getpass("Пароль: ")}))
    elif a.cmd == "admin-users":
        show(api.call("GET", "/admin/users", tok))
    elif a.cmd == "admin-logs":
        params = {k: getattr(a, k) for k in ("event", "level", "user", "ip", "since", "until") if getattr(a, k)}
        if a.suspicious:
            params["suspicious"] = "true"
        params["limit"] = a.limit
        show(api.call("GET", "/admin/logs", tok, params=params))


if __name__ == "__main__":
    main()
