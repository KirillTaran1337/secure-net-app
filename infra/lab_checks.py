"""Матриця перевірок автентифікації та контролю доступу проти працюючого сервера.

Перевіряє, чи не можна обійти контроль доступу: без токена, з простроченим, підробленим,
alg=none, чужим підписом, refresh замість access, після logout, повторне використання refresh, RBAC.

  python infra/lab_checks.py --server https://10.10.0.10:8443 --ca server/certs/ca.crt \
         --user alice --password '...' --key-file server/data/jwt.key
(--key-file потрібен лише для генерації простроченого токена; у реальній атаці ключ недоступний)
"""
import argparse
import base64
import json
import time
from pathlib import Path

import jwt
import requests


def b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--key-file")
    a = ap.parse_args()
    s = requests.Session()
    s.trust_env = False  # стенд у локальній мережі: без проксі й сторонніх CA-бандлів зі змінних оточення
    s.verify = a.ca
    U = a.server.rstrip("/")

    def get(path, tok=None):
        return s.get(U + path, headers={"Authorization": f"Bearer {tok}"} if tok else {}, timeout=10)

    d = s.post(U + "/auth/login", json={"username": a.user, "password": a.password}, timeout=10).json()
    access, refresh = d["access_token"], d["refresh_token"]
    claims = jwt.decode(access, options={"verify_signature": False})
    now = int(time.time())
    hdr, pl, sig = access.split(".")
    forged_role = f"{hdr}.{b64({**claims, 'role': 'admin', 'amr': ['pwd', 'otp']})}.{sig}"
    alg_none = jwt.encode({**claims, "sub": "admin", "role": "admin", "amr": ["pwd", "otp"]}, None, algorithm="none")
    foreign = jwt.encode({**claims, "sub": "admin", "role": "admin"}, "attacker-guess-" + "x" * 32, algorithm="HS256")
    rows = []

    def check(name, resp, expected):
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except ValueError:
            pass
        ok = resp.status_code == expected
        rows.append((name, expected, resp.status_code, detail, "PASS" if ok else "FAIL"))

    check("Валідний access-токен -> /auth/me", get("/auth/me", access), 200)
    check("Без токена -> /auth/me", get("/auth/me"), 401)
    check("Сміття замість токена", get("/auth/me", "abc.def.ghi"), 401)
    check("Змінено role=admin у payload (підпис старий)", get("/admin/users", forged_role), 401)
    check("alg=none, sub=admin", get("/admin/users", alg_none), 401)
    check("Підпис іншим ключем (sub=admin)", get("/admin/users", foreign), 401)
    check("Refresh-токен замість access", get("/auth/me", refresh), 401)
    if a.key_file:
        key = Path(a.key_file).read_text().strip()
        expired = jwt.encode({**claims, "iat": now - 1000, "nbf": now - 1000, "exp": now - 100}, key, algorithm="HS256")
        check("Прострочений токен (exp у минулому)", get("/auth/me", expired), 401)
    check("Роль user -> /admin/users (RBAC)", get("/admin/users", access), 403)
    check("Роль user -> /admin/logs (RBAC)", get("/admin/logs", access), 403)
    r1 = s.post(U + "/auth/refresh", json={"refresh_token": refresh}, timeout=10)
    check("Оновлення пари токенів (refresh)", r1, 200)
    check("Повторне використання старого refresh (reuse)", s.post(U + "/auth/refresh", json={"refresh_token": refresh}), 401)
    check("Новий refresh після reuse (сесію відкликано)",
          s.post(U + "/auth/refresh", json={"refresh_token": r1.json()["refresh_token"]}), 401)
    d2 = s.post(U + "/auth/login", json={"username": a.user, "password": a.password}, timeout=10).json()
    s.post(U + "/auth/logout", json={"refresh_token": d2["refresh_token"]},
           headers={"Authorization": f"Bearer {d2['access_token']}"})
    check("Access-токен після logout", get("/auth/me", d2["access_token"]), 401)

    w = max(len(r[0]) for r in rows)
    print(f"{'Сценарій':<{w}}  Очік.  Факт  detail                 Результат")
    for name, exp, got, det, res in rows:
        print(f"{name:<{w}}  {exp:<5}  {got:<4}  {det:<22} {res}")
    print(f"\nУсього: {len(rows)}, PASS: {sum(r[4] == 'PASS' for r in rows)}")


if __name__ == "__main__":
    main()
