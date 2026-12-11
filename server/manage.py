"""Адміністрування облікових записів з консолі сервера.

  python -m server.manage create-user alice --role user      (пароль запитується без відображення)
  python -m server.manage list
  python -m server.manage set-role alice admin
  python -m server.manage unlock alice
"""
import argparse
import getpass
import os
import sys

from server import security as sec
from server.config import load_settings
from server.db import Database


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user")
    c.add_argument("username")
    c.add_argument("--role", choices=["user", "admin"], default="user")
    c.add_argument("--password-env", help="взяти пароль зі змінної оточення (для автоматизації)")
    sub.add_parser("list")
    r = sub.add_parser("set-role")
    r.add_argument("username")
    r.add_argument("role", choices=["user", "admin"])
    u = sub.add_parser("unlock")
    u.add_argument("username")
    a = ap.parse_args()

    s = load_settings()
    db = Database(s.db_path)
    if a.cmd == "create-user":
        if a.password_env:
            pwd = os.environ[a.password_env]
        else:
            pwd = getpass.getpass("Пароль: ")
            if pwd != getpass.getpass("Повторіть пароль: "):
                sys.exit("Паролі не збігаються")
        err = sec.validate_username(a.username) or sec.validate_password(pwd, a.username)
        if err:
            sys.exit(err)
        if db.get_user(a.username):
            sys.exit("Користувач уже існує")
        db.create_user(a.username, sec.hash_password(pwd, s.bcrypt_rounds), a.role)
        print(f"Створено {a.username} ({a.role})")
    elif a.cmd == "list":
        for row in db.list_users():
            print(row)
    elif a.cmd == "set-role":
        print("OK" if db.set_role(a.username, a.role) else "Не знайдено")
    elif a.cmd == "unlock":
        db.reset_failures(a.username)
        print("OK")


if __name__ == "__main__":
    main()
