"""Керування обліковими записами.

    python -m server.manage_users add alice --role user     # пароль через getpass (двічі)
    python -m server.manage_users passwd alice
    python -m server.manage_users mfa-reset alice
    python -m server.manage_users list
"""
import argparse, getpass, re, sys

from . import auth
from .store import Users


def ask():
    p1 = getpass.getpass("Пароль: ")
    err = auth.password_policy(p1)
    if err:
        sys.exit(f"Відхилено: {err}")
    if getpass.getpass("Повторіть пароль: ") != p1:
        sys.exit("Паролі не збігаються")
    return p1


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("add"); a.add_argument("user"); a.add_argument("--role", choices=["user", "admin"], default="user")
    sp.add_parser("passwd").add_argument("user")
    sp.add_parser("mfa-reset").add_argument("user")
    sp.add_parser("del").add_argument("user")
    sp.add_parser("list")
    a = ap.parse_args()
    u = Users()
    if a.cmd == "add":
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{2,31}", a.user):
            sys.exit("Логін: 3–32 символи, латинські малі літери, цифри, _ . -")
        if u.get(a.user):
            sys.exit("Користувач уже існує")
        u.put(a.user, {"pwd": auth.hash_password(ask()), "role": a.role, "mfa": None})
    elif a.cmd == "passwd":
        rec = u.get(a.user) or sys.exit("Немає такого користувача")
        rec["pwd"] = auth.hash_password(ask())
        u.put(a.user, rec)
    elif a.cmd == "mfa-reset":
        rec = u.get(a.user) or sys.exit("Немає такого користувача")
        rec["mfa"] = None
        u.put(a.user, rec)
    elif a.cmd == "del":
        from .store import save
        u.data.pop(a.user, None)
        save("users.json", u.data)
    for name, r in u.all().items():
        m = (r.get("mfa") or {}).get("enabled")
        print(f"  {name:<8} role={r['role']:<6} mfa={'on ' if m else 'off'} {r['pwd'][:29]}…")


if __name__ == "__main__":
    main()
