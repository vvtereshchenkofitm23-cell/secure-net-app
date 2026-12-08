"""Функціональні тести безпеки (запускаються в CI при кожній зміні серверної частини)."""
import base64, hashlib, hmac, json, os, time

import pyotp
import pytest
from fastapi.testclient import TestClient

from server import auth, config, mfa
from server.app import app, bucket, guard, users

PW = {"alice": "Alice-Test-2026", "admin": "Admin-Test-2026"}


@pytest.fixture(scope="module", autouse=True)
def accounts():
    for u, role in (("alice", "user"), ("admin", "admin")):
        users.put(u, {"pwd": auth.hash_password(PW[u]), "role": role, "mfa": None})


@pytest.fixture
def c():
    return TestClient(app, base_url="https://testserver")


def login(c, u, pw=None, otp=None):
    body = {"username": u, "password": pw or PW[u]}
    if otp:
        body["otp"] = otp
    return c.post("/auth/login", json=body)


def H(t):
    return {"Authorization": f"Bearer {t}"}


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_passwords_are_bcrypt():
    raw = open(os.path.join(config.DATA_DIR, "users.json"), encoding="utf-8").read()
    assert "$2b$04$" in raw and PW["alice"] not in raw


def test_plain_http_only_public(c):
    p = TestClient(app, base_url="http://testserver")
    assert p.post("/echo", json={"msg": "hi"}).json()["scheme"] == "http"
    assert p.post("/auth/login", json={"username": "alice", "password": "x"}).status_code == 403


def test_login_and_me(c):
    r = login(c, "alice")
    assert r.status_code == 200 and r.json()["amr"] == ["pwd"]
    me = c.get("/me", headers=H(r.json()["access_token"])).json()
    assert me["user"] == "alice" and me["role"] == "user"
    assert r.headers["strict-transport-security"].startswith("max-age")


def test_bad_credentials_same_message(c):
    a, b = login(c, "alice", "wrong-password1"), login(c, "nobody", "wrong-password1")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()
    guard.success(["ip:testclient", "user:alice", "user:nobody"])


def test_input_validation(c):
    assert c.post("/auth/login", json={"username": "a b;", "password": "x"}).status_code == 422
    assert c.post("/auth/login", json={"username": "alice", "password": "x" * 100}).status_code == 422


def test_access_control_and_forged_tokens(c):
    tok = login(c, "alice").json()["access_token"]
    assert c.get("/admin/users", headers=H(tok)).status_code == 403
    assert c.get("/admin/users").status_code == 401
    h, p, s = tok.split(".")
    pl = json.loads(base64.urlsafe_b64decode(p + "=="))
    evil = dict(pl, role="admin")
    assert c.get("/me", headers=H(f"{h}.{b64(evil)}.{s}")).status_code == 401                 # змінено payload
    assert c.get("/me", headers=H(f"{b64({'alg': 'none'})}.{b64(evil)}.")).status_code == 401  # alg=none
    hh = b64({"alg": "HS256", "typ": "JWT"})
    sig = base64.urlsafe_b64encode(hmac.new(auth.PUB_PEM, f"{hh}.{b64(evil)}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert c.get("/admin/users", headers=H(f"{hh}.{b64(evil)}.{sig}")).status_code == 401     # alg confusion
    adm = login(c, "admin").json()["access_token"]
    assert c.get("/admin/users", headers=H(adm)).status_code == 200


def test_idor(c):
    adm = login(c, "admin").json()["access_token"]
    nid = c.post("/notes", json={"text": "admin only"}, headers=H(adm)).json()["id"]
    tok = login(c, "alice").json()["access_token"]
    assert c.get(f"/notes/{nid}", headers=H(tok)).status_code == 404
    assert c.get(f"/notes/{nid}", headers=H(adm)).status_code == 200


def test_expiry_logout_refresh_rotation(c):
    d = login(c, "alice").json()
    time.sleep(2.2)
    r = c.get("/me", headers=H(d["access_token"]))
    assert r.status_code == 401 and r.json()["detail"] == "Token expired"
    r1 = c.post("/auth/refresh", json={"refresh_token": d["refresh_token"]})
    assert r1.status_code == 200
    assert c.post("/auth/refresh", json={"refresh_token": d["refresh_token"]}).status_code == 401   # reuse
    assert c.get("/me", headers=H(r1.json()["access_token"])).json()["detail"] == "Token revoked"   # сім'ю відкликано
    d2 = login(c, "alice").json()
    assert c.post("/auth/logout", headers=H(d2["access_token"])).status_code == 200
    assert c.get("/me", headers=H(d2["access_token"])).json()["detail"] == "Token revoked"
    assert c.post("/auth/refresh", json={"refresh_token": d2["refresh_token"]}).status_code == 401


def test_bruteforce_lockout(c):
    codes = [login(c, "alice", f"bad-password{i}").status_code for i in range(7)]
    assert codes == [401] * 5 + [429] * 2
    assert login(c, "alice").status_code == 429            # навіть правильний пароль під час блокування
    time.sleep(2.2)
    assert login(c, "alice").status_code == 200


def test_rate_limit():
    old = bucket.rps, bucket.burst
    bucket.rps, bucket.burst, bucket.b = 1, 5, {}
    try:
        cl = TestClient(app, base_url="https://testserver")
        codes = [cl.get("/health").status_code for _ in range(8)]
        assert codes.count(200) == 5 and codes.count(429) == 3
    finally:
        bucket.rps, bucket.burst, bucket.b = old[0], old[1], {}


def test_mfa_totp_replay_and_backup(c):
    tok = login(c, "admin").json()["access_token"]
    sec = c.post("/mfa/setup", headers=H(tok)).json()["secret"]
    raw = open(os.path.join(config.DATA_DIR, "users.json"), encoding="utf-8").read()
    assert sec not in raw                                       # секрет зашифровано
    totp = pyotp.TOTP(sec)
    assert c.post("/mfa/enable", json={"otp": "000000"}, headers=H(tok)).status_code == 400
    r = c.post("/mfa/enable", json={"otp": totp.now()}, headers=H(tok))
    codes = r.json()["backup_codes"]
    r = login(c, "admin")
    assert r.status_code == 401 and r.json()["detail"] == "OTP required"
    step = int(time.time()) // 30 + 1
    nxt = totp.at(step * 30)
    ok = login(c, "admin", otp=nxt)
    assert ok.status_code == 200 and ok.json()["amr"] == ["pwd", "otp"]
    assert login(c, "admin", otp=nxt).status_code == 401        # той самий код удруге – replay
    b = login(c, "admin", otp=codes[0])
    assert b.status_code == 200 and "backup_code" in b.json()["amr"]
    assert login(c, "admin", otp=codes[0]).status_code == 401   # резервний код одноразовий
    guard.success(["ip:testclient", "user:admin"])


def test_log_has_no_secrets():
    raw = open(config.LOG_PATH, encoding="utf-8").read()
    for s in PW.values():
        assert s not in raw
    assert "eyJ" not in raw                                        # жодного JWT у журналі
