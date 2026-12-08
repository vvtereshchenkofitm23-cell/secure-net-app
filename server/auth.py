"""Паролі (bcrypt), JWT ES256 (access) та непрозорі refresh-токени з ротацією і виявленням повторного використання."""
import hashlib, os, secrets, threading, time, uuid

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config

_DUMMY = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(config.BCRYPT_COST)).decode()


# ---------------------------------------------------------------- паролі
def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode()[:72], bcrypt.gensalt(config.BCRYPT_COST)).decode()


def check_password(pw: str, hashed: str | None) -> bool:
    """Для неіснуючого користувача перевіряємо фіктивний хеш – час відповіді однаковий."""
    ok = bcrypt.checkpw(pw.encode()[:72], (hashed or _DUMMY).encode())
    return ok and hashed is not None


def password_policy(pw: str):
    import re
    if len(pw) < 10 or not re.search(r"[^\W\d_]", pw) or not re.search(r"\d", pw):
        return "пароль: щонайменше 10 символів, літери та цифри"
    return None


# ---------------------------------------------------------------- ключі JWT
def _load_key():
    p = os.path.join(config.DATA_DIR, "jwt_es256.pem")
    os.makedirs(config.DATA_DIR, exist_ok=True)
    if not os.path.exists(p):
        k = ec.generate_private_key(ec.SECP256R1())
        pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    with open(p, "rb") as f:
        k = serialization.load_pem_private_key(f.read(), None)
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(pub).hexdigest()[:16]
    return k, pub, kid


PRIV, PUB_PEM, KID = _load_key()


class TokenError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Tokens:
    def __init__(self):
        self.revoked = {}          # jti -> exp (чорний список відкликаних access-токенів)
        self.refresh = {}          # sha256(refresh) -> {user, role, family, exp, used, amr}
        self.dead_families = set() # сесії, завершені logout або через повторне використання refresh
        self.mu = threading.Lock()

    # ---------------- access (JWT)
    def issue_access(self, user, role, amr, family):
        now = int(time.time())
        claims = {"iss": config.JWT_ISS, "aud": config.JWT_AUD, "sub": user, "role": role,
                  "iat": now, "nbf": now, "exp": now + config.JWT_TTL, "jti": uuid.uuid4().hex,
                  "typ": "access", "amr": amr, "sid": family}
        return jwt.encode(claims, PRIV, algorithm="ES256", headers={"kid": KID}), claims

    def verify_access(self, tok: str) -> dict:
        try:
            hdr = jwt.get_unverified_header(tok)
        except jwt.PyJWTError:
            raise TokenError("malformed")
        if hdr.get("alg") != "ES256":                       # alg=none / HS256 (alg confusion) – відмова
            raise TokenError(f"alg_not_allowed:{hdr.get('alg')}")
        try:
            c = jwt.decode(tok, PUB_PEM, algorithms=["ES256"], audience=config.JWT_AUD, issuer=config.JWT_ISS,
                           options={"require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud"]}, leeway=0)
        except jwt.ExpiredSignatureError:
            raise TokenError("expired")
        except jwt.InvalidSignatureError:
            raise TokenError("bad_signature")
        except jwt.PyJWTError as e:
            raise TokenError(type(e).__name__)
        if c.get("typ") != "access":
            raise TokenError("wrong_type")
        with self.mu:
            if c["jti"] in self.revoked or c.get("sid") in self.dead_families:
                raise TokenError("revoked")
        return c

    def revoke(self, claims):
        with self.mu:
            now = time.time()
            self.revoked = {j: e for j, e in self.revoked.items() if e > now}   # прибирання прострочених
            self.revoked[claims["jti"]] = claims["exp"]

    # ---------------- refresh (непрозорий, ротація)
    def issue_refresh(self, user, role, amr, family=None):
        raw = secrets.token_urlsafe(32)
        family = family or uuid.uuid4().hex[:12]
        with self.mu:
            self.refresh[hashlib.sha256(raw.encode()).hexdigest()] = {
                "user": user, "role": role, "amr": amr, "family": family,
                "exp": time.time() + config.REFRESH_TTL, "used": False, "revoked": False}
        return raw, family

    def use_refresh(self, raw):
        h = hashlib.sha256(raw.encode()).hexdigest()
        with self.mu:
            rec = self.refresh.get(h)
            if not rec:
                raise TokenError("unknown_refresh")
            if rec["revoked"]:                               # сесію завершено (logout / виявлена крадіжка)
                raise TokenError("refresh_revoked")
            if rec["used"]:                                  # повторне використання → відкликаємо всю сесію
                self.dead_families.add(rec["family"])
                for r in self.refresh.values():
                    if r["family"] == rec["family"]:
                        r["revoked"] = True
                raise TokenError("refresh_reuse")
            if rec["exp"] < time.time():
                raise TokenError("refresh_expired")
            rec["used"] = True
            return rec

    def end_family(self, family):
        with self.mu:
            self.dead_families.add(family)
            for r in self.refresh.values():
                if r["family"] == family:
                    r["revoked"] = True
