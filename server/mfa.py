"""Другий фактор: TOTP (RFC 6238) + одноразові резервні коди.

- секрет TOTP зберігається зашифрованим AES-256-GCM (ключ data/mfa.key, права 600);
- код приймається у вікні ±1 крок (30 с), але кожен крок лише один раз (захист від повтору);
- 8 резервних кодів, у сховищі – лише SHA-256, кожен код одноразовий.
"""
import base64, hashlib, hmac, os, secrets, time

import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

ISSUER = "SecureNetApp"


def _key():
    p = os.path.join(config.DATA_DIR, "mfa.key")
    os.makedirs(config.DATA_DIR, exist_ok=True)
    if not os.path.exists(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(AESGCM.generate_key(bit_length=256))
    with open(p, "rb") as f:
        return f.read()


_AES = AESGCM(_key())


def seal(secret: str, user: str) -> str:
    n = os.urandom(12)
    return base64.b64encode(n + _AES.encrypt(n, secret.encode(), user.encode())).decode()


def unseal(blob: str, user: str) -> str:
    raw = base64.b64decode(blob)
    return _AES.decrypt(raw[:12], raw[12:], user.encode()).decode()


def new_secret():
    return pyotp.random_base32(32)                     # 160 біт


def uri(secret, user):
    return pyotp.TOTP(secret).provisioning_uri(name=user, issuer_name=ISSUER)


def check_totp(secret: str, code: str, last_step: int):
    """→ (ok, step | reason)."""
    if not (isinstance(code, str) and code.isdigit() and len(code) == 6):
        return False, "bad_format"
    t = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step, now_step - 1, now_step + 1):
        if hmac.compare_digest(t.at(step * 30), code):
            if step <= last_step:
                return False, "otp_replay"
            return True, step
    return False, "bad_otp"


def new_backup_codes(n=8):
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(1)}" for _ in range(n)]
    return codes, [hashlib.sha256(c.encode()).hexdigest() for c in codes]


def use_backup(code: str, hashes: list):
    h = hashlib.sha256(code.strip().lower().encode()).hexdigest()
    for i, x in enumerate(hashes):
        if hmac.compare_digest(x, h):
            return i
    return None
