"""Журнал подій: JSON Lines з ротацією + короткий кольоровий вивід у консоль.
Секретні поля (паролі, токени, OTP, секрети MFA) записати неможливо."""
import json, logging, os, sys, time
from logging.handlers import RotatingFileHandler

from . import config

SECRET_KEYS = {"password", "token", "access_token", "refresh_token", "otp", "secret", "totp_secret", "backup_code"}
COL = {"INFO": "\x1b[32m", "WARNING": "\x1b[33m", "ERROR": "\x1b[31m"}


class JsonFmt(logging.Formatter):
    def format(self, r):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r.created)) + f".{int(r.msecs):03d}Z",
               "level": r.levelname, "event": r.getMessage()}
        rec.update(getattr(r, "fields", {}))
        return json.dumps(rec, ensure_ascii=False)


_log = logging.getLogger("secnet")
_log.setLevel(logging.INFO)
_log.propagate = False
if not _log.handlers:
    os.makedirs(os.path.dirname(config.LOG_PATH), exist_ok=True)
    _h = RotatingFileHandler(config.LOG_PATH, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    _h.setFormatter(JsonFmt())
    _log.addHandler(_h)

QUIET = os.environ.get("SNA_QUIET") == "1"


def event(name, level=logging.INFO, **fields):
    bad = SECRET_KEYS & fields.keys()
    if bad:
        raise ValueError(f"secret fields must not be logged: {bad}")
    fields = {k: v for k, v in fields.items() if v is not None}
    _log.log(level, name, extra={"fields": fields})
    if not QUIET:
        lv = logging.getLevelName(level)
        kv = " ".join(f"{k}={v}" for k, v in fields.items())
        print(f"{time.strftime('%H:%M:%S')} {COL.get(lv, '')}{lv:<7}\x1b[0m \x1b[1m{name:<22}\x1b[0m {kv}",
              file=sys.stdout, flush=True)


def warn(name, **f):
    event(name, logging.WARNING, **f)


def error(name, **f):
    event(name, logging.ERROR, **f)
