"""Налаштування сервера (змінні середовища з безпечними значеннями за замовчуванням)."""
import os

BASE = os.path.dirname(os.path.abspath(__file__))


def _int(name, default):
    return int(os.environ.get(name, default))


DATA_DIR = os.environ.get("SNA_DATA", os.path.join(BASE, "data"))      # users.json, ключі (не в git)
CERT_DIR = os.environ.get("SNA_CERTS", os.path.join(BASE, "certs"))
LOG_PATH = os.environ.get("SNA_LOG", os.path.join(BASE, "logs", "app.jsonl"))

HTTP_PORT = _int("SNA_HTTP_PORT", 8000)        # базовий нешифрований обмін (лише /health, /echo)
HTTPS_PORT = _int("SNA_HTTPS_PORT", 8443)

BCRYPT_COST = _int("SNA_BCRYPT_COST", 12)

JWT_ISS = os.environ.get("SNA_JWT_ISS", "https://srv:8443")
JWT_AUD = "secnet-api"
JWT_TTL = _int("SNA_JWT_TTL", 900)              # access-токен, с
REFRESH_TTL = _int("SNA_REFRESH_TTL", 86400)    # refresh-токен, с

RL_RPS = float(os.environ.get("SNA_RL_RPS", "10"))    # ліміт запитів на IP (token bucket); 0 – вимкнено
RL_BURST = _int("SNA_RL_BURST", 30)
LOGIN_MAX_FAILS = _int("SNA_LOGIN_MAX_FAILS", 5)      # невдалих входів у вікні → блокування
LOGIN_WINDOW = _int("SNA_LOGIN_WINDOW", 300)
LOGIN_LOCK = _int("SNA_LOGIN_LOCK", 60)

MAX_BODY = _int("SNA_MAX_BODY", 1_048_576)
BENCH = os.environ.get("SNA_BENCH") == "1"            # /bench/blob для вимірювань продуктивності
