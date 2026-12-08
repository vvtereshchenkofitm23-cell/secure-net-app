"""Запуск сервера: HTTP :8000 і HTTPS :8443 в одному процесі (спільний стан лімітів і сесій).

    python -m server.run                      # обидва порти
    python -m server.run --no-http            # лише HTTPS
"""
import argparse, asyncio, os, ssl

import uvicorn

from . import config, logs
from .app import app

TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!DSS:!SHA1"


def main():
    ap = argparse.ArgumentParser()
    # сервер має бути доступний з інших вузлів мережі; обмеження доступу – firewall.sh
    ap.add_argument("--host", default=os.environ.get("SNA_BIND", "0.0.0.0"))  # nosec B104  # sna: ignore
    ap.add_argument("--no-http", action="store_true")
    ap.add_argument("--http-only", action="store_true", help="лише нешифрований HTTP (етап 2 роботи)")
    a = ap.parse_args()
    cert, key = os.path.join(config.CERT_DIR, "server.crt"), os.path.join(config.CERT_DIR, "server.key")
    common = dict(app=app, host=a.host, log_level="warning", access_log=False, server_header=False,
                  date_header=False, timeout_keep_alive=15, limit_concurrency=int(os.environ.get("SNA_MAX_CONN", "200")))
    servers = []
    if not a.http_only:
        https = uvicorn.Config(port=config.HTTPS_PORT, ssl_certfile=cert, ssl_keyfile=key,
                               ssl_ciphers=TLS12_CIPHERS, **common)
        # uvicorn створює SSLContext сам; мінімальну версію TLS 1.2 задаємо після load()
        https.load()
        https.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        https.ssl.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
        servers.append(uvicorn.Server(https))
    if not a.no_http:
        servers.append(uvicorn.Server(uvicorn.Config(port=config.HTTP_PORT, **common)))
    print("\x1b[1mSecure Net App\x1b[0m  " + ("" if a.http_only else f"HTTPS {a.host}:{config.HTTPS_PORT} (TLS ≥ 1.2, {ssl.OPENSSL_VERSION})")
          + ("" if a.no_http else f"{'' if a.http_only else ', '}HTTP {a.host}:{config.HTTP_PORT} (лише /health, /echo)"))
    print(f"  JWT ES256 TTL {config.JWT_TTL} с, refresh {config.REFRESH_TTL} с; bcrypt cost {config.BCRYPT_COST}; "
          f"ліміт {config.RL_RPS:g} rps/IP (burst {config.RL_BURST}); вхід: {config.LOGIN_MAX_FAILS} помилок/"
          f"{config.LOGIN_WINDOW} с → блок {config.LOGIN_LOCK} с; журнал {os.path.relpath(config.LOG_PATH)}", flush=True)
    logs.event("server_start", https=None if a.http_only else config.HTTPS_PORT, http=None if a.no_http else config.HTTP_PORT,
               jwt_ttl=config.JWT_TTL, rl_rps=config.RL_RPS)

    async def serve():
        await asyncio.gather(*(s.serve() for s in servers))

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
    logs.event("server_stop")


if __name__ == "__main__":
    main()
