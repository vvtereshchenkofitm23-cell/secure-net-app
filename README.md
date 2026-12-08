# ПР 5-7. Розробка безпечних мережевих застосунків — Secure Net App

Виконав: Терещенко Валентин Володимирович, група БІКСб12340.д

Клієнт-серверний застосунок (Python, FastAPI + uvicorn, requests) з комплексом захисних механізмів,
розгорнутий на трьох вузлах окремої мережі `10.57.0.0/24`:

| Вузол | IP | Роль |
|---|---|---|
| `srv` | 10.57.0.10 | сервер: HTTP :8000 (лише `/health`, `/echo`), HTTPS :8443 (весь API), iptables-фільтр |
| `cli` | 10.57.0.20 | легітимний клієнт (`client/client.py`, `client/bench.py`) |
| `atk` | 10.57.0.66 | вузол для імітації атак (перебір паролів, флуд, вичерпання з'єднань) |

## Механізми захисту

| Завдання | Реалізація |
|---|---|
| 2. Базовий обмін | `POST /echo` по HTTP :8000; решта API на HTTP відхиляється `403 https_required` |
| 3. TLS | власний CA (ECDSA P-384) і сертифікат сервера (ECDSA P-256, SAN `srv`, `10.57.0.10`); TLS ≥ 1.2, лише ECDHE+AEAD; клієнт перевіряє ланцюжок та ім'я (`verify=ca.crt`), HSTS |
| 4. Автентифікація | bcrypt (cost 12), однакова відповідь і час для невірного логіна/пароля, валідація Pydantic, ролі `user`/`admin`, перевірка власника ресурсу (IDOR) |
| 5. Сесії | JWT **ES256** (iss, aud, sub, role, iat, nbf, exp, jti, typ, amr, sid), 15 хв; refresh-токени з ротацією і виявленням повторного використання; logout відкликає сесію; відмова для `alg=none`, HS256 (alg confusion), зміненого payload |
| 6. Журнал | JSON Lines `server/logs/app.jsonl` з ротацією, без секретів; `tools/analyze_logs.py` — фільтри `--event --user --ip --status --path --since --until`, аномалії, звіт Markdown |
| 7. Захист від атак | token bucket 10 rps/IP (burst 30) → 429; 5 невдалих входів/5 хв (IP або логін) → блокування 60 с; `scripts/firewall.sh` — iptables connlimit 20/IP і hashlimit 20 нових з'єднань/с |
| 8. MFA | TOTP (RFC 6238, QR-код), секрет зашифровано AES-256-GCM, захист від повторного використання коду, 8 одноразових резервних кодів |
| 9. CI/CD | `.github/workflows/security.yml`: pytest, Bandit, власний `tools/security_scan.py`, pip-audit — при кожній зміні `server/**` |
| 10. Продуктивність | `client/bench.py`: HTTP vs HTTPS (нове з'єднання, keep-alive, 16 паралельних, 1 МіБ) |

## Запуск

```bash
pip install -r requirements.txt                       # або: docker compose up -d --build
python scripts/gencerts.py --san-ip 10.57.0.10 --san-dns srv
python -m server.manage_users add alice --role user   # пароль через getpass
python -m server.manage_users add admin --role admin
python -m server.run                                  # :8000 HTTP, :8443 HTTPS
sudo scripts/firewall.sh up                           # мережевий фільтр (Linux)

# на клієнті потрібен лише ca.crt сервера
python client/client.py --host srv --ca ca.crt tls-info
python client/client.py echo --http --msg hi
python client/client.py login --user alice            # пароль, а за потреби й OTP, запитуються
python client/client.py me | token-info | notes-add "текст" | notes | refresh | logout
python client/client.py jwt-attacks                   # спроби обійти контроль доступу
python client/client.py mfa-setup ; python client/client.py mfa-enable --otp 123456
python client/client.py brute --user alice --count 8  # перевірка захисту від перебору
python client/client.py flood --n 80 --concurrency 8  # перевірка лімітування
SNA_BENCH=1 SNA_RL_RPS=0 python -m server.run         # для вимірювань продуктивності
python client/bench.py --host srv --n 500

python tools/analyze_logs.py --report reports/log_report.md
python -m pytest -v
```

Змінні середовища сервера: `SNA_JWT_TTL`, `SNA_REFRESH_TTL`, `SNA_RL_RPS`, `SNA_RL_BURST`, `SNA_LOGIN_MAX_FAILS`,
`SNA_LOGIN_WINDOW`, `SNA_LOGIN_LOCK`, `SNA_BCRYPT_COST`, `SNA_MAX_CONN` (див. `server/config.py`).

Ключі, сертифікати, `users.json`, журнали і звіти до репозиторію не входять (`.gitignore`).
Інструменти атак (`brute`, `flood`, `tools/conn_flood.py`) призначені лише для власного тестового стенда.
