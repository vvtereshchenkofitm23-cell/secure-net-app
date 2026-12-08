# Звіт аналізу журналу

Записів: 301, період 2026-12-08T21:09:00.167Z – 2026-12-08T21:17:54.261Z (UTC)

## Події

| Подія | К-сть |
|---|---|
| access_denied | 4 |
| account_locked | 2 |
| admin_action | 3 |
| auth_missing_token | 1 |
| backup_code_used | 1 |
| insecure_channel_blocked | 1 |
| login_blocked | 4 |
| login_failed | 10 |
| login_success | 12 |
| logout | 3 |
| mfa_enable_failed | 1 |
| mfa_enabled | 1 |
| mfa_required | 4 |
| mfa_setup_started | 1 |
| rate_limited | 50 |
| refresh_reuse_detected | 1 |
| request | 179 |
| server_start | 6 |
| server_stop | 1 |
| token_expired | 1 |
| token_invalid | 7 |
| token_refreshed | 3 |
| token_revoked | 3 |
| validation_error | 2 |

## HTTP-статуси

{200: 90, 400: 1, 401: 27, 403: 3, 404: 2, 422: 2, 429: 54}

## Аномалії

| Рівень | Опис | Деталі |
|---|---|---|
| HIGH | IP 10.57.0.66: 60 підозрілих подій | rate_limited×50, login_failed×5, login_blocked×3, account_locked×2 |
| HIGH | IP 10.57.0.20: 27 підозрілих подій | token_invalid×7, login_failed×5, access_denied×4, token_revoked×3 |
| HIGH | Перебір паролів з 10.57.0.20: 3 невдалих входів поспіль | логіни admin, 21:14:44–21:15:05 UTC |
| HIGH | Перебір паролів з 10.57.0.66: 5 невдалих входів поспіль | логіни alice, 21:12:07–21:12:08 UTC |
| HIGH | Підроблений JWT (alg_not_allowed:none) | IP 10.57.0.20, /admin/users |
| HIGH | Підроблений JWT (alg_not_allowed:HS256) | IP 10.57.0.20, /admin/users |
| HIGH | Підроблений JWT (bad_signature) | IP 10.57.0.20, /admin/users |
| HIGH | Блокування ip:10.57.0.66 на 60 с | 21:12:08 UTC |
| HIGH | Блокування user:alice на 60 с | 21:12:08 UTC |
| HIGH | Повторне використання refresh-токена (можлива крадіжка) – сесію відкликано | IP 10.57.0.20 |
| MEDIUM | Спроба звернення без TLS до /auth/login | IP 10.57.0.20 |
| MEDIUM | Відмова в доступі: alice → /admin/users (потрібно admin) ×2 | IP 10.57.0.20 |
| MEDIUM | Відмова в доступі: alice → /notes/2 (потрібно owner) ×2 | IP 10.57.0.20 |
| MEDIUM | Лімітування: 50 запитів з 10.57.0.66 відхилено (429) |  |
