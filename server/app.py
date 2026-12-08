"""ПР 5-7. Безпечний мережевий застосунок (FastAPI).

HTTP :8000  – лише /health і /echo (демонстрація нешифрованого обміну); решта → 403 https_required.
HTTPS :8443 – повний API: вхід (bcrypt + TOTP), JWT ES256, ролі, нотатки, адміністрування.
"""
import hashlib, logging, os, time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from . import auth, config, logs, mfa
from .ratelimit import LoginGuard, TokenBucket
from .store import Notes, Users

app = FastAPI(title="Secure Net App", docs_url=None, redoc_url=None, openapi_url=None)
users, notes = Users(), Notes()
tokens, bucket, guard = auth.Tokens(), TokenBucket(), LoginGuard()
PLAIN_ALLOWED = {"/health", "/echo"} | ({"/bench/blob"} if config.BENCH else set())
STARTED = time.time()


# ---------------------------------------------------------------- моделі запитів
class EchoIn(BaseModel):
    msg: str = Field(min_length=1, max_length=4096)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=72)
    otp: str | None = Field(default=None, max_length=32)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=200)


class OtpIn(BaseModel):
    otp: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


def ip_of(req: Request):
    return req.client.host if req.client else "?"


# ---------------------------------------------------------------- middleware
@app.middleware("http")
async def guard_and_log(req: Request, call_next):
    t0 = time.perf_counter()
    ip, scheme, path = ip_of(req), req.url.scheme, req.url.path
    req.state.user = None
    # 1) обмеження швидкості на IP (token bucket)
    wait = bucket.take(ip)
    if wait:
        logs.warn("rate_limited", ip=ip, path=path, retry_after=wait)
        resp = JSONResponse({"detail": "Too many requests"}, status_code=429, headers={"Retry-After": str(wait)})
    # 2) на нешифрованому порту – лише публічні ендпоінти
    elif scheme == "http" and path not in PLAIN_ALLOWED:
        logs.warn("insecure_channel_blocked", ip=ip, path=path)
        resp = JSONResponse({"detail": "https_required"}, status_code=403)
    # 3) обмеження розміру тіла
    elif int(req.headers.get("content-length") or 0) > config.MAX_BODY:
        resp = JSONResponse({"detail": "Payload too large"}, status_code=413)
    else:
        try:
            resp = await call_next(req)
        except Exception as e:                                  # не віддаємо стек клієнту
            logs.error("error", ip=ip, path=path, err=type(e).__name__)
            resp = JSONResponse({"detail": "Internal error"}, status_code=500)
    if scheme == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store"
    logs.event("request", ip=ip, method=req.method, path=path, status=resp.status_code, scheme=scheme,
               user=req.state.user, ms=round((time.perf_counter() - t0) * 1000, 2))
    return resp


@app.exception_handler(RequestValidationError)
async def bad_input(req: Request, exc: RequestValidationError):
    fields = sorted({".".join(str(x) for x in e["loc"][1:]) for e in exc.errors()})
    logs.warn("validation_error", ip=ip_of(req), path=req.url.path, fields=",".join(fields))
    return JSONResponse({"detail": "Invalid request", "fields": fields}, status_code=422)


# ---------------------------------------------------------------- залежності авторизації
def current(req: Request) -> dict:
    h = req.headers.get("authorization", "")
    if not h.lower().startswith("bearer "):
        logs.warn("auth_missing_token", ip=ip_of(req), path=req.url.path)
        raise HTTPException(401, "Missing token", headers={"WWW-Authenticate": "Bearer"})
    try:
        c = tokens.verify_access(h[7:].strip())
    except auth.TokenError as e:
        ev = {"expired": "token_expired", "revoked": "token_revoked"}.get(e.reason, "token_invalid")
        logs.warn(ev, ip=ip_of(req), path=req.url.path, reason=e.reason)
        raise HTTPException(401, {"expired": "Token expired", "revoked": "Token revoked"}.get(e.reason, "Invalid token"),
                            headers={"WWW-Authenticate": "Bearer"})
    if users.get(c["sub"]) is None:
        raise HTTPException(401, "Invalid token")
    req.state.user = c["sub"]
    return c


def admin(req: Request, c: dict = Depends(current)) -> dict:
    if users.get(c["sub"])["role"] != "admin":              # роль беремо зі сховища, а не лише з токена
        logs.warn("access_denied", ip=ip_of(req), user=c["sub"], path=req.url.path, need="admin")
        raise HTTPException(403, "Admin role required")
    return c


# ---------------------------------------------------------------- публічне
@app.get("/health")
def health(req: Request):
    return {"ok": True, "scheme": req.url.scheme, "uptime_s": int(time.time() - STARTED)}


@app.post("/echo")
def echo(e: EchoIn, req: Request):
    return {"echo": e.msg, "bytes": len(e.msg.encode()), "scheme": req.url.scheme, "client_ip": ip_of(req),
            "server_time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


@app.get("/auth/pubkey")
def pubkey():
    """Публічний ключ перевірки JWT (як JWKS у реальних системах) – секретом не є."""
    return {"alg": "ES256", "kid": auth.KID, "pem": auth.PUB_PEM.decode()}


if config.BENCH:
    _BLOB = {}

    @app.get("/bench/blob")
    def blob(size: int = 1024):
        size = max(1, min(size, 4 * 1024 * 1024))
        if size not in _BLOB:
            _BLOB[size] = os.urandom(size)
        return Response(_BLOB[size], media_type="application/octet-stream")


# ---------------------------------------------------------------- автентифікація
def _session(user, rec, amr, ip):
    refresh, fam = tokens.issue_refresh(user, rec["role"], amr)
    access, claims = tokens.issue_access(user, rec["role"], amr, fam)
    return {"access_token": access, "token_type": "bearer", "expires_in": config.JWT_TTL,
            "refresh_token": refresh, "role": rec["role"], "amr": amr}


@app.post("/auth/login")
def login(data: LoginIn, req: Request):
    ip, u = ip_of(req), data.username
    keys = [f"ip:{ip}", f"user:{u}"]
    wait = guard.retry_after(keys)
    if wait:
        logs.warn("login_blocked", ip=ip, user=u, retry_after=wait)
        raise HTTPException(429, "Too many failed attempts", headers={"Retry-After": str(wait)})
    rec = users.get(u)
    if not auth.check_password(data.password, rec["pwd"] if rec else None):
        _fail(keys, ip, u, "unknown_user" if not rec else "bad_password")
        raise HTTPException(401, "Invalid credentials")
    amr = ["pwd"]
    m = rec.get("mfa") or {}
    if m.get("enabled"):
        if not data.otp:
            logs.event("mfa_required", ip=ip, user=u)
            raise HTTPException(401, "OTP required", headers={"X-MFA": "totp"})
        ok, info = mfa.check_totp(mfa.unseal(m["secret"], u), data.otp, m.get("last_step", 0))
        if ok:
            m["last_step"] = info
            amr.append("otp")
        else:
            idx = mfa.use_backup(data.otp, m.get("backup", [])) if info == "bad_format" else None
            if idx is None:
                _fail(keys, ip, u, info)
                raise HTTPException(401, "Invalid OTP")
            m["backup"].pop(idx)
            amr.append("backup_code")
            logs.warn("backup_code_used", ip=ip, user=u, left=len(m["backup"]))
        rec["mfa"] = m
        users.put(u, rec)
    guard.success(keys)
    out = _session(u, rec, amr, ip)
    req.state.user = u
    logs.event("login_success", ip=ip, user=u, role=rec["role"], amr="+".join(amr))
    return out


def _fail(keys, ip, user, reason):
    logs.warn("login_failed", ip=ip, user=user, reason=reason)
    for k in guard.fail(keys):
        logs.error("account_locked", ip=ip, key=k, lock_s=config.LOGIN_LOCK)


@app.post("/auth/refresh")
def refresh(data: RefreshIn, req: Request):
    try:
        r = tokens.use_refresh(data.refresh_token)
    except auth.TokenError as e:
        (logs.error if e.reason == "refresh_reuse" else logs.warn)(
            "refresh_reuse_detected" if e.reason == "refresh_reuse" else "token_invalid", ip=ip_of(req), reason=e.reason)
        raise HTTPException(401, "Invalid refresh token")
    new_refresh, fam = tokens.issue_refresh(r["user"], r["role"], r["amr"], r["family"])
    access, _ = tokens.issue_access(r["user"], users.get(r["user"])["role"], r["amr"], fam)
    req.state.user = r["user"]
    logs.event("token_refreshed", ip=ip_of(req), user=r["user"], sid=fam)
    return {"access_token": access, "token_type": "bearer", "expires_in": config.JWT_TTL, "refresh_token": new_refresh}


@app.post("/auth/logout")
def logout(req: Request, c: dict = Depends(current)):
    tokens.revoke(c)
    tokens.end_family(c.get("sid"))
    logs.event("logout", ip=ip_of(req), user=c["sub"], sid=c.get("sid"))
    return {"detail": "Logged out"}


@app.get("/me")
def me(c: dict = Depends(current)):
    rec = users.get(c["sub"])
    return {"user": c["sub"], "role": rec["role"], "mfa": bool((rec.get("mfa") or {}).get("enabled")),
            "amr": c.get("amr"), "exp_in_s": c["exp"] - int(time.time()), "jti": c["jti"][:8] + "…"}


# ---------------------------------------------------------------- MFA
@app.post("/mfa/setup")
def mfa_setup(req: Request, c: dict = Depends(current)):
    u = c["sub"]
    rec = users.get(u)
    if (rec.get("mfa") or {}).get("enabled"):
        raise HTTPException(409, "MFA already enabled")
    secret = mfa.new_secret()
    rec["mfa"] = {"enabled": False, "secret": mfa.seal(secret, u), "last_step": 0}
    users.put(u, rec)
    logs.event("mfa_setup_started", ip=ip_of(req), user=u)
    return {"secret": secret, "otpauth_uri": mfa.uri(secret, u), "digits": 6, "period": 30, "algorithm": "SHA1"}


@app.post("/mfa/enable")
def mfa_enable(data: OtpIn, req: Request, c: dict = Depends(current)):
    u = c["sub"]
    rec = users.get(u)
    m = rec.get("mfa")
    if not m or m.get("enabled"):
        raise HTTPException(409, "Run /mfa/setup first")
    ok, info = mfa.check_totp(mfa.unseal(m["secret"], u), data.otp, m.get("last_step", 0))
    if not ok:
        logs.warn("mfa_enable_failed", ip=ip_of(req), user=u, reason=info)
        raise HTTPException(400, "Invalid OTP")
    codes, hashes = mfa.new_backup_codes()
    m.update(enabled=True, last_step=info, backup=hashes)
    rec["mfa"] = m
    users.put(u, rec)
    logs.event("mfa_enabled", ip=ip_of(req), user=u)
    return {"detail": "MFA enabled", "backup_codes": codes}


# ---------------------------------------------------------------- дані користувача (перевірка IDOR)
@app.post("/notes")
def add_note(n: NoteIn, req: Request, c: dict = Depends(current)):
    nid = notes.add(c["sub"], n.text)
    return {"id": nid}


@app.get("/notes")
def my_notes(c: dict = Depends(current)):
    return {"notes": notes.of(c["sub"])}


@app.get("/notes/{nid}")
def get_note(nid: int, req: Request, c: dict = Depends(current)):
    n = notes.get(nid)
    if not n or (n["owner"] != c["sub"] and users.get(c["sub"])["role"] != "admin"):
        if n:
            logs.warn("access_denied", ip=ip_of(req), user=c["sub"], path=req.url.path, need="owner")
        raise HTTPException(404, "Not found")                # не розкриваємо існування чужих записів
    return {"id": nid, "owner": n["owner"], "text": n["text"]}


# ---------------------------------------------------------------- адміністрування
@app.get("/admin/users")
def admin_users(req: Request, c: dict = Depends(admin)):
    logs.event("admin_action", ip=ip_of(req), user=c["sub"], action="list_users")
    return {"users": [{"user": u, "role": r["role"], "mfa": bool((r.get("mfa") or {}).get("enabled"))}
                      for u, r in users.all().items()], "locked": guard.locked()}


@app.post("/admin/unlock/{name}")
def admin_unlock(name: str, req: Request, c: dict = Depends(admin)):
    guard.unlock(f"user:{name}")
    logs.event("admin_action", ip=ip_of(req), user=c["sub"], action="unlock", target=name)
    return {"detail": f"unlocked {name}"}
