"""Захищений HTTPS-сервер: автентифікація (bcrypt), JWT, MFA (TOTP), RBAC, rate-limit, журнали."""
from __future__ import annotations

import base64
import io
import math
import time
import uuid

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles

from server import security as sec
from server.config import BASE_DIR, Settings, load_settings
from server.db import Database
from server.logger_setup import client_ip_var, get_logger, request_id_var
from server.logquery import filter_events, iter_events, parse_time, summarize
from server.models import (Credentials, EchoIn, LoginIn, LogoutIn, MfaDisableIn, OtpIn, RefreshIn, RoleIn,
                           TokenPair)
from server.ratelimit import LogThrottle, SlidingWindowLimiter, TokenBucket

STATIC_DIR = BASE_DIR / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or load_settings()
    db = Database(s.db_path)
    log = get_logger(s.log_path)
    login_limiter = SlidingWindowLimiter(s.login_max_attempts, s.login_window)
    ip_login_limiter = SlidingWindowLimiter(s.ip_login_max, s.login_window)
    bucket = TokenBucket(s.ip_rps, s.ip_burst)
    throttle = LogThrottle(5.0)

    app = FastAPI(title="Secure Net App", version="1.0.0", docs_url=None, redoc_url=None)
    app.state.settings, app.state.db, app.state.log = s, db, log
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    if s.cors_origins:  # лише явно дозволені джерела, без cookies
        app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PATCH"], allow_headers=["Authorization", "Content-Type"])

    # ------------------------------------------------------------------ middleware
    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        rid = uuid.uuid4().hex[:16]
        ip = request.client.host if request.client else "unknown"
        t1, t2 = request_id_var.set(rid), client_ip_var.set(ip)
        start = time.perf_counter()
        try:
            if s.rate_limit_enabled:
                ok, retry = bucket.allow(ip)
                if not ok:
                    dropped = throttle.should_log(("ip", ip))
                    if dropped:
                        log.event("ratelimit.ip", "WARNING", suspicious=True, dropped=dropped,
                                  path=request.url.path)
                    return JSONResponse({"detail": "too_many_requests"}, status_code=429,
                                        headers={"Retry-After": str(max(1, math.ceil(retry)))})
            try:
                response = await call_next(request)
            except Exception:
                log.event("error.unhandled", "ERROR", exc_info=True, path=request.url.path)
                response = JSONResponse({"detail": "internal_error", "request_id": rid}, status_code=500)
            _security_headers(request, response)
            response.headers["X-Request-ID"] = rid
            st = response.status_code
            log.event("http.request", "INFO" if st < 400 else "WARNING" if st < 500 else "ERROR",
                      user=getattr(request.state, "user", None), method=request.method, path=request.url.path,
                      status=st, scheme=request.url.scheme,
                      duration_ms=round((time.perf_counter() - start) * 1000, 2))
            return response
        finally:
            request_id_var.reset(t1)
            client_ip_var.reset(t2)

    # ------------------------------------------------------------------ залежності
    bearer = HTTPBearer(auto_error=False)

    def current_user(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
        path = request.url.path
        if creds is None:
            log.event("auth.token.missing", "WARNING", path=path)
            raise HTTPException(401, "missing_token", headers={"WWW-Authenticate": "Bearer"})
        try:
            payload = sec.decode_token(s, creds.credentials, "access")
        except sec.TokenError as e:
            name = "auth.token.expired" if e.code == "token_expired" else "auth.token.invalid"
            log.event(name, "WARNING", suspicious=e.suspicious, reason=e.code, path=path)
            raise HTTPException(401, e.code, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        if db.is_access_revoked(payload["jti"]):
            log.event("auth.token.revoked", "WARNING", suspicious=True, user=payload["sub"], path=path)
            raise HTTPException(401, "token_revoked", headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        user = db.get_user(payload["sub"])
        if not user:
            raise HTTPException(401, "user_not_found")
        request.state.user = user["username"]
        # роль беремо з БД: зміна ролі адміністратором діє одразу, а не після закінчення токена
        return {"username": user["username"], "role": user["role"], "amr": payload.get("amr", []),
                "jti": payload["jti"], "exp": payload["exp"], "mfa_enabled": bool(user["totp_secret"])}

    def require_admin(request: Request, u: dict = Depends(current_user)) -> dict:
        if u["role"] != "admin":
            log.event("access.denied", "WARNING", suspicious=True, user=u["username"], role=u["role"],
                      path=request.url.path)
            raise HTTPException(403, "forbidden")
        if s.require_mfa_for_admin and "otp" not in u["amr"]:
            log.event("access.denied", "WARNING", user=u["username"], reason="mfa_required_for_admin",
                      path=request.url.path)
            raise HTTPException(403, "mfa_required_for_admin")
        return u

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def issue_tokens(username: str, role: str, amr: list[str], family: str | None = None) -> TokenPair:
        access, _ = sec.create_access_token(s, username, role, amr)
        refresh, rp = sec.create_refresh_token(s, username, family)
        db.add_refresh(rp["jti"], username, rp["fam"], ",".join(amr), rp["exp"])
        return TokenPair(access_token=access, refresh_token=refresh, expires_in=s.access_ttl, mfa="otp" in amr)

    def check_second_factor(user: dict, otp: str) -> bool:
        otp = otp.strip()
        if otp.isdigit():
            step = sec.match_totp_step(user["totp_secret"], otp)
            if step is None:
                return False
            if not db.consume_totp_step(user["username"], step):
                log.event("auth.mfa.replay", "WARNING", suspicious=True, user=user["username"])
                return False
            return True
        if db.use_recovery_code(user["username"], sec.hash_recovery_code(otp)):
            log.event("auth.mfa.recovery_used", "WARNING", user=user["username"])
            return True
        return False

    # ------------------------------------------------------------------ публічні
    @app.get("/health")
    def health(request: Request):
        return {"status": "ok", "ts": int(time.time()), "tls": request.url.scheme == "https"}

    @app.post("/echo")
    def echo_public(e: EchoIn):
        return {"echo": e.msg}

    @app.get("/login", include_in_schema=False)
    def login_page():
        return FileResponse(STATIC_DIR / "login.html")

    # ------------------------------------------------------------------ автентифікація
    @app.post("/auth/register", status_code=201)
    def register(data: Credentials, request: Request):
        if not s.allow_registration:
            raise HTTPException(403, "registration_disabled")
        ip = client_ip(request)
        if s.rate_limit_enabled and not ip_login_limiter.hit(("register", ip))[0]:
            log.event("ratelimit.register", "WARNING", suspicious=True)
            raise HTTPException(429, "too_many_attempts")
        username = data.username.strip()
        err = sec.validate_username(username) or sec.validate_password(data.password, username)
        if err:
            log.event("auth.register.reject", "INFO", user=username, reason=err)
            raise HTTPException(422, err)
        if db.get_user(username):
            raise HTTPException(409, "username_taken")
        db.create_user(username, sec.hash_password(data.password, s.bcrypt_rounds), "user")
        log.event("auth.register", "INFO", user=username)
        return {"username": username, "role": "user"}

    @app.post("/auth/login", response_model=TokenPair)
    def login(data: LoginIn, request: Request):
        ip = client_ip(request)
        username = data.username.strip().lower()
        if s.rate_limit_enabled:
            ok1, r1 = login_limiter.hit((ip, username))
            ok2, r2 = ip_login_limiter.hit(ip)
            if not (ok1 and ok2):
                log.event("ratelimit.login", "WARNING", suspicious=True, user=username,
                          scope="ip+user" if not ok1 else "ip")
                raise HTTPException(429, "too_many_attempts", headers={"Retry-After": str(max(r1, r2))})
        user = db.get_user(username)
        now = int(time.time())
        if user and user["locked_until"] > now:
            log.event("auth.login.locked", "WARNING", suspicious=True, user=username)
            raise HTTPException(423, "account_locked", headers={"Retry-After": str(user["locked_until"] - now)})
        if not sec.verify_password(data.password, user["pwd_hash"] if user else None):
            fields = {"user": username, "reason": "unknown_user" if not user else "bad_password"}
            if user:
                cnt, locked = db.register_failure(username, s.lockout_threshold, s.lockout_seconds)
                fields["failed_count"] = cnt
                if locked:
                    log.event("security.account.locked", "WARNING", suspicious=True, user=username,
                              lock_seconds=s.lockout_seconds)
            log.event("auth.login.fail", "WARNING", **fields)
            raise HTTPException(401, "invalid_credentials")
        amr = ["pwd"]
        if user["totp_secret"]:
            if not data.otp:
                log.event("auth.mfa.required", "INFO", user=username)
                raise HTTPException(401, "mfa_required")
            if not check_second_factor(user, data.otp):
                cnt, locked = db.register_failure(username, s.lockout_threshold, s.lockout_seconds)
                if locked:
                    log.event("security.account.locked", "WARNING", suspicious=True, user=username)
                log.event("auth.mfa.fail", "WARNING", suspicious=True, user=username, failed_count=cnt)
                raise HTTPException(401, "invalid_otp")
            amr.append("otp")
        db.reset_failures(username)
        login_limiter.reset((ip, username))
        log.event("auth.login.ok", "INFO", user=username, amr=amr, role=user["role"])
        return issue_tokens(username, user["role"], amr)

    @app.post("/auth/refresh", response_model=TokenPair)
    def refresh(data: RefreshIn):
        try:
            p = sec.decode_token(s, data.refresh_token, "refresh")
        except sec.TokenError as e:
            log.event("auth.refresh.fail", "WARNING", suspicious=e.suspicious, reason=e.code)
            raise HTTPException(401, e.code)
        row = db.get_refresh(p["jti"])
        if not row:
            log.event("auth.refresh.fail", "WARNING", suspicious=True, user=p["sub"], reason="unknown_jti")
            raise HTTPException(401, "invalid_token")
        if not db.revoke_refresh(p["jti"]):
            # повторне використання вже ротованого токена => можлива крадіжка, відкликаємо всю сесію
            db.revoke_family(row["family"])
            log.event("security.refresh.reuse", "ERROR", suspicious=True, user=p["sub"], family=row["family"])
            raise HTTPException(401, "refresh_reused")
        user = db.get_user(p["sub"])
        if not user:
            raise HTTPException(401, "user_not_found")
        log.event("auth.refresh.ok", "INFO", user=p["sub"])
        return issue_tokens(user["username"], user["role"], row["amr"].split(","), family=row["family"])

    @app.post("/auth/logout")
    def logout(data: LogoutIn, u: dict = Depends(current_user)):
        db.revoke_access(u["jti"], u["exp"])
        if data.refresh_token:
            try:
                p = sec.decode_token(s, data.refresh_token, "refresh")
                if p["sub"] == u["username"]:
                    db.revoke_family(p["fam"])
            except sec.TokenError:
                pass
        log.event("auth.logout", "INFO", user=u["username"])
        return {"logged_out": True}

    @app.get("/auth/me")
    def me(u: dict = Depends(current_user)):
        return {"username": u["username"], "role": u["role"], "amr": u["amr"], "mfa_enabled": u["mfa_enabled"],
                "exp": u["exp"], "expires_in": u["exp"] - int(time.time())}

    # ------------------------------------------------------------------ MFA (TOTP)
    @app.post("/auth/mfa/setup")
    def mfa_setup(u: dict = Depends(current_user)):
        if u["mfa_enabled"]:
            raise HTTPException(409, "mfa_already_enabled")
        secret = sec.new_totp_secret()
        db.set_totp_pending(u["username"], secret)
        uri = sec.totp_uri(secret, u["username"], s.totp_issuer)
        qr_b64 = None
        try:
            import qrcode
            buf = io.BytesIO()
            qrcode.make(uri).save(buf, format="PNG")
            qr_b64 = base64.b64encode(buf.getvalue()).decode()
        except ImportError:
            pass
        log.event("auth.mfa.setup", "INFO", user=u["username"])
        return {"secret": secret, "otpauth_uri": uri, "qr_png_base64": qr_b64,
                "next": "POST /auth/mfa/confirm з поточним кодом із застосунку-автентифікатора"}

    @app.post("/auth/mfa/confirm")
    def mfa_confirm(data: OtpIn, u: dict = Depends(current_user)):
        user = db.get_user(u["username"])
        if not user["totp_pending"]:
            raise HTTPException(400, "mfa_setup_not_started")
        step = sec.match_totp_step(user["totp_pending"], data.otp.strip())
        if step is None:
            log.event("auth.mfa.confirm.fail", "WARNING", user=u["username"])
            raise HTTPException(400, "invalid_otp")
        db.activate_totp(u["username"], user["totp_pending"], step)
        codes = sec.new_recovery_codes()
        db.store_recovery_codes(u["username"], [sec.hash_recovery_code(c) for c in codes])
        db.revoke_all_for_user(u["username"])  # старі сесії без MFA більше не оновлюються
        log.event("auth.mfa.enabled", "INFO", user=u["username"])
        return {"mfa_enabled": True, "recovery_codes": codes,
                "note": "Збережіть коди відновлення. Увійдіть повторно з OTP."}

    @app.post("/auth/mfa/disable")
    def mfa_disable(data: MfaDisableIn, u: dict = Depends(current_user)):
        user = db.get_user(u["username"])
        if not user["totp_secret"]:
            raise HTTPException(400, "mfa_not_enabled")
        if not sec.verify_password(data.password, user["pwd_hash"]) or not check_second_factor(user, data.otp):
            log.event("auth.mfa.disable.fail", "WARNING", suspicious=True, user=u["username"])
            raise HTTPException(401, "invalid_credentials")
        db.disable_totp(u["username"])
        log.event("auth.mfa.disabled", "WARNING", user=u["username"])
        return {"mfa_enabled": False}

    # ------------------------------------------------------------------ захищені ресурси
    @app.post("/api/echo")
    def echo_protected(e: EchoIn, u: dict = Depends(current_user)):
        log.event("api.echo", "INFO", user=u["username"], length=len(e.msg))
        return {"user": u["username"], "role": u["role"], "echo": e.msg}

    # ------------------------------------------------------------------ адміністрування
    @app.get("/admin/users")
    def admin_users(u: dict = Depends(require_admin)):
        return {"users": db.list_users()}

    @app.patch("/admin/users/{username}/role")
    def admin_set_role(username: str, data: RoleIn, u: dict = Depends(require_admin)):
        if not db.set_role(username, data.role):
            raise HTTPException(404, "user_not_found")
        db.revoke_all_for_user(username)
        log.event("admin.role.change", "WARNING", user=u["username"], target=username, role=data.role)
        return {"username": username, "role": data.role}

    @app.post("/admin/users/{username}/unlock")
    def admin_unlock(username: str, u: dict = Depends(require_admin)):
        if not db.get_user(username):
            raise HTTPException(404, "user_not_found")
        db.reset_failures(username)
        log.event("admin.user.unlock", "INFO", user=u["username"], target=username)
        return {"username": username, "unlocked": True}

    @app.get("/admin/logs")
    def admin_logs(event: str | None = None, level: str | None = None, user: str | None = None,
                   ip: str | None = None, since: str | None = None, until: str | None = None,
                   suspicious: bool | None = None, limit: int = Query(100, ge=1, le=1000),
                   u: dict = Depends(require_admin)):
        try:
            t_since, t_until = parse_time(since), parse_time(until)
        except ValueError:
            raise HTTPException(422, "bad_time_format")
        items = list(filter_events(iter_events(s.log_path), event=event, level=level, user=user, ip=ip,
                                   since=t_since, until=t_until, suspicious=suspicious))
        return {"count": len(items), "items": items[-limit:]}

    @app.get("/admin/logs/summary")
    def admin_logs_summary(since: str | None = None, u: dict = Depends(require_admin)):
        return summarize(filter_events(iter_events(s.log_path), since=parse_time(since)))

    return app


def _security_headers(request: Request, response) -> None:
    h = response.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/login" or request.url.path.startswith("/static/"):
        h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    else:
        h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        h["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


app = create_app()
