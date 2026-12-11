"""Крок 2: базовий НЕшифрований сервіс (HTTP). Лише echo — жодних облікових даних через відкритий канал."""
import time
import uuid

from fastapi import FastAPI, Request

from server.config import load_settings
from server.logger_setup import client_ip_var, get_logger, request_id_var
from server.models import EchoIn

settings = load_settings()
log = get_logger(settings.log_path)
app = FastAPI(title="Plain echo (HTTP)", docs_url=None, redoc_url=None)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    t1 = request_id_var.set(uuid.uuid4().hex[:16])
    t2 = client_ip_var.set(request.client.host if request.client else "unknown")
    start = time.perf_counter()
    try:
        response = await call_next(request)
        log.event("http.request", "INFO" if response.status_code < 400 else "WARNING", method=request.method,
                  path=request.url.path, status=response.status_code, scheme="http",
                  duration_ms=round((time.perf_counter() - start) * 1000, 2))
        return response
    finally:
        request_id_var.reset(t1)
        client_ip_var.reset(t2)


@app.get("/health")
def health():
    return {"status": "ok", "ts": int(time.time()), "tls": False}


@app.post("/echo")
def echo(e: EchoIn):
    return {"echo": e.msg}
