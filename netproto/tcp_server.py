"""Мінімальний протокол запит-відповідь поверх TCP (JSON Lines), у відкритому або TLS-режимі.

Формат: клієнт надсилає один JSON-об'єкт на рядок, сервер відповідає одним рядком.
  {"op": "ping"}                 -> {"ok": true, "op": "pong", "ts": ...}
  {"op": "echo", "msg": "..."}   -> {"ok": true, "echo": "..."}
  {"op": "time"}                 -> {"ok": true, "time": "...Z"}
  {"op": "bulk", "size": N}      -> далі клієнт надсилає N байтів; сервер відповідає {"ok": true, "received": N}

  python -m netproto.tcp_server --host 0.0.0.0 --port 9000
  python -m netproto.tcp_server --host 0.0.0.0 --port 9443 --tls
"""
import argparse
import asyncio
import json
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

CERT_DIR = Path(__file__).resolve().parents[1] / "server" / "certs"
MAX_LINE = 64 * 1024
MAX_BULK = 512 * 1024 * 1024


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    tls = writer.get_extra_info("ssl_object")
    info = f"{tls.version()} {tls.cipher()[0]}" if tls else "plain"
    print(f"[tcp] connect {peer} ({info})", flush=True)
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            if len(line) > MAX_LINE:
                resp = {"ok": False, "error": "line_too_long"}
            else:
                try:
                    req = json.loads(line)
                    op = req.get("op")
                    if op == "ping":
                        resp = {"ok": True, "op": "pong", "ts": time.time()}
                    elif op == "echo":
                        resp = {"ok": True, "echo": str(req.get("msg", ""))[:4096]}
                    elif op == "time":
                        resp = {"ok": True, "time": datetime.now(timezone.utc).isoformat()}
                    elif op == "bulk":
                        size = int(req.get("size", 0))
                        if not 0 < size <= MAX_BULK:
                            resp = {"ok": False, "error": "bad_size"}
                        else:
                            left = size
                            while left:
                                chunk = await reader.read(min(left, 1 << 20))
                                if not chunk:
                                    raise ConnectionError("eof during bulk")
                                left -= len(chunk)
                            resp = {"ok": True, "received": size}
                    else:
                        resp = {"ok": False, "error": "unknown_op"}
                except (ValueError, AttributeError):
                    resp = {"ok": False, "error": "bad_json"}
            writer.write((json.dumps(resp) + "\n").encode())
            await writer.drain()
    except (ConnectionError, ssl.SSLError, ValueError) as e:
        print(f"[tcp] {peer} error: {e}", flush=True)
    finally:
        writer.close()


def make_server_ctx(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5")
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(cert, key)
    return ctx


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cert", default=str(CERT_DIR / "server.crt"))
    ap.add_argument("--key", default=str(CERT_DIR / "server.key"))
    a = ap.parse_args()
    port = a.port or (9443 if a.tls else 9000)
    ctx = make_server_ctx(a.cert, a.key) if a.tls else None
    srv = await asyncio.start_server(handle, a.host, port, ssl=ctx, limit=MAX_LINE + 1)
    print(f"[tcp] {'TLS' if ctx else 'PLAIN'} server on {a.host}:{port}", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
