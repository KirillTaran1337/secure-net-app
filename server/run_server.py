"""Запуск сервера.

  HTTPS:  python -m server.run_server --host 0.0.0.0 --port 8443
  HTTP:   python -m server.run_server --plain --host 0.0.0.0 --port 8080
"""
import argparse
import ssl

import uvicorn

from server.config import BASE_DIR

CERT_DIR = BASE_DIR / "certs"
# Лише ECDHE (Perfect Forward Secrecy) + AEAD-шифри для TLS 1.2; TLS 1.3 має власний безпечний набір.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!RC4:!3DES:!SHA1"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--plain", action="store_true", help="нешифрований HTTP (лише echo, крок 2)")
    ap.add_argument("--cert", default=str(CERT_DIR / "server.crt"))
    ap.add_argument("--key", default=str(CERT_DIR / "server.key"))
    ap.add_argument("--tls-min", choices=["1.2", "1.3"], default="1.2")
    a = ap.parse_args()

    if a.plain:
        cfg = uvicorn.Config("server.plain_app:app", host=a.host, port=a.port or 8080,
                             log_level="warning", access_log=False, server_header=False)
    else:
        cfg = uvicorn.Config("server.app:app", host=a.host, port=a.port or 8443, ssl_certfile=a.cert,
                             ssl_keyfile=a.key, log_level="warning", access_log=False, server_header=False)
        cfg.load()
        ctx: ssl.SSLContext = cfg.ssl
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if a.tls_min == "1.3" else ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(TLS12_CIPHERS)
        ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE
    print(f"[server] {'HTTP' if a.plain else 'HTTPS (TLS>=' + a.tls_min + ')'} on {a.host}:{cfg.port}")
    uvicorn.Server(cfg).run()


if __name__ == "__main__":
    main()
