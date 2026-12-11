"""Клієнт протоколу JSON Lines (див. tcp_server.py) з перевіркою сертифіката сервера.

  python -m netproto.tcp_client --host 10.10.0.10 echo "hello"
  python -m netproto.tcp_client --host 10.10.0.10 --tls --ca server/certs/ca.crt echo "hello"
  python -m netproto.tcp_client --host 10.10.0.10 --tls --ca server/certs/ca.crt info
  python -m netproto.tcp_client --host 10.10.0.10 --tls --ca server/certs/ca.crt bulk --mb 50
"""
import argparse
import json
import socket
import ssl
import sys
import time


def make_client_ctx(ca: str | None) -> ssl.SSLContext:
    # create_default_context: CERT_REQUIRED + check_hostname=True (перевірка ланцюжка і SAN)
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def connect(host: str, port: int, tls: bool, ca: str | None, server_name: str | None):
    t0 = time.perf_counter()
    raw = socket.create_connection((host, port), timeout=10)
    t_tcp = time.perf_counter() - t0
    if not tls:
        return raw, {"tcp_ms": t_tcp * 1000}
    ctx = make_client_ctx(ca)
    t1 = time.perf_counter()
    s = ctx.wrap_socket(raw, server_hostname=server_name or host)
    t_tls = time.perf_counter() - t1
    return s, {"tcp_ms": t_tcp * 1000, "tls_handshake_ms": t_tls * 1000}


def request(sock, obj: dict) -> dict:
    sock.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return json.loads(buf)


def tls_info(sock: ssl.SSLSocket) -> dict:
    cert = sock.getpeercert()
    return {
        "version": sock.version(),
        "cipher": sock.cipher()[0],
        "subject": dict(x[0] for x in cert["subject"]),
        "issuer": dict(x[0] for x in cert["issuer"]),
        "san": [f"{t}:{v}" for t, v in cert.get("subjectAltName", ())],
        "not_after": cert["notAfter"],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--ca", help="файл кореневого сертифіката CA для перевірки сервера")
    ap.add_argument("--server-name", help="очікуване ім'я/IP у сертифікаті (за замовчуванням --host)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("echo")
    e.add_argument("msg")
    sub.add_parser("ping")
    sub.add_parser("time")
    sub.add_parser("info")
    b = sub.add_parser("bulk")
    b.add_argument("--mb", type=int, default=50)
    a = ap.parse_args()
    port = a.port or (9443 if a.tls else 9000)

    try:
        sock, timing = connect(a.host, port, a.tls, a.ca, a.server_name)
    except ssl.SSLCertVerificationError as err:
        print(f"TLS VERIFY FAILED: {err.verify_message} ({err.reason})")
        sys.exit(2)
    with sock:
        if a.tls:
            print("TLS:", json.dumps(tls_info(sock), ensure_ascii=False))
        print("timing:", {k: round(v, 3) for k, v in timing.items()})
        if a.cmd == "echo":
            print(request(sock, {"op": "echo", "msg": a.msg}))
        elif a.cmd in ("ping", "time"):
            print(request(sock, {"op": a.cmd}))
        elif a.cmd == "bulk":
            size = a.mb * 1024 * 1024
            block = b"\0" * (1 << 20)
            t0 = time.perf_counter()
            sock.sendall((json.dumps({"op": "bulk", "size": size}) + "\n").encode())
            for _ in range(a.mb):
                sock.sendall(block)
            buf = b""
            while not buf.endswith(b"\n"):
                buf += sock.recv(4096)
            dt = time.perf_counter() - t0
            print(json.loads(buf), f"throughput={a.mb / dt:.1f} MB/s time={dt:.3f}s")


if __name__ == "__main__":
    main()
