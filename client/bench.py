"""Вимірювання продуктивності HTTP vs HTTPS і доступності сервісу під навантаженням.

  latency: python client/bench.py latency --url http://10.10.0.10:8080 --n 300 --mode new
           python client/bench.py latency --url https://10.10.0.10:8443 --ca server/certs/ca.crt --mode keepalive
  probe:   python client/bench.py probe --url https://10.10.0.10:8443 --ca ... --duration 15
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from collections import Counter

import requests


def pct(values: list[float], p: float) -> float:
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def latency(a) -> dict:
    https = a.url.startswith("https")
    sess = requests.Session() if a.mode == "keepalive" else None
    verify = a.ca if https else True
    payload = {"msg": "x" * a.size}
    lat: list[float] = []
    for _ in range(a.warmup):
        (sess or requests).post(a.url + "/echo", json=payload, verify=verify, timeout=10)
    t_all = time.perf_counter()
    for _ in range(a.n):
        t = time.perf_counter()
        r = (sess or requests).post(a.url + "/echo", json=payload, verify=verify, timeout=10)
        r.raise_for_status()
        lat.append((time.perf_counter() - t) * 1000)
    total = time.perf_counter() - t_all
    res = {"scheme": "HTTPS" if https else "HTTP", "mode": a.mode, "n": a.n, "payload_bytes": a.size,
           "mean_ms": round(statistics.mean(lat), 2), "p50_ms": round(pct(lat, 50), 2),
           "p95_ms": round(pct(lat, 95), 2), "p99_ms": round(pct(lat, 99), 2), "rps": round(a.n / total, 1)}
    print(json.dumps(res))
    return res


def probe(a) -> dict:
    """Легітимний клієнт: 1 запит кожні interval с; фіксує успішність і затримку."""
    s = requests.Session()
    verify = a.ca if a.url.startswith("https") else True
    stats, lat = Counter(), []
    stop = time.perf_counter() + a.duration
    while time.perf_counter() < stop:
        t = time.perf_counter()
        try:
            r = s.get(a.url + "/health", timeout=3, verify=verify)
            stats[r.status_code] += 1
            if r.ok:
                lat.append((time.perf_counter() - t) * 1000)
        except requests.RequestException as e:
            stats[type(e).__name__] += 1
        time.sleep(max(0.0, a.interval - (time.perf_counter() - t)))
    total = sum(stats.values())
    res = {"requests": total, "ok": stats.get(200, 0), "success_rate": round(stats.get(200, 0) / total * 100, 1),
           "status": {str(k): v for k, v in stats.items()},
           "p50_ms": round(pct(lat, 50), 2) if lat else None, "p95_ms": round(pct(lat, 95), 2) if lat else None}
    print(json.dumps(res))
    return res


def handshake(a) -> dict:
    """Окремо вимірює час TCP-з'єднання і TLS-рукостискання (n нових з'єднань)."""
    import socket
    import ssl
    from urllib.parse import urlparse
    u = urlparse(a.url)
    ctx = ssl.create_default_context(cafile=a.ca)
    tcp, tls = [], []
    for _ in range(a.n):
        t0 = time.perf_counter()
        raw = socket.create_connection((u.hostname, u.port), timeout=5)
        t1 = time.perf_counter()
        s = ctx.wrap_socket(raw, server_hostname=u.hostname)
        t2 = time.perf_counter()
        version, cipher = s.version(), s.cipher()[0]
        s.close()
        tcp.append((t1 - t0) * 1000)
        tls.append((t2 - t1) * 1000)
    res = {"n": a.n, "tcp_connect_p50_ms": round(pct(tcp, 50), 3), "tls_handshake_p50_ms": round(pct(tls, 50), 3),
           "tls_handshake_p95_ms": round(pct(tls, 95), 3), "version": version, "cipher": cipher}
    print(json.dumps(res))
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("handshake")
    h.add_argument("--url", required=True)
    h.add_argument("--ca", required=True)
    h.add_argument("--n", type=int, default=200)
    l = sub.add_parser("latency")
    l.add_argument("--url", required=True)
    l.add_argument("--ca")
    l.add_argument("--n", type=int, default=300)
    l.add_argument("--warmup", type=int, default=10)
    l.add_argument("--size", type=int, default=64, help="розмір повідомлення, байт")
    l.add_argument("--mode", choices=["new", "keepalive"], default="new",
                   help="new — нове з'єднання на кожен запит (з TLS-рукостисканням), keepalive — одне з'єднання")
    p = sub.add_parser("probe")
    p.add_argument("--url", required=True)
    p.add_argument("--ca")
    p.add_argument("--duration", type=float, default=15)
    p.add_argument("--interval", type=float, default=0.1)
    a = ap.parse_args()
    {"latency": latency, "probe": probe, "handshake": handshake}[a.cmd](a)


if __name__ == "__main__":
    main()
