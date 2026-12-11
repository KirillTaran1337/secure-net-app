"""Читання та фільтрація журналів (спільне для tools/analyze_logs.py і /admin/logs)."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

_REL = re.compile(r"^(\d+)([smhd])$")


def parse_time(value: str | None) -> datetime | None:
    """ISO-8601 ('2026-12-11T10:00:00Z', '2026-12-11 10:00') або відносний час ('15m', '2h', '1d')."""
    if not value:
        return None
    m = _REL.match(value.strip())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"s": timedelta(seconds=n), "m": timedelta(minutes=n), "h": timedelta(hours=n),
                 "d": timedelta(days=n)}[unit]
        return datetime.now(timezone.utc) - delta
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iter_events(path: Path | str) -> Iterator[dict]:
    """Читає поточний файл і ротовані копії (app.jsonl.5 ... app.jsonl) у хронологічному порядку."""
    path = Path(path)
    files = sorted(path.parent.glob(path.name + ".*"), key=lambda p: -int(p.suffix[1:]) if p.suffix[1:].isdigit() else 0)
    files.append(path)
    for f in files:
        if not f.exists():
            continue
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def _ts(e: dict) -> datetime:
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def filter_events(events: Iterable[dict], event: str | None = None, level: str | None = None,
                  user: str | None = None, ip: str | None = None, since: datetime | None = None,
                  until: datetime | None = None, suspicious: bool | None = None,
                  status: int | None = None) -> Iterator[dict]:
    """event — префікс типу події: 'auth' відповідає auth.login.ok, auth.login.fail, ..."""
    for e in events:
        if event and not (e.get("event") == event or e.get("event", "").startswith(event.rstrip(".") + ".")):
            continue
        if level and e.get("level") != level.upper():
            continue
        if user and e.get("user") != user:
            continue
        if ip and e.get("ip") != ip:
            continue
        if suspicious is not None and bool(e.get("suspicious")) != suspicious:
            continue
        if status is not None and e.get("status") != status:
            continue
        if since or until:
            t = _ts(e)
            if since and t < since:
                continue
            if until and t > until:
                continue
        yield e


def summarize(events: Iterable[dict]) -> dict:
    events = list(events)
    by_event = Counter(e.get("event") for e in events)
    by_level = Counter(e.get("level") for e in events)
    susp = [e for e in events if e.get("suspicious")]
    status = Counter(e.get("status") for e in events if e.get("event") == "http.request")
    return {
        "total": len(events),
        "period": [events[0]["ts"], events[-1]["ts"]] if events else None,
        "by_event": dict(by_event.most_common()),
        "by_level": dict(by_level),
        "http_status": {str(k): v for k, v in sorted(status.items(), key=lambda kv: str(kv[0]))},
        "suspicious_total": len(susp),
        "suspicious_by_ip": dict(Counter(e.get("ip") for e in susp).most_common(10)),
        "suspicious_by_user": dict(Counter(e.get("user") for e in susp if e.get("user")).most_common(10)),
        "failed_logins_by_user": dict(Counter(e.get("user") for e in events
                                              if e.get("event") == "auth.login.fail").most_common(10)),
    }
