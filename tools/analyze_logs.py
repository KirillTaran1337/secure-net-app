"""Аналіз журналу подій сервера з фільтрацією за типом події, рівнем, часом, користувачем та IP.

  python tools/analyze_logs.py                                   # зведення по всьому журналу
  python tools/analyze_logs.py --event auth --since 1h           # усі auth.* за останню годину
  python tools/analyze_logs.py --user alice --event auth.login.fail --show 20
  python tools/analyze_logs.py --suspicious --since "2026-12-11T10:00:00Z" --until "2026-12-11T12:00:00Z"
  python tools/analyze_logs.py --ip 10.10.0.66 --format jsonl > attacker.jsonl
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server.logquery import filter_events, iter_events, parse_time, summarize  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log", nargs="?", default="server/logs/app.jsonl")
    ap.add_argument("--event", help="тип події або префікс (auth, auth.login.fail, ratelimit, http.request...)")
    ap.add_argument("--level", choices=["INFO", "WARNING", "ERROR"])
    ap.add_argument("--user")
    ap.add_argument("--ip")
    ap.add_argument("--status", type=int, help="HTTP-статус (для http.request)")
    ap.add_argument("--since", help="ISO-час або відносний: 30m, 2h, 1d")
    ap.add_argument("--until")
    ap.add_argument("--suspicious", action="store_true", help="лише підозрілі події")
    ap.add_argument("--show", type=int, default=0, help="вивести останні N подій")
    ap.add_argument("--format", choices=["summary", "jsonl", "table"], default="summary")
    a = ap.parse_args()

    events = list(filter_events(iter_events(a.log), event=a.event, level=a.level, user=a.user, ip=a.ip,
                                since=parse_time(a.since), until=parse_time(a.until),
                                suspicious=True if a.suspicious else None, status=a.status))
    if a.format == "jsonl":
        for e in events:
            print(json.dumps(e, ensure_ascii=False))
        return
    if a.format == "table" or a.show:
        rows = events[-a.show:] if a.show else events
        for e in rows:
            extra = {k: v for k, v in e.items() if k not in ("ts", "level", "event", "ip", "user", "request_id")}
            print(f"{e['ts']}  {e['level']:<7} {e['event']:<24} ip={e.get('ip', '-'):<12} "
                  f"user={e.get('user', '-'):<8} {json.dumps(extra, ensure_ascii=False)}")
        if a.format == "table":
            return
        print()
    print(json.dumps(summarize(events), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
