"""Базовий сканер типових вразливостей конфігурації та коду (запускається в CI).

Перевірки:
  SC01  приватні ключі / секрети у файлах репозиторію
  SC02  вимкнена перевірка TLS-сертифіката (verify=False, CERT_NONE) у робочому коді
  SC03  CORS з allow_origins=["*"] разом із credentials
  SC04  мінімальна версія TLS не нижче 1.2
  SC05  bcrypt cost >= 12 за замовчуванням
  SC06  JWT: дозволений лише один алгоритм, обов'язкові exp/aud/iss
  SC07  небезпечні функції: eval/exec/pickle.loads/yaml.load/shell=True
  SC08  захист від перебору ввімкнено за замовчуванням
Код виходу 1, якщо знайдено хоча б одну проблему рівня HIGH.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE_DIRS = ["server", "client", "netproto", "tools"]
SKIP_PARTS = {".git", "__pycache__", "certs", "data", "logs", ".venv", "venv", "node_modules"}
findings: list[dict] = []


def add(rule, severity, file, line, msg):
    findings.append({"rule": rule, "severity": severity, "file": str(file), "line": line, "message": msg})


def files(exts):
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in exts and not (set(p.relative_to(ROOT).parts) & SKIP_PARTS):
            yield p


def scan_secrets():
    pat = [(re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "приватний ключ у репозиторії"),
           (re.compile(r"(?i)(jwt_secret|api_key|password)\s*=\s*['\"][^'\"]{8,}['\"]"), "жорстко заданий секрет"),
           (re.compile(r"ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}"), "токен хмарного сервісу")]
    for p in files({".py", ".sh", ".yml", ".yaml", ".json", ".env", ".txt", ".md", ".key", ".pem"}):
        if p.name == "security_checks.py" or "tests" in p.parts:
            continue
        for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            for rx, msg in pat:
                if rx.search(line):
                    add("SC01", "HIGH", p.relative_to(ROOT), i, msg)


def scan_code():
    rules = [
        ("SC02", "HIGH", re.compile(r"verify\s*=\s*False(?!\s*if)|CERT_NONE|check_hostname\s*=\s*False"),
         "вимкнено перевірку сертифіката"),
        ("SC03", "HIGH", re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"), "CORS дозволяє будь-яке джерело"),
        ("SC07", "HIGH", re.compile(r"\beval\(|\bexec\(|pickle\.loads|yaml\.load\((?!.*SafeLoader)|shell\s*=\s*True"),
         "небезпечна функція"),
    ]
    for d in CODE_DIRS:
        for p in (ROOT / d).rglob("*.py"):
            if p.name == "security_checks.py":
                continue
            for i, line in enumerate(p.read_text().splitlines(), 1):
                if line.strip().startswith("#"):
                    continue
                for rule, sev, rx, msg in rules:
                    if rx.search(line):
                        add(rule, sev, p.relative_to(ROOT), i, msg)


def scan_config():
    run = (ROOT / "server/run_server.py").read_text()
    if "TLSVersion.TLSv1_2" not in run and "TLSVersion.TLSv1_3" not in run:
        add("SC04", "HIGH", "server/run_server.py", 0, "не задано minimum_version для TLS")
    cfg = (ROOT / "server/config.py").read_text()
    m = re.search(r'"BCRYPT_ROUNDS",\s*(\d+)', cfg)
    if not m or int(m.group(1)) < 12:
        add("SC05", "MEDIUM", "server/config.py", 0, "bcrypt cost < 12")
    if not re.search(r'"RATE_LIMIT_ENABLED",\s*True', cfg):
        add("SC08", "MEDIUM", "server/config.py", 0, "rate-limit вимкнено за замовчуванням")
    sec = (ROOT / "server/security.py").read_text()
    if "algorithms=[s.jwt_alg]" not in sec or not all(c in sec for c in ('"exp"', '"aud"', '"iss"')):
        add("SC06", "HIGH", "server/security.py", 0, "JWT: не зафіксовано алгоритм або обов'язкові claims")


def main():
    scan_secrets()
    scan_code()
    scan_config()
    report = {"checks": ["SC01", "SC02", "SC03", "SC04", "SC05", "SC06", "SC07", "SC08"], "findings": findings,
              "high": sum(f["severity"] == "HIGH" for f in findings)}
    out = ROOT / "security-checks.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"Перевірок: {len(report['checks'])}, знахідок: {len(findings)} (HIGH: {report['high']})")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']} {f['file']}:{f['line']} — {f['message']}")
    sys.exit(1 if report["high"] else 0)


if __name__ == "__main__":
    main()
