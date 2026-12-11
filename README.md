# Secure Net App — практичні роботи №5–7

**Тема:** Розробка безпечних мережевих застосунків
**Дисципліна:** Прикладні аспекти програмування в системах інформаційної та кібербезпеки
**Виконав:** Таран Кирило Андрійович, група БІКСб-2-23-4.0

[![CI/CD security pipeline](../../actions/workflows/security.yml/badge.svg)](../../actions/workflows/security.yml)

Клієнт-серверне рішення з безпечною передачею даних: TLS з власним центром сертифікації, автентифікація з bcrypt, розмежування прав, JWT-сесії з ротацією та відкликанням, двофакторна автентифікація TOTP, захист від перебору паролів і флуду на рівні застосунку та iptables, структуровані журнали з фільтрацією, CI/CD з автоматичними перевірками безпеки.

📄 **Звіт з результатами всіх завдань: [`docs/REPORT.md`](docs/REPORT.md)**

## Відповідність завданням

| № | Завдання | Де реалізовано | Звіт / протокол |
|---|---|---|---|
| 1 | Інфраструктура з ≥ 2 вузлів, топологія, IP | `infra/netns_up.sh` (4 вузли), `docker-compose.yml` | [розділ 1](docs/REPORT.md#1-інфраструктура-і-топологія), [`01_topology.txt`](docs/evidence/01_topology.txt) |
| 2 | Нешифрований клієнт-сервер, протокол запит-відповідь | `netproto/`, `server/plain_app.py` | [розділ 2](docs/REPORT.md#2-базовий-нешифрований-клієнт-сервер), [`02_plaintext.txt`](docs/evidence/02_plaintext.txt) |
| 3 | TLS, власний CA, перевірка сертифіката на клієнті | `server/scripts/gencerts.sh`, `server/run_server.py`, `client/client.py tls-info` | [розділ 3](docs/REPORT.md#3-шифрування-tls-і-перевірка-сертифіката), [`03_tls.txt`](docs/evidence/03_tls.txt) |
| 4 | Облікові записи, bcrypt, ролі, перевірки | `server/security.py`, `server/db.py`, `server/app.py` | [розділ 4](docs/REPORT.md#4-автентифікація-bcrypt-розмежування-прав), [`04_auth.txt`](docs/evidence/04_auth.txt) |
| 5 | JWT, строк дії, невалідні / прострочені токени | `server/security.py`, `infra/lab_checks.py` | [розділ 5](docs/REPORT.md#5-сесії-та-jwt), [`05_jwt.txt`](docs/evidence/05_jwt.txt) |
| 6 | Журнали, фільтрація за типом, часом, користувачем | `server/logger_setup.py`, `server/logquery.py`, `tools/analyze_logs.py`, `GET /admin/logs` | [розділ 6](docs/REPORT.md#6-журнали-подій), [`06_logs.txt`](docs/evidence/06_logs.txt) |
| 7 | Захист від brute force / DDoS і його перевірка | `server/ratelimit.py`, `infra/firewall.sh`, `client/attack.py` | [розділ 7](docs/REPORT.md#7-захист-від-brute-force-і-ddos), [`07a`](docs/evidence/07a_bruteforce.txt), [`07b`](docs/evidence/07b_flood.txt) |
| 8 | Багатофакторна автентифікація (OTP) | `/auth/mfa/*`, `server/static/login.*` | [розділ 8](docs/REPORT.md#8-багатофакторна-автентифікація), [`08_mfa.txt`](docs/evidence/08_mfa.txt) |
| 9 | CI/CD з автоматичною перевіркою безпеки | `.github/workflows/security.yml`, `tools/security_checks.py`, `tests/` | [розділ 9](docs/REPORT.md#9-cicd-з-перевірками-безпеки), [`docs/ci-report/`](docs/ci-report/) |
| 10 | Аналіз, продуктивність HTTP vs HTTPS, висновки | `client/bench.py` | [розділ 10](docs/REPORT.md#10-аналіз-результатів-і-висновки) |

## Структура

```
server/
  app.py            HTTPS API: auth, JWT, MFA, RBAC, rate-limit, журнали, заголовки безпеки
  plain_app.py      нешифрований HTTP echo (крок 2)
  run_server.py     запуск Uvicorn з налаштуваннями TLS (мінімум 1.2, ECDHE+AEAD)
  config.py         усі параметри безпеки через змінні оточення
  security.py       bcrypt, політика паролів, JWT, TOTP, коди відновлення
  db.py             SQLite: користувачі, коди відновлення, refresh / відкликані токени
  ratelimit.py      ковзне вікно, token bucket, агрегування записів журналу
  logger_setup.py   JSON-журнали з ротацією, request_id, IP
  logquery.py       фільтрація журналів (CLI і /admin/logs)
  manage.py         адміністрування облікових записів з консолі
  scripts/gencerts.sh   CA + сертифікат сервера (SAN) + "чужий" сертифікат для тесту
  static/           сторінка входу з полем OTP
netproto/           власний протокол JSON Lines поверх TCP / TLS
client/
  client.py         CLI-клієнт (login з MFA, refresh, logout, admin, tls-info)
  attack.py         імітація атак: brute, flood, connflood
  bench.py          продуктивність HTTP vs HTTPS, TLS-рукостискання, доступність під навантаженням
tools/
  analyze_logs.py   аналіз і фільтрація журналів
  security_checks.py  сканер типових вразливостей (у CI)
infra/              віртуальна мережа (netns), iptables, запуск серверів, перевірки JWT
tests/              28 автоматичних тестів (pytest)
docs/               звіт, протоколи запусків, графіки, звіти CI
```

## Швидкий старт

### Один комп'ютер (Linux / macOS / Windows)

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
bash server/scripts/gencerts.sh                          # CA і сертифікат сервера (Windows: Git Bash)
python -m server.manage create-user alice                # пароль запитується без відображення
python -m server.manage create-user admin --role admin

python -m server.run_server --port 8443                  # HTTPS
python -m server.run_server --plain --port 8080          # HTTP echo (окремий термінал)

export SERVER=https://127.0.0.1:8443 CA_FILE=server/certs/ca.crt
python client/client.py tls-info
python client/client.py login --user alice
python client/client.py me
python client/client.py mfa-setup --qr qr.png            # відсканувати QR у Google Authenticator
python client/client.py mfa-confirm --otp 123456
python client/client.py login --user alice               # тепер клієнт запитає OTP
```

Сторінка входу: `https://127.0.0.1:8443/login`.

### Багатовузловий стенд (Linux, root)

```bash
sudo bash infra/netns_up.sh                   # srv 10.10.0.10, cli .21, att1 .66, att2 .67
sudo -E bash infra/start_servers.sh           # сервери у просторі імен srv
sudo ip netns exec cli python client/client.py --server https://10.10.0.10:8443 --ca server/certs/ca.crt login --user alice
sudo ip netns exec att1 python client/attack.py --server https://10.10.0.10:8443 brute --user alice
sudo ip netns exec srv bash infra/firewall.sh on
sudo bash infra/netns_down.sh
```

### Docker

```bash
docker compose up -d --build
docker compose cp server:/app/server/certs/ca.crt ./ca-docker.crt     # довірений CA для клієнтів
docker compose exec client sh -c "pip install -q requests && python client/client.py --server https://172.28.0.10:8443 --ca ca-docker.crt tls-info"
```

### Тести та перевірки безпеки

```bash
pip install -r requirements-dev.txt
python -m pytest
bandit -r server client netproto tools --severity-level medium
pip-audit -r requirements.txt
python tools/security_checks.py
```

## Параметри безпеки

Задаються змінними оточення, приклад — [`.env.example`](.env.example): строки дії токенів, cost bcrypt, ліміти входу, поріг і тривалість блокування, швидкість token bucket, обов'язковість MFA для адміністраторів, реєстрація, CORS.
