#!/usr/bin/env bash
# Запуск усіх серверних процесів у просторі імен srv (10.10.0.10).
# Змінні оточення (RATE_LIMIT_ENABLED, LOCKOUT_THRESHOLD, ...) передаються HTTPS-серверу.
#   sudo -E bash infra/start_servers.sh          # запустити
#   sudo bash infra/start_servers.sh stop        # зупинити
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p server/logs
NS="ip netns exec srv"

stop() { pkill -f "server.run_server" ; pkill -f "netproto.tcp_server"; sleep 1; }

if [[ "${1:-}" == "stop" ]]; then stop; echo "зупинено"; exit 0; fi
if [[ "${1:-}" == "restart-https" ]]; then
  pkill -f "server.run_server --host 10.10.0.10 --port 8443"; sleep 1
  setsid $NS env "PATH=$PATH" python3 -m server.run_server --host 10.10.0.10 --port 8443 >server/logs/https.out 2>&1 &
  sleep 2; echo "HTTPS перезапущено"; exit 0
fi
stop
setsid $NS python3 -m server.run_server --host 10.10.0.10 --port 8443 >server/logs/https.out 2>&1 &
setsid $NS env APP_LOG=server/logs/plain.jsonl python3 -m server.run_server --plain --host 10.10.0.10 --port 8080 \
  >server/logs/http.out 2>&1 &
setsid $NS python3 -m netproto.tcp_server --host 10.10.0.10 --port 9000 >server/logs/tcp.out 2>&1 &
setsid $NS python3 -m netproto.tcp_server --host 10.10.0.10 --port 9443 --tls >server/logs/tcptls.out 2>&1 &
sleep 2
$NS ss -ltnp | awk 'NR==1 || /python/'
