#!/usr/bin/env bash
# Віртуальна мережа з 4 вузлів на одному Linux-хості (network namespaces + bridge).
# Кожен вузол має власний мережевий стек, інтерфейс eth0 та окрему IP-адресу.
#
#   10.10.0.0/24, міст br-lab (шлюз 10.10.0.1)
#   srv   10.10.0.10   сервер (HTTP :8080, HTTPS :8443, TCP :9000, TCP+TLS :9443)
#   cli   10.10.0.21   легітимний клієнт
#   att1  10.10.0.66   "атакуючий" вузол 1
#   att2  10.10.0.67   "атакуючий" вузол 2
#
# Запуск: sudo bash infra/netns_up.sh [затримка_мс]   (наприклад 2 — імітація затримки мережі через netem)
set -euo pipefail
DELAY_MS="${1:-0}"
declare -A NODES=([srv]=10.10.0.10 [cli]=10.10.0.21 [att1]=10.10.0.66 [att2]=10.10.0.67)

ip link add br-lab type bridge 2>/dev/null || true
ip addr add 10.10.0.1/24 dev br-lab 2>/dev/null || true
ip link set br-lab up

for ns in "${!NODES[@]}"; do
  addr=${NODES[$ns]}
  ip netns add "$ns" 2>/dev/null || true
  ip link add "v-$ns" type veth peer name eth0 netns "$ns" 2>/dev/null || true
  ip link set "v-$ns" master br-lab up
  ip -n "$ns" link set lo up
  ip -n "$ns" addr add "$addr/24" dev eth0 2>/dev/null || true
  ip -n "$ns" link set eth0 up
  ip -n "$ns" route add default via 10.10.0.1 2>/dev/null || true
  if [[ "$DELAY_MS" != "0" ]]; then
    ip netns exec "$ns" tc qdisc replace dev eth0 root netem delay "${DELAY_MS}ms" || echo "netem недоступний"
  fi
done

echo "Топологія:"
for ns in srv cli att1 att2; do
  printf "  %-5s %s\n" "$ns" "$(ip -n "$ns" -4 -o addr show dev eth0 | awk '{print $4}')"
done
ip netns exec cli ping -c 1 -W 1 10.10.0.10 >/dev/null && echo "cli -> srv: зв'язок є"
