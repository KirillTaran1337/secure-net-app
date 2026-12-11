#!/usr/bin/env bash
# Фільтрація трафіку на сервері (iptables) — перший рівень захисту від флуду до застосунку.
#   - обмеження швидкості НОВИХ TCP-з'єднань з одного IP (hashlimit)
#   - обмеження кількості одночасних з'єднань з одного IP (connlimit)
#   - захист від SYN-flood (syncookies)
# Запуск у просторі імен сервера:  sudo ip netns exec srv bash infra/firewall.sh [on|off|status]
set -euo pipefail
PORTS="8443,9443"
CHAIN=SNA_PROTECT

case "${1:-on}" in
  on)
    sysctl -qw net.ipv4.tcp_syncookies=1 2>/dev/null || true
    iptables -N $CHAIN 2>/dev/null || iptables -F $CHAIN
    iptables -C INPUT -p tcp -m multiport --dports $PORTS -j $CHAIN 2>/dev/null \
      || iptables -I INPUT -p tcp -m multiport --dports $PORTS -j $CHAIN
    iptables -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    # > 30 одночасних з'єднань з одного IP -> відхилити
    iptables -A $CHAIN -p tcp --syn -m connlimit --connlimit-above 30 --connlimit-mask 32 \
      -j REJECT --reject-with tcp-reset
    # нові з'єднання: до 10/с з одного IP, сплеск 20; решту — відкидати
    iptables -A $CHAIN -p tcp --syn -m hashlimit --hashlimit-name sna_conn --hashlimit-mode srcip \
      --hashlimit-upto 10/second --hashlimit-burst 20 -j RETURN
    iptables -A $CHAIN -p tcp --syn -j DROP
    echo "Правила ввімкнено"
    ;;
  off)
    iptables -D INPUT -p tcp -m multiport --dports $PORTS -j $CHAIN 2>/dev/null || true
    iptables -F $CHAIN 2>/dev/null || true
    iptables -X $CHAIN 2>/dev/null || true
    echo "Правила вимкнено"
    ;;
  status)
    iptables -L $CHAIN -n -v
    ;;
esac
