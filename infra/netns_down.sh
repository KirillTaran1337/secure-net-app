#!/usr/bin/env bash
# Видалення віртуальної мережі, створеної netns_up.sh
for ns in srv cli att1 att2; do
  ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
  ip netns del "$ns" 2>/dev/null || true
  ip link del "v-$ns" 2>/dev/null || true
done
ip link del br-lab 2>/dev/null || true
echo "Мережу видалено"
