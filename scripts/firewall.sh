#!/usr/bin/env bash
# Мережевий фільтр для сервера (iptables, Linux, root): обмеження TCP-з'єднань на порти застосунку.
#   sudo scripts/firewall.sh up | down | status
# Правила (ланцюжок SNA_GUARD):
#   1) не більше 20 одночасних з'єднань з однієї IP (connlimit)          → REJECT tcp-reset
#   2) не більше 20 нових з'єднань/с з однієї IP (hashlimit, burst 40)   → DROP
set -euo pipefail
PORTS="${SNA_PORTS:-8000,8443}"
IPT="${IPT:-iptables}"

up() {
  $IPT -N SNA_GUARD 2>/dev/null || $IPT -F SNA_GUARD
  $IPT -A SNA_GUARD -p tcp --syn -m connlimit --connlimit-above 20 --connlimit-mask 32 \
       -m comment --comment "max 20 concurrent per IP" -j REJECT --reject-with tcp-reset
  $IPT -A SNA_GUARD -p tcp --syn -m hashlimit --hashlimit-name sna_syn --hashlimit-mode srcip \
       --hashlimit-above 20/second --hashlimit-burst 40 -m comment --comment "max 20 new/s per IP" -j DROP
  $IPT -A SNA_GUARD -j RETURN
  $IPT -C INPUT -p tcp -m multiport --dports "$PORTS" -j SNA_GUARD 2>/dev/null || \
    $IPT -I INPUT -p tcp -m multiport --dports "$PORTS" -j SNA_GUARD
  echo "SNA_GUARD увімкнено для портів $PORTS"
}

down() {
  $IPT -D INPUT -p tcp -m multiport --dports "$PORTS" -j SNA_GUARD 2>/dev/null || true
  $IPT -F SNA_GUARD 2>/dev/null || true
  $IPT -X SNA_GUARD 2>/dev/null || true
  echo "SNA_GUARD вимкнено"
}

status() { $IPT -vnL SNA_GUARD --line-numbers 2>/dev/null || echo "SNA_GUARD не налаштовано"; }

case "${1:-status}" in up) up ;; down) down ;; status) status ;; *) echo "up|down|status"; exit 1 ;; esac
