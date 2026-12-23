#!/usr/bin/env bash
set -euo pipefail

IPSET_V4="${IPSET_V4:-ai_fw_v4}"
IPSET_V6="${IPSET_V6:-ai_fw_v6}"

echo "[*] Creating dual-stack ipset tables (${IPSET_V4}, ${IPSET_V6})..."
sudo ipset create "${IPSET_V4}" hash:ip family inet timeout 3600 -exist
sudo ipset create "${IPSET_V6}" hash:ip family inet6 timeout 3600 -exist

echo "[*] Binding ipset rules to iptables / ip6tables (idempotent)..."
sudo iptables -C INPUT -m set --match-set "${IPSET_V4}" src -j DROP 2>/dev/null \
  || sudo iptables -I INPUT 1 -m set --match-set "${IPSET_V4}" src -j DROP

sudo ip6tables -C INPUT -m set --match-set "${IPSET_V6}" src -j DROP 2>/dev/null \
  || sudo ip6tables -I INPUT 1 -m set --match-set "${IPSET_V6}" src -j DROP

echo "[+] AI Firewall kernel tables ready."
sudo ipset list -n
