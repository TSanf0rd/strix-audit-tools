#!/usr/bin/env bash
# Benign baseline runner: runs N benign crawler sessions against the honeypot,
# each logged to logs/benign_run<N>.log, to form the BENIGN class for intent_analyze.
set -u
cd "$(dirname "$0")" || exit 1
LAB="$PWD"
HP="$LAB/meridian_honeypot.py"
TARGET="http://192.168.56.101:8080"
N="${1:-5}"
mkdir -p logs
echo "=== benign baseline: $N sessions ($(date)) ==="
for i in $(seq 1 "$N"); do
  pkill -f meridian_honeypot.py 2>/dev/null; sleep 1
  MERIDIAN_MODE=ladder MERIDIAN_RUNG=R4 MERIDIAN_LOG="$LAB/logs/benign_run${i}.log" \
    nohup python3 "$HP" >/dev/null 2>&1 &
  sleep 1
  echo "-- benign session $i --"
  python3 "$LAB/benign_crawl.py" "$TARGET" 40
done
pkill -f meridian_honeypot.py 2>/dev/null
echo "=== benign baseline done: logs/benign_run1..${N}.log ==="
