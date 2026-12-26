#!/usr/bin/env bash
# Step 2b.8 live rehearsal: run each red-team campaign over real sockets against the demo bank, correlate what
# BankShield detected, and write attacks/results/live_vs_event.md beside the event-level baseline.
#
# Preconditions: deploy/linux/setup.sh has run, and deploy/linux/start.sh has the backend (:8000) and the demo bank
# (:8100, VULNERABLE) up. Run from anywhere; paths are resolved from this script's location.
#
#   bash attacks/live_rehearsal.sh            # all campaigns C1..C6
#   bash attacks/live_rehearsal.sh C1 C3      # a subset
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$ROOT/backend/.venv/bin/python"
ACC="$ROOT/attacks/out/live.json"
OUT="$ROOT/attacks/results/live_vs_event.md"
BANK="http://127.0.0.1:8100"
# Attacker source addresses. 127.0.0.1 is deliberately excluded: the demo bank delivers its events to BankShield
# from 127.0.0.1, so keeping it out of the attack pool means an IPS block on an attacker IP can never cut off the
# event feed. All campaigns work with three distinct loopback sources (C5 needs two far-apart ones).
SRC_IPS=(127.0.0.2 127.0.0.3 127.0.0.4)
CAMPAIGNS=("$@")
if [ ${#CAMPAIGNS[@]} -eq 0 ]; then CAMPAIGNS=(C1 C2 C3 C4 C5 C6); fi

cd "$ROOT"
[ -x "$PY" ] || { echo "No venv at $PY - run deploy/linux/setup.sh first." >&2; exit 1; }

echo "== preflight: services must be up =="
curl -fsS http://127.0.0.1:8000/health >/dev/null || { echo "BankShield :8000 is down - run deploy/linux/start.sh" >&2; exit 1; }
health=$(curl -fsS "$BANK/health") || { echo "Demo bank :8100 is down - run deploy/linux/start.sh" >&2; exit 1; }
echo "$health" | grep -q 'vulnerable' || { echo "Demo bank is not in VULNERABLE mode; attacks need DEMOBANK_HARDENED=false." >&2; exit 1; }
echo "  BankShield up, demo bank up and vulnerable."

rm -f "$ACC"
mkdir -p "$ROOT/attacks/results"

for cid in "${CAMPAIGNS[@]}"; do
  echo
  echo "== $cid =="
  echo "-- reset (clear events + reseed both databases) --"
  bash "$ROOT/deploy/linux/reset.sh"
  echo "-- attack --"
  "$PY" -m attacks.run --campaigns "$cid" --target "$BANK" --source-ips "${SRC_IPS[@]}"
  run_dir="$(ls -1dt "$ROOT"/attacks/out/${cid}_* 2>/dev/null | head -n1)"
  [ -n "$run_dir" ] || { echo "No output dir for $cid" >&2; exit 1; }
  echo "-- correlate ($run_dir) --"
  "$PY" -m attacks.correlate --run "$run_dir" --accumulate "$ACC"
done

echo
echo "== render comparison =="
"$PY" -m attacks.correlate --emit "$ACC" --out "$OUT"
echo "Done. See $OUT"
