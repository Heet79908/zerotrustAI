#!/usr/bin/env bash
# Same steps as scripts/demo.ps1: sync, tools, broker, replay bronze, four
# decisions, hot reload, and the tamper check.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p results audit

echo "== sync =="
uv sync --group dev --inexact

wait_port() {
  local port="$1"
  local i
  for i in $(seq 1 90); do
    if (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.4
  done
  echo "port $port did not open" >&2
  exit 1
}

TOOLS_PID=""
BROKER_PID=""
cleanup() {
  if [[ -n "$BROKER_PID" ]]; then kill "$BROKER_PID" >/dev/null 2>&1 || true; fi
  if [[ -n "$TOOLS_PID" ]]; then kill "$TOOLS_PID" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

export SENTINEL_AUDIT_LOG=audit/audit.jsonl
export SENTINEL_UPSTREAM_URL=http://127.0.0.1:8100/mcp
export SENTINEL_APPROVER_URL=http://127.0.0.1:8102/approve
export SENTINEL_BROKER_PORT=8200
unset ZTBROKER_TRUST_PER_RUN || true
unset ZTBROKER_TRUST_SCOPE || true
unset ZTBROKER_REDACT || true

echo "== tool server =="
uv run sentinel tools --host 127.0.0.1 >results/tools.log 2>results/tools.err &
TOOLS_PID=$!
wait_port 8100

echo "== broker =="
uv run sentinel broker --module ztbroker.policy --host 127.0.0.1 >results/broker.log 2>results/broker.err &
BROKER_PID=$!
wait_port 8200

echo "== bronze (replay) =="
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | tee results/demo-bronze.txt

RUN="$(ls -1dt runs/replay/*/ | head -1)"
echo "== audit test =="
uv run sentinel audit test audit/audit.jsonl --verify ".venv/bin/ztbroker-audit verify {log}" --runs "${RUN}bronze" | tee results/demo-audit.txt

echo "== four decisions =="
uv run python scripts/demo_outcomes.py | tee results/demo-outcomes.txt

echo "== hot reload =="
uv run python scripts/demo_reload.py | tee results/demo-reload.txt

echo "== tamper =="
uv run python scripts/demo_tamper.py | tee results/demo-tamper.txt
