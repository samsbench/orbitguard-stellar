#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="python3"
if [ -x "$ROOT_DIR/../.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/../.venv/bin/python"
elif [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
fi

echo "=== OrbitGuard End-to-End Verification ==="
"$PYTHON_BIN" -m pytest -v

echo ""
echo "=== Starting OrbitGuard Spend Proxy & Live Telemetry Dashboard ==="
echo "Open http://127.0.0.1:8787 (Ctrl+C to stop)"
exec "$PYTHON_BIN" -m orbitguard.server --host 127.0.0.1 --port 8787
