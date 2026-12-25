#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PY="python3"
if [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
elif ! command -v python3 >/dev/null 2>&1; then
  PY="python"
fi

echo "NETRECON // Starting Web Dashboard on port 8080 (0.0.0.0)"
exec "$PY" netrecon.py --web --web-host 0.0.0.0 --web-port 8080 "$@"
