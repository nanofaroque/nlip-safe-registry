#!/usr/bin/env bash
# Isolated real-HTTP safety demo; no fixed ports or existing databases are touched.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
if [ "${KEEP:-0}" = "1" ]; then
  exec "$PY" examples/safety_demo.py --keep "$@"
fi
exec "$PY" examples/safety_demo.py "$@"
