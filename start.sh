#!/usr/bin/env bash
# Start SafeGate EDU: backend on :8000, frontend dev server on :5173.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x backend/.venv/bin/python ]; then
  echo "[setup] creating Python environment..."
  (cd backend && uv venv -q .venv && uv pip install -q -e ".[dev]" --python .venv/bin/python)
fi
if [ ! -f backend/models/injection_clf.joblib ]; then
  echo "[setup] training injection classifier..."
  (cd backend && .venv/bin/python -m safegate.injection_ml)
fi
if [ ! -d frontend/node_modules ]; then
  echo "[setup] installing frontend packages..."
  (cd frontend && npm install --silent)
fi

if ! curl -s http://localhost:11434/api/tags >/dev/null 2>&1; then
  echo "[warn] Ollama is not running. Start it with 'ollama serve', or run with SAFEGATE_LLM=mock ./start.sh"
fi

(cd backend && .venv/bin/uvicorn safegate.api:app --port 8000) &
BACK=$!
(cd frontend && npm run dev -- --port 5173) &
FRONT=$!
trap 'kill $BACK $FRONT 2>/dev/null' EXIT INT TERM
echo ""
echo "  SafeGate EDU →  http://localhost:5173   (API: http://localhost:8000/docs)"
echo ""
wait
