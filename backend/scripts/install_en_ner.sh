#!/usr/bin/env bash
# Installs the optional English NER backend (spaCy + en_core_web_trf, MIT).
# The model wheel on Hugging Face has no version in its file name, so it is downloaded
# and renamed to match the version inside (3.7.3) before installation.
set -euo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
URL="https://huggingface.co/spacy/en_core_web_trf/resolve/main/en_core_web_trf-any-py3-none-any.whl"
curl -sL -o "$TMP/en_core_web_trf-3.7.3-py3-none-any.whl" "$URL"
if command -v uv >/dev/null 2>&1; then
  uv pip install --python .venv/bin/python "spacy>=3.7.2,<3.8.0" "numpy<2" "scipy<1.14"
  uv pip install --python .venv/bin/python "$TMP/en_core_web_trf-3.7.3-py3-none-any.whl"
else
  .venv/bin/python -m pip install "spacy>=3.7.2,<3.8.0" "numpy<2" "scipy<1.14"
  .venv/bin/python -m pip install "$TMP/en_core_web_trf-3.7.3-py3-none-any.whl"
fi
.venv/bin/python -c "import spacy; spacy.load('en_core_web_trf'); print('en_core_web_trf OK')"
