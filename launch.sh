#!/usr/bin/env bash
# Launch script: runs the setup steps from README.md and starts the app.
#
#   cd  _PRG
#   cd SigTracker_eve
#   git pull https://github.com/dan179179179/SigTracker_eve.git
#   pip install -r requirements.txt
#   python build_sites.py
#   python app.py
#
# Usage:  ./launch.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Step 1: locate the project directory ---------------------------------
# The README assumes a layout of  <_PRG>/SigTracker_eve . If this script sits
# inside such a checkout we simply run in place; otherwise try to reproduce
# the README's "cd _PRG && cd SigTracker_eve" navigation relative to HERE.
if [ "$(basename "$HERE")" = "SigTracker_eve" ]; then
    PROJECT_DIR="$HERE"
elif [ -d "$HERE/_PRG/SigTracker_eve" ]; then
    PROJECT_DIR="$HERE/_PRG/SigTracker_eve"
else
    PROJECT_DIR="$HERE"
fi
echo "==> Project directory: $PROJECT_DIR"
cd "$PROJECT_DIR"

# --- Step 2: fetch latest code (best effort) -------------------------------
REMOTE="https://github.com/dan179179179/SigTracker_eve.git"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "==> git pull $REMOTE"
    if ! git pull "$REMOTE"; then
        echo "    (git pull failed — continuing with local copy)" >&2
    fi
else
    echo "==> Not a git repository, skipping git pull"
fi

# --- Step 3: install dependencies ------------------------------------------
PYTHON="${PYTHON:-python3}"
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python
echo "==> $PYTHON -m pip install -r requirements.txt"
"$PYTHON" -m pip install --disable-pip-version-check -r requirements.txt

# --- Step 4: build sites.json from the spreadsheet -------------------------
echo "==> $PYTHON build_sites.py"
"$PYTHON" build_sites.py

# --- Step 5: start the Flask app -------------------------------------------
echo "==> $PYTHON app.py  (http://localhost:${PORT:-5000})"
exec "$PYTHON" app.py
