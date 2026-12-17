#!/usr/bin/env bash
# One command from a clean clone:  ./scripts/check.sh
# Creates .venv, installs pinned tools, lints the contract, runs all tests.
# Needs Python 3.12+ and network access for pip. No keys, wallets, or accounts are created or needed.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
"$PY" - <<'PYV'
import sys
if sys.version_info < (3, 12):
    sys.exit(f"Python 3.12+ required, found {sys.version.split()[0]}")
PYV
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
.venv/bin/python scripts/build_psl.py --check
.venv/bin/genvm-lint check contracts/lookalike_registry.py
.venv/bin/python -m pytest -q tests
echo "OK: lint + tests passed"
