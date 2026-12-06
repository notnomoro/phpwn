#!/usr/bin/env bash
# Lo que corre la CI, en local.
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
set -euo pipefail

cd "$(dirname "$0")/.."

python3 -m compileall -q src phpwn.py
python3 -m unittest discover -s tests -v

if command -v ruff >/dev/null 2>&1; then
  ruff check --select E,F,W,B --ignore E501,E731 src phpwn.py tests scripts
fi
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck scripts/*.sh
fi
