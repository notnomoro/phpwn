#!/usr/bin/env bash
# Apaga el laboratorio y borra los contenedores.
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
set -euo pipefail

cd "$(dirname "$0")/.."
docker compose -f lab/docker-compose.yml down -v "$@"
