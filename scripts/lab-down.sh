#!/usr/bin/env bash
# Apaga el laboratorio y borra los contenedores.
set -euo pipefail

cd "$(dirname "$0")/.."
docker compose -f lab/docker-compose.yml down -v "$@"
