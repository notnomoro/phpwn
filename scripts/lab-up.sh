#!/usr/bin/env bash
# Levanta el laboratorio y espera a que responda.
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
# Uso: scripts/lab-up.sh [servicio]   (servicio: lab | cleanup-off | request | no-lfi | hardened)
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo "falta docker" >&2
  exit 1
fi

services=("$@")
if [ ${#services[@]} -eq 0 ]; then
  services=(lab cleanup-off request no-lfi hardened)
fi

docker compose -f lab/docker-compose.yml up -d "${services[@]}"

declare -A ports=([lab]=8181 [cleanup-off]=8182 [request]=8184 [no-lfi]=8183 [hardened]=8185)
for service in "${services[@]}"; do
  port="${ports[$service]:-}"
  [ -n "$port" ] || continue
  for _ in $(seq 1 30); do
    if curl -fsS -m 2 "http://127.0.0.1:${port}/" >/dev/null 2>&1; then
      printf '%-12s http://127.0.0.1:%s/\n' "$service" "$port"
      break
    fi
    sleep 1
  done
done

cat <<'EOF'

Prueba rápida:
  python3 phpwn.py diagnose http://127.0.0.1:8181/
  python3 phpwn.py exploit  http://127.0.0.1:8181/ -c 'id'
  python3 phpwn.py diagnose http://127.0.0.1:8183/   # sin sink
  python3 phpwn.py exploit  http://127.0.0.1:8185/ --php 'echo 6*7;'   # hardened

Apagar: scripts/lab-down.sh
EOF
