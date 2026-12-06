# Levanta el laboratorio y espera a que responda.
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
# Uso: scripts\lab-up.ps1 [servicio ...]   (servicio: lab | cleanup-off | request | no-lfi | hardened)
[CmdletBinding()]
param([string[]]$Services)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "falta docker"
    exit 1
}

if (-not $Services -or $Services.Count -eq 0) {
    $Services = @("lab", "cleanup-off", "request", "no-lfi", "hardened")
}

docker compose -f lab/docker-compose.yml up -d @Services

$ports = @{ lab = 8181; "cleanup-off" = 8182; request = 8184; "no-lfi" = 8183; hardened = 8185 }
foreach ($service in $Services) {
    $port = $ports[$service]
    if (-not $port) { continue }
    foreach ($attempt in 1..30) {
        try {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 `
                "http://127.0.0.1:$port/" | Out-Null
            "{0,-12} http://127.0.0.1:{1}/" -f $service, $port
            break
        }
        catch {
            Start-Sleep -Seconds 1
        }
    }
}

Write-Host @"

Prueba rápida:
  python phpwn.py diagnose http://127.0.0.1:8181/
  python phpwn.py exploit  http://127.0.0.1:8181/ -c 'id'
  python phpwn.py diagnose http://127.0.0.1:8183/   # sin sink
  python phpwn.py exploit  http://127.0.0.1:8185/ --php 'echo 6*7;'   # hardened

Apagar: scripts\lab-down.ps1
"@
