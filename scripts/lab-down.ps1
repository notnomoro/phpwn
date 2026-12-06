# Apaga el laboratorio y borra los contenedores.
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments)][string[]]$Extra)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")
docker compose -f lab/docker-compose.yml down -v @Extra
