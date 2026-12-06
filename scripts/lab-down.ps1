# Apaga el laboratorio y borra los contenedores.
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments)][string[]]$Extra)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")
docker compose -f lab/docker-compose.yml down -v @Extra
