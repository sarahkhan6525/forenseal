# Run one attestor on a Windows laptop:
#   powershell -ExecutionPolicy Bypass -File scripts\attestor.ps1 C:\path\attestor-2.pqkit 192.168.1.10
param([Parameter(Mandatory=$true)][string]$Kit, [Parameter(Mandatory=$true)][string]$Lab)
$ErrorActionPreference = "Stop"
$KitPath = (Resolve-Path $Kit).Path
Set-Location (Join-Path $PSScriptRoot "..\backend")
..\.venv\Scripts\python -m pqcoc.node $KitPath $Lab
