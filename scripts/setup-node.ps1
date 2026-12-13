# One-time setup on a Windows laptop that will run one attestor.
# In PowerShell, from the pq-coc folder:  powershell -ExecutionPolicy Bypass -File scripts\setup-node.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
Write-Host "[1/2] Building the Go threshold signer (needs Go 1.25+)"
Push-Location signer; go mod tidy; go build -o ..\bin\signer.exe .; Pop-Location
Write-Host "[2/2] Creating the Python environment (.venv)"
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python -m pip install --quiet --upgrade pip
.\.venv\Scripts\python -m pip install --quiet -r backend\requirements.txt
Write-Host "Done. Start the attestor with:  powershell -ExecutionPolicy Bypass -File scripts\attestor.ps1 <attestor-N.pqkit> <lab address>"
