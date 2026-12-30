$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "Node.js 20+ is required to build the TraceMind React interface." -ForegroundColor Yellow
    Write-Host "Install the current Node.js LTS release, reopen PowerShell, then run this launcher again."
    exit 1
}
if (-not (Test-Path ".venv")) { py -3.14 -m venv .venv }
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Push-Location frontend
npm ci
npm run build
Pop-Location
$env:PYTHONPATH = "src"
Write-Host "TraceMind is starting at http://127.0.0.1:8000/dashboard" -ForegroundColor Cyan
python -m uvicorn tracemind.api:app --host 127.0.0.1 --port 8000 --app-dir src
