$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path logs)) { New-Item -ItemType Directory logs | Out-Null }
Start-Process python -ArgumentList "server.py" -RedirectStandardOutput "logs\server-console.log" -RedirectStandardError "logs\server-error.log" -WindowStyle Hidden
Write-Host "PCRunner started on http://127.0.0.1:8124/mcp"
