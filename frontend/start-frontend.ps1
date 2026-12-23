
$ErrorActionPreference = "Stop"

Write-Host "Starting IAM Analyzer Frontend..." -ForegroundColor Cyan

Set-Location "$PSScriptRoot"

if (!(Test-Path "package.json")) {
    Write-Host "ERROR: package.json not found." -ForegroundColor Red
    exit 1
}

if (!(Test-Path "node_modules")) {
    Write-Host "Installing frontend dependencies for the first time..."
    npm install

    if ($LASTEXITCODE -ne 0) {
        throw "npm install failed."
    }
}

Write-Host "Starting Vite development server..." -ForegroundColor Green

npm run dev
