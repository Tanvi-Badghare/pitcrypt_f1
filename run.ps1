
# ============================================================
# PitCrypt-F1
# One-command Windows dashboard launcher
#
# Usage:
#   .\run.ps1
#
# Requirements:
#   Python 3.11 or newer
#   Internet connection for first-time dependency installation
#   Historical telemetry data for full dashboard functionality
# ============================================================

$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "             PITCRYPT-F1" -ForegroundColor Cyan
Write-Host "       Secure F1 Telemetry Pipeline" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# ------------------------------------------------------------
# STEP 1: Check Python
# ------------------------------------------------------------

Write-Host "[1/5] Checking Python..." -ForegroundColor Yellow

$pythonCommand = Get-Command python -ErrorAction SilentlyContinue

if (-not $pythonCommand) {
    throw "Python was not found. Install Python 3.11 or newer and add it to PATH."
}

python -c "import sys; print(sys.version); sys.exit(0 if sys.version_info >= (3, 11) else 1)"

if ($LASTEXITCODE -ne 0) {
    throw "PitCrypt-F1 requires Python 3.11 or newer."
}

# ------------------------------------------------------------
# STEP 2: Create or reuse virtual environment
# ------------------------------------------------------------

Write-Host ""
Write-Host "[2/5] Preparing virtual environment..." -ForegroundColor Yellow

$venvPath = Join-Path $PSScriptRoot "f1env"
$venvPython = Join-Path $venvPath "Scripts\python.exe"

if (-not (Test-Path $venvPython)) {

    Write-Host "Creating virtual environment..."

    python -m venv $venvPath

    if ($LASTEXITCODE -ne 0) {
        throw "Virtual environment creation failed."
    }

} else {

    Write-Host "Existing virtual environment found." -ForegroundColor Green

}

& $venvPython -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"

if ($LASTEXITCODE -ne 0) {
    throw "The existing virtual environment requires Python 3.11 or newer."
}

# ------------------------------------------------------------
# STEP 3: Install and validate dependencies
# ------------------------------------------------------------

Write-Host ""
Write-Host "[3/5] Checking project dependencies..." -ForegroundColor Yellow

$requirements = Join-Path $PSScriptRoot "requirements.txt"

if (-not (Test-Path $requirements)) {
    throw "requirements.txt was not found."
}

& $venvPython -m pip install --disable-pip-version-check -r $requirements

if ($LASTEXITCODE -ne 0) {
    throw "Dependency installation failed."
}

& $venvPython -m pip check

if ($LASTEXITCODE -ne 0) {
    throw "Dependency compatibility check failed."
}

& $venvPython -c "import streamlit, plotly, pandas, numpy, cryptography, fastf1, PIL; print('Core dependencies verified.')"

if ($LASTEXITCODE -ne 0) {
    throw "One or more required Python packages could not be imported."
}

# ------------------------------------------------------------
# STEP 4: Prepare cache and check telemetry
# ------------------------------------------------------------

Write-Host ""
Write-Host "[4/5] Checking telemetry data..." -ForegroundColor Yellow

$cachePath = Join-Path $PSScriptRoot "cache"
$rawDataPath = Join-Path $PSScriptRoot "data\raw"
$processedDataPath = Join-Path $PSScriptRoot "data\processed"

foreach ($directory in @(
    $cachePath,
    $rawDataPath,
    $processedDataPath
)) {
    if (-not (Test-Path $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
}

$env:FASTF1_CACHE = $cachePath

Write-Host "FastF1 cache path: $cachePath"

$telemetryFiles = @(
    Get-ChildItem -Path $rawDataPath -Filter "*.csv" -File
)

if ($telemetryFiles.Count -gt 0) {

    Write-Host "Found $($telemetryFiles.Count) telemetry CSV files." -ForegroundColor Green

} else {

    Write-Warning "No historical telemetry CSV files were found."
    Write-Warning "Full telemetry functionality may be unavailable."
    Write-Warning "Refer to README.md for dataset setup."

}

$thresholdsPath = Join-Path $processedDataPath "thresholds.json"

if (Test-Path $thresholdsPath) {

    Write-Host "Anomaly detection thresholds found." -ForegroundColor Green

} else {

    Write-Warning "Anomaly detection thresholds were not found."

}

# ------------------------------------------------------------
# STEP 5: Launch Streamlit dashboard
# ------------------------------------------------------------

Write-Host ""
Write-Host "[5/5] Launching PitCrypt-F1..." -ForegroundColor Yellow

$dashboardPath = Join-Path $PSScriptRoot "dashboard\app.py"

if (-not (Test-Path $dashboardPath)) {
    throw "Dashboard entry point was not found."
}

Write-Host ""
Write-Host "============================================" -ForegroundColor Green
Write-Host " Dashboard: http://localhost:8501" -ForegroundColor Green
Write-Host " Press Ctrl+C to stop the application." -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Green
Write-Host ""

& $venvPython -m streamlit run $dashboardPath `
    --server.address 127.0.0.1 `
    --server.port 8501 `
    --browser.gatherUsageStats false

if ($LASTEXITCODE -ne 0) {
    throw "Dashboard execution failed."
}
