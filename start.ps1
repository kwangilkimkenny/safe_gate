# Start SafeGate EDU on Windows: backend on :8000, frontend dev server on :5173.
#   .\start.ps1          use Ollama
#   .\start.ps1 -Mock    use the built-in fake model (no Ollama needed)
# Double-clicking start.bat does the same without changing the execution policy.
param([switch]$Mock)

$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot
# Read and write files as UTF-8 regardless of the Windows code page (e.g. cp949).
$env:PYTHONUTF8 = "1"
if ($Mock) { $env:SAFEGATE_LLM = "mock" }

function Need($cmd, $hint) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        Write-Host "[error] '$cmd' was not found. $hint" -ForegroundColor Red
        exit 1
    }
}
Need "uv" "Install it with: winget install --id astral-sh.uv -e   (then open a new terminal)"
Need "npm" "Install Node.js 18+ with: winget install --id OpenJS.NodeJS.LTS -e   (then open a new terminal)"

$py = Join-Path $PSScriptRoot "backend\.venv\Scripts\python.exe"

# A folder copied from a Mac/Linux computer contains .venv and node_modules built for that system.
if ((Test-Path "backend\.venv") -and -not (Test-Path $py)) {
    Write-Host "[setup] removing a Python environment made on another operating system..."
    Remove-Item -Recurse -Force "backend\.venv"
}
if ((Test-Path "frontend\node_modules") -and -not (Test-Path "frontend\node_modules\@esbuild\win32-*")) {
    Write-Host "[setup] removing frontend packages made on another operating system..."
    Remove-Item -Recurse -Force "frontend\node_modules"
}

if (-not (Test-Path $py)) {
    Write-Host "[setup] creating Python environment..."
    Push-Location backend
    uv venv -q --python 3.12 .venv
    uv pip install -q -e ".[dev]" --python .venv\Scripts\python.exe
    Pop-Location
    if (-not (Test-Path $py)) { Write-Host "[error] Python environment setup failed." -ForegroundColor Red; exit 1 }
}

# The bundled classifier may not load with a different scikit-learn version; retrain it if so.
Push-Location backend
& $py -c "import sys; from safegate import injection_ml as m; sys.exit(0 if m.is_loaded() else 1)" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[setup] training injection classifier..."
    & $py -m safegate.injection_ml | Out-Null
}
Pop-Location

if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "[setup] installing frontend packages..."
    Push-Location frontend
    npm install --silent
    Pop-Location
}

if (-not $Mock) {
    try { Invoke-WebRequest "http://127.0.0.1:11434/api/tags" -UseBasicParsing -TimeoutSec 2 | Out-Null }
    catch { Write-Host "[warn] Ollama is not running. Start the Ollama app, or run: .\start.ps1 -Mock" -ForegroundColor Yellow }
}

$back = Start-Process -FilePath $py -ArgumentList "-m", "uvicorn", "safegate.api:app", "--host", "127.0.0.1", "--port", "8000" `
    -WorkingDirectory (Join-Path $PSScriptRoot "backend") -NoNewWindow -PassThru
$front = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev", "--", "--port", "5173" `
    -WorkingDirectory (Join-Path $PSScriptRoot "frontend") -NoNewWindow -PassThru

Write-Host ""
Write-Host "  SafeGate EDU ->  http://localhost:5173   (API: http://127.0.0.1:8000/docs)"
Write-Host "  Press Ctrl+C to stop."
Write-Host ""
try {
    Wait-Process -Id $back.Id, $front.Id
}
finally {
    foreach ($p in @($back, $front)) {
        if ($p -and -not $p.HasExited) { taskkill /PID $p.Id /T /F 2>$null | Out-Null }
    }
}
