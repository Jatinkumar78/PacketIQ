#Requires -Version 5.1
<#
  PacketIQ - OFFLINE installer for an air-gapped Windows box (x86_64 / amd64).
  ===========================================================================
  No internet required. Every dependency ships as a wheel under vendor\wheels\,
  and PacketIQ is installed from them into a fresh .venv here.

      .\install_offline.ps1            # set up only
      .\install_offline.ps1 analyze    # set up, then analyze the demo capture
      .\install_offline.ps1 webapp     # set up, then launch the web UI (:8080)

  Or just double-click / run install_offline.bat (it forwards to this script and
  bypasses the PowerShell execution policy). Linux / macOS use install_offline.sh.

  Re-runnable: it rebuilds .venv from scratch when the existing one can't run
  here (e.g. a .venv copied from another OS on the USB stick).

  Requirements on the target: CPython >= 3.11 for Windows x86_64. Set $env:PYTHON
  to point at a specific interpreter; otherwise the Windows 'py' launcher and
  'python' on PATH are tried. Nothing else is needed - pip is run straight from
  the bundled pip wheel when a venv has none.
#>
[CmdletBinding()]
param([string]$Mode = "setup")

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$Wheels = "vendor\wheels"
$Venv   = ".venv"

function Say  ($m) { Write-Host "* $m" -ForegroundColor Green }
function Info ($m) { Write-Host "  $m" -ForegroundColor Cyan }
function Warn ($m) { Write-Host $m     -ForegroundColor Yellow }
function Die  ($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

# 1) Wheelhouse present and populated?
if (-not (Test-Path -LiteralPath $Wheels)) {
  Die "$Wheels\ not found. Copy the whole project folder (it carries the offline wheels)."
}
$PkgWhl = Get-ChildItem -LiteralPath $Wheels -Filter "packetiq-*.whl" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $PkgWhl) { Die "No packetiq-*.whl in $Wheels\. The bundle is incomplete." }
$PipWhl = Get-ChildItem -LiteralPath $Wheels -Filter "pip-*.whl" -ErrorAction SilentlyContinue | Select-Object -First 1

# 2) Find a CPython >= 3.11. Try $env:PYTHON, then the 'py' launcher, then python(3).
$Candidates = @()
if ($env:PYTHON) { $Candidates += ,@($env:PYTHON) }
$Candidates += ,@("py","-3.12"); $Candidates += ,@("py","-3.11"); $Candidates += ,@("py","-3.13")
$Candidates += ,@("py","-3");    $Candidates += ,@("python");     $Candidates += ,@("python3")

$PyExe = $null; $PyPre = @(); $PyVer = $null; $Seen = @()
foreach ($c in $Candidates) {
  $exe = $c[0]; $pre = @(); if ($c.Count -gt 1) { $pre = $c[1..($c.Count - 1)] }
  if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
  $v = (& $exe @pre -c "import sys;print('%d.%d'%sys.version_info[:2])" 2>$null)
  if ($LASTEXITCODE -ne 0 -or -not $v) { continue }
  $v = ($v | Select-Object -First 1).ToString().Trim()
  $Seen += ("{0} {1} ({2})" -f $exe, ($pre -join ' '), $v)
  & $exe @pre -c "import sys;raise SystemExit(0 if sys.version_info[:2]>=(3,11) else 1)" 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) { $PyExe = $exe; $PyPre = $pre; $PyVer = $v; break }
}
if (-not $PyExe) {
  Warn "PacketIQ needs CPython 3.11 or newer on this machine."
  if ($Seen.Count) { Warn ("Found: " + ($Seen -join ', ') + ".") }
  Warn "Install one offline from a python.org .exe (copied via USB; tick 'Add python.exe to PATH'),"
  Warn "or a python-build-standalone build - see vendor\README.md -> 'If the box has no Python 3.11+'."
  exit 1
}
Say ("Using Python {0} via '{1} {2}'" -f $PyVer, $PyExe, ($PyPre -join ' '))

# 3) (Re)create the virtual environment.
$VPY = Join-Path $Venv "Scripts\python.exe"
if (Test-Path -LiteralPath $Venv) {
  $runnable = $false
  if (Test-Path -LiteralPath $VPY) { & $VPY -c "import sys" 2>$null | Out-Null; $runnable = ($LASTEXITCODE -eq 0) }
  if (-not $runnable) {
    Warn "Existing $Venv\ is not runnable here (likely copied from another OS) - rebuilding it."
    Remove-Item -Recurse -Force -LiteralPath $Venv
  }
}
if (-not (Test-Path -LiteralPath $Venv)) {
  Say "Creating virtual environment ($Venv)..."
  & $PyExe @PyPre -m venv $Venv 2>$null
  if ($LASTEXITCODE -ne 0) {
    Warn "Standard venv failed - creating without pip and bootstrapping it from the bundled wheel."
    & $PyExe @PyPre -m venv --without-pip $Venv
    if ($LASTEXITCODE -ne 0) { Die "Could not create a virtualenv with $PyExe." }
  }
}
if (-not (Test-Path -LiteralPath $VPY)) { Die "venv python not found at $VPY after creation." }

# 4) Install PacketIQ + all dependencies from the local wheelhouse (no network:
#    --no-index forbids PyPI, --find-links points pip at the wheels). pip is run
#    from the bundled wheel so a venv created --without-pip still works.
$HasPip = $false
& $VPY -c "import pip" 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $HasPip = $true }

function Run-Pip {
  param([Parameter(ValueFromRemainingArguments = $true)] $Rest)
  if ($HasPip)      { & $VPY -m pip @Rest }
  elseif ($PipWhl)  { & $VPY ("{0}/pip" -f $PipWhl.FullName) @Rest }   # run pip from its wheel zip
  else { Die "This venv has no pip and no pip wheel is bundled. Re-run vendor\download_wheels.sh." }
}

Say "Installing PacketIQ and dependencies from $Wheels\ (offline)..."
Run-Pip install --no-index --find-links $Wheels --upgrade pip setuptools wheel 2>$null | Out-Null
Run-Pip install --no-index --find-links $Wheels packetiq
if ($LASTEXITCODE -ne 0) {
  Die ("Offline install failed. The wheelhouse may not cover this Python ({0}, win_amd64). See vendor\README.md." -f $PyVer)
}

# 5) Verify the critical imports actually load (native wheels included).
Say "Verifying the install..."
$verify = @"
import importlib
mods = ["packetiq","scapy","fastapi","uvicorn","cryptography","pydantic_core",
        "reportlab","anthropic","groq","google.genai","rich","click"]
for m in mods:
    importlib.import_module(m)
import packetiq
print("  OK  packetiq", getattr(packetiq, "__version__", ""), "+", len(mods), "core imports")
"@
& $VPY -c $verify
if ($LASTEXITCODE -ne 0) { Die "Install verification failed - see the traceback above." }

# 6) .env (AI keys are optional; on an air-gapped box the copilot uses Ollama via your bridge).
if ((-not (Test-Path -LiteralPath ".env")) -and (Test-Path -LiteralPath ".env.example")) {
  Say "Creating .env from template..."
  Copy-Item -LiteralPath ".env.example" -Destination ".env"
  Info "Point the copilot at your Ollama bridge in .env (OLLAMA_HOST / OLLAMA_BASE_URL)."
}

Write-Host "OK Setup complete - fully offline." -ForegroundColor Green
switch ($Mode) {
  "analyze" {
    if (Test-Path -LiteralPath "samples\demo_attack.pcap") {
      Say "Analyzing the demo capture..."; & $VPY -m packetiq.cli analyze "samples\demo_attack.pcap"
    } else { Info "No demo capture bundled; run: & '$VPY' -m packetiq.cli analyze <your.pcap>" }
  }
  "webapp" {
    Say "Launching the web UI -> http://localhost:8080  (Ctrl+C to stop)"
    & $VPY -m packetiq.cli webapp
  }
  default {
    Write-Host ""
    Write-Host "Next:"
    Info ".venv\Scripts\Activate.ps1          # then the 'packetiq' command is on PATH"
    Info "packetiq analyze <file.pcap>        # terminal analysis + copilot"
    Info "packetiq webapp                     # web UI at http://localhost:8080"
    Info "packetiq dashboard <file.pcap>      # 3D dashboard (assets bundled, no CDN)"
  }
}
