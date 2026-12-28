# Palisade bootstrap for Windows 10/11 (PowerShell).
# Run from the repo root:
#   powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1                 set up, install, start
#   powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -SetupOnly      Python environment only
# Finds Python 3.11 or newer (or downloads the pinned, hash-checked runtime the installers
# bundle), creates a virtualenv with hash-locked packages, then installs and starts.
param([switch]$SetupOnly, [Parameter(ValueFromRemainingArguments = $true)][string[]]$InstallArgs)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

function Test-NewEnough([string[]]$cmd) {
    try {
        $exe, $rest = $cmd
        & $exe @rest -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
        return $LASTEXITCODE -eq 0
    } catch { return $false }
}

function Get-PinnedRuntime {
    $dest = ".runtime"
    $exe = Join-Path $dest "python\python.exe"
    if ((Test-Path $exe) -and (Test-NewEnough @($exe))) { return $exe }
    $text = Get-Content packaging\inputs.yaml -Raw
    $base = [regex]::Match($text, '(?m)^  base_url: (\S+)').Groups[1].Value
    $m = [regex]::Match($text, '(?ms)^    windows-x64:\s*\r?\n\s+name: (\S+)\s*\r?\n\s+sha256: ([0-9a-f]{64})')
    if (-not $base -or -not $m.Success) { throw "packaging\inputs.yaml has no Python runtime entry for windows-x64" }
    $name, $want = $m.Groups[1].Value, $m.Groups[2].Value
    New-Item -ItemType Directory -Force $dest | Out-Null
    $part = Join-Path $dest "$name.part"
    Write-Host "downloading the pinned Python runtime ($name)"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $part
    $got = (Get-FileHash -Algorithm SHA256 $part).Hash.ToLower()
    if ($got -ne $want) {
        Move-Item -Force $part (Join-Path $dest "$name.rejected")
        throw "The Python runtime does not match the hash in packaging\inputs.yaml.`n  expected $want`n  got      $got`nNothing was installed."
    }
    if (Test-Path (Join-Path $dest "python")) { Remove-Item -Recurse -Force (Join-Path $dest "python") }
    tar -xzf $part -C $dest
    if ($LASTEXITCODE -ne 0) { throw "could not extract the Python runtime" }
    Remove-Item -Force $part
    return $exe
}

$py = $null
$candidates = @()
if ($env:PYTHON) { $candidates += , @($env:PYTHON) }
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($v in "3.14", "3.13", "3.12", "3.11", "3.15") { $candidates += , @("py", "-$v") }
}
$candidates += , @("python")
foreach ($c in $candidates) { if (Test-NewEnough $c) { $py = $c; break } }
if (-not $py) {
    Write-Host "No Python 3.11 or newer found."
    $py = @(Get-PinnedRuntime)
}
$pyExe, $pyArgs = $py
& $pyExe @pyArgs -c "import sys; print('using', sys.executable, sys.version.split()[0])"

# A virtualenv made by an older Python cannot run Palisade 1.1. Keep it aside, untouched.
if ((Test-Path ".venv") -and -not (Test-NewEnough @(".venv\Scripts\python.exe"))) {
    $old = ".venv.old-" + (Get-Date -Format "yyyyMMddHHmmss")
    Write-Host "the existing .venv uses an older Python; moving it to $old"
    Move-Item .venv $old
}
if (-not (Test-Path ".venv")) {
    Write-Host "creating virtualenv"
    & $pyExe @pyArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "could not create the virtualenv" }
}
& .\.venv\Scripts\Activate.ps1
# Exact versions with verified hashes; pip refuses any package that does not match.
python -m pip install --quiet --disable-pip-version-check --require-hashes -r requirements.lock
if ($LASTEXITCODE -ne 0) { throw "package installation failed" }

if ($SetupOnly) { Write-Host "Python environment ready. Activate it with: .\.venv\Scripts\Activate.ps1"; exit 0 }
python -m palisade doctor
python -m palisade install @InstallArgs
python -m palisade run
