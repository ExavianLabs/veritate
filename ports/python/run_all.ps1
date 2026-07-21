# Runs the Python test suite and the full cross-language interop check.
#
#   pwsh py/run_all.ps1              # auto-detect python + cargo
#   pwsh py/run_all.ps1 -Python C:\path\to\python.exe
#
# Exits non-zero if anything fails.
param([string]$Python = "")

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot   # repo root
$fail = $false

function Find-Python {
    param([string]$hint)
    if ($hint -and (Test-Path $hint)) { return $hint }
    $candidates = @(
        "$env:LOCALAPPDATA\veritate-python\python.exe",
        (Get-Command python -ErrorAction SilentlyContinue).Source,
        (Get-Command python3 -ErrorAction SilentlyContinue).Source
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) {
            # Skip the Windows Store stub.
            if ($c -notlike "*WindowsApps*") { return $c }
        }
    }
    throw "No usable Python found. Pass -Python <path>."
}

function Find-Cargo {
    $c = (Get-Command cargo -ErrorAction SilentlyContinue).Source
    if (-not $c) { $c = "$env:USERPROFILE\.cargo\bin\cargo.exe" }
    if (-not (Test-Path $c)) { throw "cargo not found" }
    return $c
}

$py = Find-Python $Python
$cargo = Find-Cargo
Write-Host "python: $py"
Write-Host "cargo:  $cargo`n"

Write-Host "=== Python unit tests ==="
& $py "$root\py\test_veritate.py"
if ($LASTEXITCODE -ne 0) { $fail = $true }

$tmp = Join-Path $env:TEMP ("veritate_interop_" + [System.Guid]::NewGuid().ToString("N"))
$dr = Join-Path $tmp "rust"
$dp = Join-Path $tmp "py"

Write-Host "`n=== Interop: Rust emits, Python verifies ==="
& $cargo run --quiet --manifest-path "$root\Cargo.toml" --example interop -- emit $dr
& $py "$root\py\interop.py" verify $dr
if ($LASTEXITCODE -ne 0) { $fail = $true }

Write-Host "`n=== Interop: Python emits, Rust verifies ==="
& $py "$root\py\interop.py" emit $dp
& $cargo run --quiet --manifest-path "$root\Cargo.toml" --example interop -- verify $dp
if ($LASTEXITCODE -ne 0) { $fail = $true }

Write-Host "`n=== Independent encodings byte-identical? ==="
foreach ($n in @("scalars", "nested", "packed", "nestedlists", "empty")) {
    $a = [System.IO.File]::ReadAllBytes((Join-Path $dr "$n.bin"))
    $b = [System.IO.File]::ReadAllBytes((Join-Path $dp "$n.bin"))
    $same = ($a.Length -eq $b.Length) -and (-not (Compare-Object $a $b -SyncWindow 0))
    "{0,-12} rust={1}B py={2}B identical={3}" -f $n, $a.Length, $b.Length, $same
    if (-not $same) { $fail = $true }
}

Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue

Write-Host ""
if ($fail) { Write-Host "RESULT: FAILED"; exit 1 } else { Write-Host "RESULT: ALL PASS"; exit 0 }
