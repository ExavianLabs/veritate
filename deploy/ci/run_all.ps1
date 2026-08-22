# The cross-language proof for Exavian Veritate.
#
# Runs all five implementations' unit suites and the full five-way interop
# matrix (each language emits fixtures; every language verifies every other's;
# then a byte-for-byte identity check across all five encoders).
#
#   pwsh deploy/ci/run_all.ps1
#   pwsh deploy/ci/run_all.ps1 -KeepArtifacts
#   pwsh deploy/ci/run_all.ps1 -Python <path> -Zig <path> -Cargo <path> -Go <path> -Node <path>
#
# The Rust engine is at engine (workspace root Cargo.toml); the four ports are
# under ports/. A timestamped log + RESULT summary are written to the system
# temp dir. Exits non-zero if anything fails.
param([string]$Python = "", [string]$Zig = "", [string]$Cargo = "", [string]$Go = "", [string]$Node = "", [switch]$KeepArtifacts)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot ".." "..")).Path   # repo root
$ports = Join-Path $root "ports"
# Executable suffix: PowerShell Core runs on Linux/macOS too, where there is none.
$exe = if ($IsWindows) { ".exe" } else { "" }
$fail = $false

# Logs/results in the system temp dir (never clutter the repo).
$benchDir = Join-Path ([System.IO.Path]::GetTempPath()) "verit-run-all"
New-Item -ItemType Directory -Force $benchDir | Out-Null
$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"
$logPath = Join-Path $benchDir "run_all_$stamp.log"
Start-Transcript -Path $logPath -Force | Out-Null

# Returns the resolved tool path, or $null if not found (a missing tool just
# skips its language rather than aborting the whole run).
function Resolve-Tool($hint, $candidates) {
    if ($hint -and (Test-Path $hint)) { return $hint }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c) -and ($c -notlike "*WindowsApps*")) { return $c }
    }
    return $null
}

$py = Resolve-Tool $Python @(
    "$env:LOCALAPPDATA\veritate-python\python.exe",
    (Get-Command python3 -ErrorAction SilentlyContinue).Source,
    (Get-Command python -ErrorAction SilentlyContinue).Source)
$zig = Resolve-Tool $Zig @(
    "$env:LOCALAPPDATA\zig\zig-windows-x86_64-0.13.0\zig.exe",
    (Get-Command zig -ErrorAction SilentlyContinue).Source)
$cargo = Resolve-Tool $Cargo @(
    "$env:USERPROFILE\.cargo\bin\cargo.exe",
    (Get-Command cargo -ErrorAction SilentlyContinue).Source)
$go = Resolve-Tool $Go @(
    "$env:ProgramFiles\Go\bin\go.exe",
    "$env:LOCALAPPDATA\go\bin\go.exe",
    (Get-Command go -ErrorAction SilentlyContinue).Source)
$node = Resolve-Tool $Node @(
    "$env:ProgramFiles\nodejs\node.exe",
    (Get-Command node -ErrorAction SilentlyContinue).Source)

function Show-Tool($name, $path) {
    if ($path) { Write-Host ("{0,-7} {1}" -f "${name}:", $path) }
    else { Write-Host ("{0,-7} MISSING - its steps will be skipped" -f "${name}:") }
}
Show-Tool "python" $py; Show-Tool "zig" $zig; Show-Tool "cargo" $cargo
Show-Tool "go" $go; Show-Tool "node" $node
Write-Host ""

$bin = Join-Path $benchDir ("run_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $bin | Out-Null
$manifest = Join-Path $root "Cargo.toml"

function Step($label, [scriptblock]$body) {
    Write-Host "=== $label ==="
    & $body
    if ($LASTEXITCODE -ne 0) { $script:fail = $true; Write-Host "  ($label exited $LASTEXITCODE)" }
    Write-Host ""
}
function Skip($label, $why) { Write-Host "=== $label ===`n  SKIPPED - $why`n" }

if ($cargo) { Step "Rust unit tests" { & $cargo test --manifest-path $manifest --quiet } }
else { Skip "Rust unit tests" "cargo not found" }
if ($py) { Step "Python unit tests" { & $py "$ports/python/test_veritate.py" } }
else { Skip "Python unit tests" "python not found" }
if ($zig) {
    Step "C++ build + unit tests" {
        & $zig c++ -std=c++17 -O2 "$ports/cpp/test_veritate.cpp" -o (Join-Path $bin ("cpptest" + $exe))
        if ($LASTEXITCODE -eq 0) { & (Join-Path $bin ("cpptest" + $exe)) }
    }
} else { Skip "C++ build + unit tests" "zig not found" }
if ($go) { Step "Go unit tests" { & $go -C "$ports/go" test ./... } }
else { Skip "Go unit tests" "go not found" }
if ($node) { Step "TypeScript unit tests" { & $node --experimental-strip-types "$ports/ts/test_veritate.ts" } }
else { Skip "TypeScript unit tests" "node not found" }

# Build the C++ / Go interop tools once.
$cppinterop = $null
if ($zig) {
    $cppinterop = Join-Path $bin ("cppinterop" + $exe)
    Step "C++ interop build" { & $zig c++ -std=c++17 -O2 "$ports/cpp/interop.cpp" -o $cppinterop }
} else { Skip "C++ interop build" "zig not found" }
$gointerop = $null
if ($go) {
    $gointerop = Join-Path $bin ("gointerop" + $exe)
    Step "Go interop build" { & $go -C "$ports/go" build -o $gointerop ./cmd/interop }
} else { Skip "Go interop build" "go not found" }

# Emit fixtures from every available language into language-specific dirs.
$fixtures = Join-Path $benchDir "fixtures_$stamp"
New-Item -ItemType Directory -Force $fixtures | Out-Null

$langs = @()
if ($cargo) { $langs += "rust" }
if ($py)    { $langs += "python" }
if ($cppinterop) { $langs += "cpp" }
if ($gointerop)  { $langs += "go" }
if ($node)  { $langs += "ts" }

function Emit($lang, $dir) {
    New-Item -ItemType Directory -Force $dir | Out-Null   # cpp interop does not mkdir
    switch ($lang) {
        "rust"   { & $cargo run -p verit --manifest-path $manifest --example interop -- emit $dir }
        "python" { & $py "$ports/python/interop.py" emit $dir }
        "cpp"    { & $cppinterop emit $dir }
        "go"     { & $gointerop emit $dir }
        "ts"     { & $node --experimental-strip-types "$ports/ts/interop.ts" emit $dir }
    }
}
function Verify($lang, $dir) {
    switch ($lang) {
        "rust"   { & $cargo run -p verit --manifest-path $manifest --example interop -- verify $dir }
        "python" { & $py "$ports/python/interop.py" verify $dir }
        "cpp"    { & $cppinterop verify $dir }
        "go"     { & $gointerop verify $dir }
        "ts"     { & $node --experimental-strip-types "$ports/ts/interop.ts" verify $dir }
    }
}

foreach ($l in $langs) {
    Step "$l emit fixtures" { Emit $l "$fixtures/$l" }
}

# Cross-verify: every available language checks every other language's fixtures.
if ($langs.Count -gt 1) {
    Step "Cross-language verification" {
        foreach ($verifier in $langs) {
            foreach ($emitter in $langs) {
                if ($verifier -eq $emitter) { continue }
                Write-Host "  $verifier verifies $emitter"
                Verify $verifier "$fixtures/$emitter"
                if ($LASTEXITCODE -ne 0) { $script:fail = $true; Write-Host "    FAILED" }
            }
        }
    }
}

# `.verit` file conformance: each port's reader against the committed corpus
# (good / torn / bad). Readers are mandatory for conformance (ADR-0002 6); a
# port without one is skipped, so the count in the output is what to watch.
$filesCorpus = Join-Path $root "engine/tests/files"
if (Test-Path $filesCorpus) {
    if ($py -and (Test-Path "$ports/python/files.py")) {
        Step "Python .verit file conformance" { & $py "$ports/python/files.py" verify $filesCorpus }
    } else { Skip "Python .verit file conformance" "python or harness not found" }
    if ($go -and (Test-Path "$ports/go/cmd/files")) {
        Step "Go .verit file conformance" { & $go -C "$ports/go" run ./cmd/files verify $filesCorpus }
    } else { Skip "Go .verit file conformance" "go or harness not found" }
    if ($node -and (Test-Path "$ports/ts/files.ts")) {
        Step "TypeScript .verit file conformance" { & $node --experimental-strip-types "$ports/ts/files.ts" verify $filesCorpus }
    } else { Skip "TypeScript .verit file conformance" "node or harness not found" }
    if ($zig -and (Test-Path "$ports/cpp/files.cpp")) {
        $cppfiles = Join-Path $bin ("cppfiles" + $exe)
        Step "C++ .verit file conformance" {
            & $zig c++ -std=c++17 -O2 "$ports/cpp/files.cpp" -I "$ports/cpp" -o $cppfiles
            if ($LASTEXITCODE -eq 0) { & $cppfiles verify $filesCorpus }
        }
    } else { Skip "C++ .verit file conformance" "zig or harness not found" }
} else { Skip ".verit file conformance" "corpus not generated" }

# Byte-for-byte identity: every language's encoding of the same case is identical.
if ($langs.Count -gt 1) {
    Step "Byte-for-byte identity check" {
        $first = $langs[0]; $firstDir = "$fixtures/$first"
        foreach ($caseFile in (Get-ChildItem -Path $firstDir -Filter "*.bin" | Select-Object -ExpandProperty Name)) {
            $ref = [System.IO.File]::ReadAllBytes("$firstDir/$caseFile")
            $ok = $true
            foreach ($l in $langs | Select-Object -Skip 1) {
                $candidatePath = "$fixtures/$l/$caseFile"
                if (-not (Test-Path $candidatePath)) { $ok = $false; Write-Host "  MISSING: $caseFile in $l"; continue }
                $candidate = [System.IO.File]::ReadAllBytes($candidatePath)
                if ((Compare-Object $ref $candidate -SyncWindow 0).Length -ne 0) {
                    $ok = $false; Write-Host "  MISMATCH: $caseFile ($first vs $l)"
                }
            }
            if ($ok) { Write-Host "  OK: $caseFile" } else { $script:fail = $true }
        }
    }
}

if (-not $KeepArtifacts) {
    Remove-Item -Recurse -Force $fixtures, $bin -ErrorAction SilentlyContinue
} else {
    Write-Host "Artifacts kept in: $fixtures"
}

$summary = if ($fail) { "RESULT: FAIL" } else { "RESULT: PASS" }
Write-Host "`n$summary"
"$summary`r`nlog: $logPath" | Out-File -FilePath (Join-Path $benchDir "result.txt") -Encoding utf8
Stop-Transcript | Out-Null
if ($fail) { exit 1 } else { exit 0 }
