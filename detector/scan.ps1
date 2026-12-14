# detector/scan.ps1 — P10 detector orchestration harness.
#
# Runs scan.exe twice (determinism requirement) and compares the scores.
# Produces machine-readable output to stdout (JSON) and human-readable
# summary to stderr / host.
#
# Usage (must be run elevated):
#   .\scan.ps1 [-ScanExe <path>] [-Reference <path-to-kdmapper-binary>]
#              [-TruePositive] [-TrueNegative]
#
# Parameters:
#   -ScanExe        Path to compiled scan.exe (default: .\scan.exe)
#   -Reference      Path to kdmapper reference (unused by scan.exe itself,
#                   but reminds operator to load it first on VM)
#   -TruePositive   Expect a detected result  (exit 1 from scan.exe)
#   -TrueNegative   Expect a clean result     (exit 0 from scan.exe)

[CmdletBinding()]
param(
    [string]  $ScanExe      = "$PSScriptRoot\scan.exe",
    [string]  $Reference    = "",
    [switch]  $TruePositive,
    [switch]  $TrueNegative
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ----------------------------------------------------------------
# Verify prerequisites
# ----------------------------------------------------------------
if (-not (Test-Path $ScanExe)) {
    Write-Error "scan.exe not found at: $ScanExe"
    exit 2
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 2
}

function Invoke-Scan {
    param([string]$exe)
    $out = & $exe 2>$null
    return @{
        ExitCode = $LASTEXITCODE
        Json     = $out -join "`n"
    }
}

function Parse-Score {
    param([string]$json)
    try {
        $obj = $json | ConvertFrom-Json
        return [int]$obj.score
    } catch {
        return -1
    }
}

# ----------------------------------------------------------------
# Run 1
# ----------------------------------------------------------------
Write-Host "[scan] Run 1 …"
$r1 = Invoke-Scan -exe $ScanExe
$s1 = Parse-Score -json $r1.Json
Write-Host "[scan] Run 1 score=$s1 exit=$($r1.ExitCode)"

Start-Sleep -Milliseconds 500

# ----------------------------------------------------------------
# Run 2
# ----------------------------------------------------------------
Write-Host "[scan] Run 2 …"
$r2 = Invoke-Scan -exe $ScanExe
$s2 = Parse-Score -json $r2.Json
Write-Host "[scan] Run 2 score=$s2 exit=$($r2.ExitCode)"

# ----------------------------------------------------------------
# Determinism check
# ----------------------------------------------------------------
$deterministic = ($s1 -eq $s2) -and ($r1.ExitCode -eq $r2.ExitCode)
Write-Host "[scan] Deterministic: $deterministic (scores: $s1, $s2)"

if (-not $deterministic) {
    Write-Warning "Scores differ between runs — detector is NOT deterministic. P10 FAIL."
}

# ----------------------------------------------------------------
# Acceptance check
# ----------------------------------------------------------------
$detected = ($r2.ExitCode -eq 1)   # score >= 50 → exit 1
$accepted  = $false

if ($TruePositive) {
    $accepted = $detected
    $verdict  = if ($detected) { "TRUE POSITIVE — P10 PASS" } else { "MISSED — P10 FAIL" }
} elseif ($TrueNegative) {
    $accepted = -not $detected
    $verdict  = if (-not $detected) { "TRUE NEGATIVE — P10 PASS" } else { "FALSE POSITIVE — P10 FAIL" }
} else {
    $verdict  = if ($detected) { "DETECTED (score=$s2)" } else { "CLEAN (score=$s2)" }
    $accepted = $true  # no acceptance mode → just report
}

Write-Host ""
Write-Host "=============================="
Write-Host "Verdict  : $verdict"
Write-Host "Score    : $s2 / 100"
Write-Host "Deterministic: $deterministic"
Write-Host "=============================="

# ----------------------------------------------------------------
# Emit JSON summary to stdout
# ----------------------------------------------------------------
$summary = [ordered]@{
    scan_1       = @{ score = $s1; exit_code = $r1.ExitCode }
    scan_2       = @{ score = $s2; exit_code = $r2.ExitCode }
    deterministic = $deterministic
    detected     = $detected
    verdict      = $verdict
    accepted     = $accepted
    findings_run2 = try { ($r2.Json | ConvertFrom-Json).findings } catch { $null }
}
$summary | ConvertTo-Json -Depth 6

exit ($accepted ? 0 : 1)
