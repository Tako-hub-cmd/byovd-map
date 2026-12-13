<#
.SYNOPSIS
    End-to-end acceptance test: snapshot → load driver → run probe → collect evidence.
.PARAMETER DriverPath
    Path to the vulnerable driver .sys.
.PARAMETER DriverSha256
    SHA-256 of the driver (used to select the adapter in probe.exe).
.PARAMETER VMName
    Hyper-V VM name (default: "byovd-test").
.PARAMETER ProbePath
    Path to the compiled probe.exe.
.EXAMPLE
    .\e2e.ps1 -DriverPath "..\corpus\sdi_pack\target.sys" `
              -DriverSha256 "aabbcc..." `
              -ProbePath "..\mapper\build\probe.exe"
#>
param(
    [Parameter(Mandatory)][string]$DriverPath,
    [Parameter(Mandatory)][string]$DriverSha256,
    [string]$VMName    = "byovd-test",
    [string]$ProbePath = ""
)

$ErrorActionPreference = "Stop"
$sha8 = $DriverSha256.Substring(0, 8)
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$evidenceDir = Join-Path $PSScriptRoot "..\findings\$sha8-e2e-$timestamp\evidence"
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null

Write-Host "`n[e2e] === Phase 1: Snapshot ==="
& "$PSScriptRoot\snapshot.ps1" -VMName $VMName

Write-Host "`n[e2e] === Phase 2: Load Driver ==="
& "$PSScriptRoot\load.ps1" -DriverPath $DriverPath -VMName $VMName

if ($ProbePath -and (Test-Path $ProbePath)) {
    Write-Host "`n[e2e] === Phase 3: Run Probe ==="
    # Copy and run probe inside VM
    $vmProbeDst = "C:\Temp\probe.exe"
    Copy-VMFile -VMName $VMName -SourcePath (Resolve-Path $ProbePath) `
                -DestinationPath $vmProbeDst -FileSource Host -Force

    $probeResult = Invoke-Command -VMName $VMName `
        -Credential (Get-Credential -Message "VM credentials") `
        -ScriptBlock {
            param($probe, $sha, $drv)
            & $probe $sha $drv
        } -ArgumentList $vmProbeDst, $DriverSha256, "C:\Windows\System32\drivers\byovd_target.sys"

    $probeResult | Out-File -FilePath "$evidenceDir\probe_output.txt" -Encoding utf8
    Write-Host $probeResult
} else {
    Write-Host "[e2e] No probe path provided — skipping Phase 3."
}

Write-Host "`n[e2e] === Phase 4: Collect Evidence ==="
# Screenshot (Hyper-V)
try {
    $bmp = "$evidenceDir\vm_state.bmp"
    Save-VMImage -VMName $VMName -Path $bmp -ErrorAction SilentlyContinue
    Write-Host "[e2e] Screenshot saved: $bmp"
} catch {
    Write-Warning "[e2e] Screenshot failed (non-fatal): $_"
}

Write-Host "`n[e2e] Evidence written to: $evidenceDir"
Write-Host "[e2e] Done."
