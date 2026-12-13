<#
.SYNOPSIS
    Loads and unloads a vulnerable driver inside the test VM, with pre-load snapshot gate.
.PARAMETER DriverPath
    Local path to the driver .sys file (will be copied into the VM).
.PARAMETER VMName
    Hyper-V VM name (default: "byovd-test").
.PARAMETER ServiceName
    SCM service name to register the driver as.
.PARAMETER SkipSnapshotCheck
    If set, skip the snapshot marker check (NOT recommended).
.EXAMPLE
    .\load.ps1 -DriverPath ".\corpus\sdi_pack\target.sys" -ServiceName "byovd_target"
#>
param(
    [Parameter(Mandatory)][string]$DriverPath,
    [string]$VMName      = "byovd-test",
    [string]$ServiceName = "byovd_target",
    [switch]$SkipSnapshotCheck
)

$ErrorActionPreference = "Stop"

# Gate: refuse to load without a prior snapshot
$marker = Join-Path $PSScriptRoot "last_snapshot.txt"
if (-not $SkipSnapshotCheck -and -not (Test-Path $marker)) {
    Write-Error "[load] No snapshot marker found. Run snapshot.ps1 first."
    exit 1
}

if (Test-Path $marker) {
    $snap = Get-Content $marker -Raw
    Write-Host "[load] Proceeding under snapshot: $($snap.Trim())"
}

# Copy driver into VM (requires PowerShell Direct or shared folder)
$vmDriverPath = "C:\Windows\System32\drivers\byovd_target.sys"
Write-Host "[load] Copying driver to VM…"
Copy-VMFile -VMName $VMName -SourcePath (Resolve-Path $DriverPath) `
            -DestinationPath $vmDriverPath -FileSource Host -Force

# Register and start service inside VM
$registerScript = {
    param($svc, $path)
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        sc.exe delete $svc | Out-Null
        Start-Sleep 1
    }
    sc.exe create $svc type= kernel binPath= $path | Out-Null
    sc.exe start  $svc | Out-Null
    Write-Host "[vm] Driver loaded: $svc"
}

Invoke-Command -VMName $VMName -Credential (Get-Credential -Message "VM credentials") `
    -ScriptBlock $registerScript -ArgumentList $ServiceName, $vmDriverPath

Write-Host "[load] Driver started in VM."
