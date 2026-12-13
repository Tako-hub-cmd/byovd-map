<#
.SYNOPSIS
    Creates a Hyper-V checkpoint before each driver load.
.PARAMETER VMName
    Name of the target VM (default: "byovd-test").
.PARAMETER SnapshotName
    Checkpoint name. Defaults to "pre-load-<timestamp>".
.EXAMPLE
    .\snapshot.ps1 -VMName "byovd-test"
#>
param(
    [string]$VMName      = "byovd-test",
    [string]$SnapshotName = ""
)

$ErrorActionPreference = "Stop"

if (-not $SnapshotName) {
    $ts = Get-Date -Format "yyyyMMdd-HHmmss"
    $SnapshotName = "pre-load-$ts"
}

Write-Host "[snapshot] Creating checkpoint '$SnapshotName' on VM '$VMName'…"
Checkpoint-VM -Name $VMName -SnapshotName $SnapshotName
Write-Host "[snapshot] Done: $SnapshotName"

# Write a marker file so load.ps1 knows a snapshot exists
$marker = Join-Path $PSScriptRoot "last_snapshot.txt"
"$SnapshotName" | Out-File -FilePath $marker -Encoding utf8
