<#
.SYNOPSIS
    Run the DeepZero pipeline and enforce the decompile health gate automatically.

.DESCRIPTION
    Wraps 'python -m deepzero run' and runs check_pipeline_health.py after every
    run so that a decompile success_rate below --MinSuccessRate causes a hard exit.
    Without this wrapper the pipeline always exits 0, masking silent failures.

.PARAMETER Target
    Corpus path to pass to deepzero run (required).

.PARAMETER Pipeline
    Path to pipeline YAML (default: deepzero\pipeline\pipeline.yaml).

.PARAMETER Redo
    Stage name to pass as --redo (optional). 'decompile' cascades to all later stages.

.PARAMETER MinSuccessRate
    Minimum fraction of decompile samples that must succeed (default: 0.9).
    Exit code 1 if the gate fails.

.EXAMPLE
    .\run_deepzero.ps1 -Target corpus\sdi_pack
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo decompile
    .\run_deepzero.ps1 -Target corpus\windows_update -MinSuccessRate 0.85
#>
param(
    [Parameter(Mandatory)]
    [string]$Target,

    [string]$Pipeline = "deepzero\pipeline\pipeline.yaml",

    [string]$Redo = "",

    [double]$MinSuccessRate = 0.9
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── 1. Run the pipeline ────────────────────────────────────────────────────
$pipelineArgs = @("-m", "deepzero", "run", "-p", $Pipeline)
if ($Redo) { $pipelineArgs += "--redo", $Redo }
$pipelineArgs += $Target

Write-Host ""
Write-Host "[run_deepzero] pipeline start: python $($pipelineArgs -join ' ')" -ForegroundColor Cyan
python @pipelineArgs
$pipelineExit = $LASTEXITCODE
if ($pipelineExit -ne 0) {
    Write-Error "[run_deepzero] pipeline exited $pipelineExit"
    exit $pipelineExit
}

# ── 2. Locate the work directory ──────────────────────────────────────────
$yamlName = (Select-String -Path $Pipeline -Pattern "^name:").Line -replace "^name:\s*",""
if (-not $yamlName) { $yamlName = "byovd-loldrivers" }
$corpusBase  = Split-Path $Target -Leaf
$workParent  = "deepzero\work\$yamlName"

$allWorkDirs = @(Get-ChildItem -Path $workParent -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$corpusBase-*" } |
    Sort-Object LastWriteTime -Descending)

if (-not $allWorkDirs) {
    Write-Warning "[run_deepzero] cannot locate work dir under $workParent\$corpusBase-* — skipping gate"
    exit 0
}

$workDir = $allWorkDirs[0].FullName

if ($allWorkDirs.Count -gt 1) {
    Write-Host "[run_deepzero] multiple work dirs found — using most recent:" -ForegroundColor Yellow
    $allWorkDirs | ForEach-Object {
        $marker = if ($_.FullName -eq $workDir) { " <-- selected" } else { "" }
        Write-Host "  $($_.Name)  ($($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))$marker"
    }
} else {
    Write-Host "[run_deepzero] work dir: $workDir"
}

# ── 3. Decompile health gate ───────────────────────────────────────────────
Write-Host ""
Write-Host "[run_deepzero] gate check: $workDir (min success rate: $MinSuccessRate)" -ForegroundColor Cyan
python deepzero\check_pipeline_health.py `
    --work-dir $workDir `
    --stage decompile `
    --min-success-rate $MinSuccessRate

$gateExit = $LASTEXITCODE
if ($gateExit -ne 0) {
    Write-Host ""
    Write-Error "[run_deepzero] GATE FAILED — decompile success rate below $MinSuccessRate. Fix decompile stage and re-run with -Redo decompile."
    exit $gateExit
}

Write-Host ""
Write-Host "[run_deepzero] gate passed." -ForegroundColor Green
