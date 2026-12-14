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
    Stage name to pass as --redo (optional).
    NOTE: deepzero reruns this stage AND every stage after it.
    '-Redo sink_filter' on a dry-run pass therefore still triggers a full
    Ghidra run on all samples that pass the (unenforced) filter.
    Budget ~1.5 h on a 16 GB VM at 2 workers before starting.

.PARAMETER MinSuccessRate
    Minimum fraction of decompile samples that must succeed (default: 0.9).
    Exit code 1 if the gate fails.

.PARAMETER SkipGate
    Skip the decompile health gate.  Use for calibration / sink_filter
    dry-run passes where a gate failure would be a false signal.

.PARAMETER DryRun
    Convenience shorthand for --config sink_filter.dry_run=true.
    Equivalent to passing the flag directly via ExtraArgs.

.PARAMETER Threshold
    Convenience shorthand for --config sink_filter.pass_threshold=N.
    Use for calibration sweeps without editing pipeline.yaml.

.PARAMETER ExtraArgs
    Additional arguments passed verbatim to 'python -m deepzero run'
    (e.g. --config some.key=value).  Captured by ValueFromRemainingArguments
    so they do not need to be named: just append them after the named params.

.EXAMPLE
    # Normal run
    .\run_deepzero.ps1 -Target corpus\sdi_pack

    # Cascade from decompile after a Ghidra fix
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo decompile

    # sink_filter calibration: dry-run, skip gate, explicit threshold
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter `
        -DryRun -Threshold 3 -SkipGate

    # Same calibration sweep via raw --config passthrough
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter -SkipGate `
        --config sink_filter.dry_run=true --config sink_filter.pass_threshold=4
#>
param(
    [Parameter(Mandatory)]
    [string]$Target,

    [string]$Pipeline = "deepzero\pipeline\pipeline.yaml",

    [string]$Redo = "",

    [double]$MinSuccessRate = 0.9,

    [switch]$SkipGate,

    [switch]$DryRun,

    [int]$Threshold = 0,

    # Captures any extra flags (--config key=val, etc.) and forwards them verbatim.
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$ExtraArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── 1. Run the pipeline ────────────────────────────────────────────────────
$pipelineArgs = @("-m", "deepzero", "run", "-p", $Pipeline)
if ($Redo)      { $pipelineArgs += "--redo", $Redo }
if ($DryRun)    { $pipelineArgs += "--config", "sink_filter.dry_run=true" }
if ($Threshold) { $pipelineArgs += "--config", "sink_filter.pass_threshold=$Threshold" }
if ($ExtraArgs) { $pipelineArgs += $ExtraArgs }
$pipelineArgs += $Target

Write-Host ""
Write-Host "[run_deepzero] pipeline start: python $($pipelineArgs -join ' ')" -ForegroundColor Cyan
if ($DryRun -or ($ExtraArgs -match "dry_run=true")) {
    Write-Host "[run_deepzero] DRY RUN — sink_filter will not filter samples." -ForegroundColor Yellow
    Write-Host "[run_deepzero] NOTE: --redo reruns this stage AND all subsequent stages." -ForegroundColor Yellow
    Write-Host "[run_deepzero] All samples will reach decompile (~1.5 h on 16 GB / 2 workers)." -ForegroundColor Yellow
}
python @pipelineArgs
$pipelineExit = $LASTEXITCODE
if ($pipelineExit -ne 0) {
    Write-Error "[run_deepzero] pipeline exited $pipelineExit"
    exit $pipelineExit
}

# ── 2. Locate the work directory ──────────────────────────────────────────
$yamlName = (Select-String -Path $Pipeline -Pattern "^name:").Line -replace "^name:\s*",""
if (-not $yamlName) { $yamlName = "byovd-loldrivers" }
$corpusBase = Split-Path $Target -Leaf
$workParent = "deepzero\work\$yamlName"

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
if ($SkipGate) {
    Write-Host ""
    Write-Host "[run_deepzero] gate skipped (-SkipGate)." -ForegroundColor Yellow
    Write-Host "[run_deepzero] work dir for manual inspection: $workDir"
    exit 0
}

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
