<#
.SYNOPSIS
    Run the DeepZero pipeline and enforce the decompile health gate automatically.

.DESCRIPTION
    Wraps 'python -m deepzero run' and runs check_pipeline_health.py after every
    run so that a decompile success_rate below --MinSuccessRate causes a hard exit.
    Without this wrapper the pipeline always exits 0, masking silent failures.

    deepzero run has no --config flag.  The -DryRun and -Threshold convenience
    switches work by writing a temporary copy of the pipeline YAML with the
    sink_filter config block patched in-memory; the temp file is deleted after
    the run regardless of success or failure.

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
    Patches sink_filter.config.dry_run = true in a temp copy of the pipeline
    YAML before the run.  The original YAML is never modified.

.PARAMETER Threshold
    Patches sink_filter.config.pass_threshold = N in a temp copy of the
    pipeline YAML.  Accepts 0 (pass everything) through any positive integer.
    Use for calibration sweeps without editing pipeline.yaml.

.PARAMETER ExtraArgs
    Additional arguments passed verbatim to 'python -m deepzero run'
    (e.g. valid deepzero flags such as --refresh, --verbose).
    NOTE: deepzero run does NOT accept --config; use -DryRun/-Threshold
    for sink_filter config overrides, or edit pipeline.yaml directly.

.EXAMPLE
    # Normal run
    .\run_deepzero.ps1 -Target corpus\sdi_pack

    # Cascade from decompile after a Ghidra fix
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo decompile

    # sink_filter calibration: dry-run, skip gate, threshold 3 (default)
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter -DryRun -SkipGate

    # sink_filter calibration: sweep threshold 4
    .\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter -DryRun -Threshold 4 -SkipGate

    # Pass raw deepzero flags through (not --config -- that flag does not exist)
    .\run_deepzero.ps1 -Target corpus\sdi_pack --verbose --refresh
#>
param(
    [Parameter(Mandatory)]
    [string]$Target,

    [string]$Pipeline = "deepzero\pipeline\pipeline.yaml",

    [string]$Redo = "",

    [double]$MinSuccessRate = 0.9,

    [switch]$SkipGate,

    [switch]$DryRun,

    # -Threshold 0 (pass everything) is a valid calibration point.
    # Detected via $PSBoundParameters.ContainsKey('Threshold'), not by truthiness.
    [int]$Threshold = 0,

    # Captures extra deepzero flags.  --config is NOT one of them -- deepzero run
    # has no --config option.  Use -DryRun / -Threshold for config overrides.
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$ExtraArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# -- 0. Patch pipeline YAML for calibration flags ---------------------------
# deepzero run has no --config flag.  The only way to override sink_filter
# config is to pass a modified YAML.  We write a temp copy and delete it
# regardless of run outcome.
$effectivePipeline = $Pipeline
$tempYaml = $null

if ($DryRun -or $PSBoundParameters.ContainsKey('Threshold')) {
    # Write the temp YAML beside the original so that deepzero resolves
    # pipeline_dir = deepzero\pipeline\, keeping pipeline_dir.parent\processors
    # = deepzero\processors on the search path.  A %TEMP% path gives a wrong
    # pipeline_dir and breaks processor resolution.
    $tempYaml = Join-Path (Split-Path $Pipeline -Parent) "deepzero_calibration_$(Get-Random).yaml"

    $overrideList = @()
    if ($DryRun)                                           { $overrideList += "dry_run=true" }
    if ($PSBoundParameters.ContainsKey('Threshold'))       { $overrideList += "pass_threshold=$Threshold" }

    # Verify pyyaml is available before we try to use it.
    python -c "import yaml" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[run_deepzero] pyyaml not found — install it with: pip install pyyaml"
        exit 1
    }

    # Exit 2 if the sink_filter stage is not found in the YAML (renamed, removed, etc.)
    # so a silent no-op patch does not fake a successful dry-run measurement.
    $patchScript = @'
import yaml, sys
src = sys.argv[1]; dst = sys.argv[2]
overrides = {}
for p in sys.argv[3:]:
    k, v = p.split("=", 1)
    overrides[k] = (True  if v == "true"  else
                    False if v == "false" else
                    int(v) if v.lstrip("-").isdigit() else v)
with open(src, encoding="utf-8") as f:
    cfg = yaml.safe_load(f)
hit = False
for stage in cfg.get("stages", []):
    if stage.get("name") == "sink_filter":
        stage.setdefault("config", {}).update(overrides)
        hit = True
if not hit:
    print("ERROR: sink_filter stage not found in pipeline YAML -- was it renamed?", file=sys.stderr)
    sys.exit(2)
with open(dst, "w", encoding="utf-8") as f:
    yaml.dump(cfg, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
'@
    python -c $patchScript $Pipeline $tempYaml @overrideList
    $patchExit = $LASTEXITCODE
    if ($patchExit -eq 2) {
        Write-Error "[run_deepzero] sink_filter stage not found in $Pipeline — cannot apply calibration patch"
        exit 1
    } elseif ($patchExit -ne 0) {
        Write-Error "[run_deepzero] Failed to patch pipeline YAML for calibration (exit $patchExit)"
        exit 1
    }
    $effectivePipeline = $tempYaml
    Write-Host "[run_deepzero] calibration patch: $($overrideList -join ', ')" -ForegroundColor Cyan
}

# -- 1. Run the pipeline ----------------------------------------------------
$pipelineArgs = @("-m", "deepzero", "run", "-p", $effectivePipeline)
if ($Redo)      { $pipelineArgs += "--redo", $Redo }
if ($ExtraArgs) { $pipelineArgs += $ExtraArgs }
$pipelineArgs += $Target

Write-Host ""
Write-Host "[run_deepzero] pipeline start: python $($pipelineArgs -join ' ')" -ForegroundColor Cyan
if ($DryRun) {
    Write-Host "[run_deepzero] DRY RUN -- sink_filter will not filter samples." -ForegroundColor Yellow
    Write-Host "[run_deepzero] NOTE: --redo reruns this stage AND all subsequent stages." -ForegroundColor Yellow
    Write-Host "[run_deepzero] All samples will reach decompile (~1.5 h on 16 GB / 2 workers)." -ForegroundColor Yellow
}

$pipelineExit = 0  # initialise before try so Set-StrictMode doesn't fire on exception
try {
    python @pipelineArgs
    $pipelineExit = $LASTEXITCODE
} finally {
    # Always clean up temp YAML, even if the run was interrupted.
    if ($tempYaml -and (Test-Path $tempYaml)) {
        Remove-Item $tempYaml -Force -ErrorAction SilentlyContinue
        Write-Host "[run_deepzero] temp YAML removed." -ForegroundColor DarkGray
    }
}

if ($pipelineExit -ne 0) {
    Write-Error "[run_deepzero] pipeline exited $pipelineExit"
    exit $pipelineExit
}

# -- 2. Locate the work directory -------------------------------------------
$yamlName = (Select-String -Path $Pipeline -Pattern "^name:").Line -replace "^name:\s*",""
if (-not $yamlName) { $yamlName = "byovd-loldrivers" }
$corpusBase = Split-Path $Target -Leaf
$workParent = "deepzero\work\$yamlName"

$allWorkDirs = @(Get-ChildItem -Path $workParent -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$corpusBase-*" } |
    Sort-Object LastWriteTime -Descending)

if (-not $allWorkDirs) {
    Write-Warning "[run_deepzero] cannot locate work dir under $workParent\$corpusBase-* -- skipping gate"
    exit 0
}

$workDir = $allWorkDirs[0].FullName

if ($allWorkDirs.Count -gt 1) {
    Write-Host "[run_deepzero] multiple work dirs found -- using most recent:" -ForegroundColor Yellow
    $allWorkDirs | ForEach-Object {
        $marker = if ($_.FullName -eq $workDir) { " <-- selected" } else { "" }
        Write-Host "  $($_.Name)  ($($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))$marker"
    }
} else {
    Write-Host "[run_deepzero] work dir: $workDir"
}

# -- 3. Decompile health gate -----------------------------------------------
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
    Write-Error "[run_deepzero] GATE FAILED -- decompile success rate below $MinSuccessRate. Fix decompile stage and re-run with -Redo decompile."
    exit $gateExit
}

Write-Host ""
Write-Host "[run_deepzero] gate passed." -ForegroundColor Green
