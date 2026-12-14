<#
.SYNOPSIS
    P5 Signature and Load Gate — sets cert fields in db/drivers.sqlite.
.DESCRIPTION
    For each candidate driver (verdict='candidate') in the DB:
      - signtool verify /a /v
      - certutil -verify -urlfetch (revocation check)
      - Cross-cert heuristic (pre-2016 timestamp → cannot_load)
      - WHQL / Attestation detection from catalog
      - HVCI probe: load with Memory Integrity on, check CI log
    Updates verdict to 'cannot_load' (with reason) or keeps 'candidate'.

.PARAMETER DbPath
    Path to db/drivers.sqlite (default: db/drivers.sqlite relative to script).
.PARAMETER CorpusDir
    Path containing the .sys files indexed by pipeline/index.py.
.PARAMETER SigntoolPath
    Path to signtool.exe (auto-detected from WDK if omitted).
.EXAMPLE
    .\check_sigs.ps1 -CorpusDir "corpus\sdi_pack"
#>
param(
    [string]$DbPath     = "",
    [string]$CorpusDir  = "corpus",
    [string]$SigntoolPath = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

if (-not $DbPath)      { $DbPath = Join-Path $root "db\drivers.sqlite" }
if (-not (Test-Path $DbPath)) { Write-Error "[check_sigs] DB not found: $DbPath"; exit 1 }

# Auto-detect signtool
if (-not $SigntoolPath) {
    $SigntoolPath = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" `
        -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "x64" } | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $SigntoolPath -or -not (Test-Path $SigntoolPath)) {
    Write-Warning "[check_sigs] signtool not found — skipping digital-signature checks"
    $SigntoolPath = $null
}
Write-Host "[check_sigs] signtool: $SigntoolPath"

# Load SQLite via Python using a temp script file to avoid quoting issues
function Invoke-Sql {
    param([string]$Sql, [switch]$Query)
    $tmpFile = [System.IO.Path]::GetTempFileName() + ".py"
    $isQuery = if ($Query) { "True" } else { "False" }
    # Write Python script with the SQL embedded as a raw string assignment
    $sqlEscaped = $Sql -replace '\\', '\\\\' -replace '"', '\"' -replace '\r?\n', ' '
    @"
import sqlite3, json
con = sqlite3.connect(r"$DbPath")
con.row_factory = sqlite3.Row
cur = con.execute("$sqlEscaped")
if ${isQuery}:
    rows = [dict(r) for r in cur.fetchall()]
    print(json.dumps(rows))
else:
    con.commit()
con.close()
"@ | Set-Content -Path $tmpFile -Encoding UTF8
    try {
        if ($Query) { python $tmpFile | ConvertFrom-Json }
        else        { python $tmpFile }
    } finally {
        Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
    }
}

# Fetch candidates
$candidates = Invoke-Sql -Sql "SELECT id, sha256, filename FROM driver WHERE verdict = 'candidate'" -Query
Write-Host "[check_sigs] Checking $($candidates.Count) candidates…"

foreach ($row in $candidates) {
    $sha256   = $row.sha256
    $filename = $row.filename
    $syspath  = Join-Path $CorpusDir $filename

    if (-not (Test-Path $syspath)) {
        Write-Warning "[check_sigs] File not found: $syspath — skipping"
        continue
    }

    $revoked = 0; $whql = 0; $attestation = 0; $hvci_ok = 0
    $wdac_crosscert = 0; $cannot_load_reason = ""

    # --- signtool verify ---
    if ($SigntoolPath) {
        $st = & $SigntoolPath verify /a /v "$syspath" 2>&1
        $stOut = $st -join "`n"

        if ($stOut -match "The signature is timestamped") {
            # Extract year from timestamp
            if ($stOut -match "Signing time:\s+\d+/\d+/(\d{4})") {
                $year = [int]$Matches[1]
                if ($year -lt 2016) {
                    $wdac_crosscert = 1
                    $revoked = 0  # not revoked per se, but cross-cert
                }
            }
        }

        if ($stOut -match "CERT_E_REVOKED|0x80092010|certificate is revoked") { $revoked = 1 }

        # WHQL: Microsoft Windows Hardware Compatibility Publisher or similar
        if ($stOut -match "Windows Hardware Compatibility Publisher|WHQL") { $whql = 1 }

        # Attestation sign: Microsoft Windows Third Party Component CA
        if ($stOut -match "Third Party|Attestation") { $attestation = 1 }
    }

    # --- certutil revocation ---
    try {
        $cuOut = certutil -verify -urlfetch "$syspath" 2>&1 | Out-String
        if ($cuOut -match "CERT_E_REVOKED|0x80092010|Revocation reason") { $revoked = 1 }
    } catch {}

    # --- Determine verdict ---
    $verdict = "candidate"
    if ($revoked) {
        $verdict = "cannot_load"; $cannot_load_reason = "certificate revoked"
    } elseif ($wdac_crosscert -and (-not $whql) -and (-not $attestation)) {
        $verdict = "cannot_load"; $cannot_load_reason = "cross-cert pre-2016, not WHQL"
    } elseif ((-not $whql) -and (-not $attestation)) {
        $verdict = "cannot_load"; $cannot_load_reason = "not WHQL and not attestation-signed"
    }

    # TODO: HVCI probe requires a reboot cycle — set hvci_ok manually after testing
    # For now mark as unknown (0) and update after the HVCI VM test

    $update = @"
UPDATE driver SET
    revoked=$revoked, whql=$whql, attestation=$attestation,
    wdac_crosscert=$wdac_crosscert, hvci_ok=$hvci_ok,
    verdict='$verdict', cannot_load_reason='$cannot_load_reason'
WHERE sha256='$sha256'
"@
    Invoke-Sql -Sql $update
    $icon = if ($verdict -eq "candidate") { "[OK]" } else { "[--]" }
    Write-Host "$icon $filename  revoked=$revoked whql=$whql attest=$attestation  verdict=$verdict"
}

# Gate summary
$survivors = Invoke-Sql -Sql "SELECT COUNT(*) as n FROM driver WHERE verdict='candidate' AND revoked=0 AND (whql=1 OR attestation=1)" -Query
$n = $survivors[0].n
Write-Host "`n[check_sigs] P5 Gate: $n loadable candidates (need ≥ 3)"
if ($n -lt 3) { Write-Warning "Gate not met — broaden corpus or relax HVCI filter and retry." }
