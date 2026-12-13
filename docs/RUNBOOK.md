# byovd-map — Runbook

## Purpose
Research pipeline for identifying and validating BYOVD mapper primitives in
signed, yet vulnerable, kernel drivers.  
**Non-goals:** anticheat bypass, obfuscation, CVE reporting, commercial distribution.

---

## Prerequisites

| Tool | Min version | Install |
|------|-------------|---------|
| Python | 3.12 | `winget install Python.Python.3.12` |
| CMake | 3.28 | `winget install Kitware.CMake` |
| WDK | 10.0.26100.0 | Windows 11 24H2 WDK |
| phnt | pinned commit | clone to `vendor/phnt/` |
| Hyper-V VM | Windows 11 | test-signing on, no HVCI |

Pin all versions in `tools/versions.txt` after first use.

---

## Phase 0 — VM Setup (do once)

1. Create Hyper-V VM named `byovd-test`.
2. Enable test-signing: `bcdedit /set testsigning on`
3. Disable HVCI / Memory Integrity in Windows Security.
4. Take a "clean-baseline" checkpoint.
5. Enable PowerShell Direct (VM must be on the same Hyper-V host).

---

## Phase P0–P2 — Corpus & Filter

```powershell
# Fetch driver corpus
python pipeline/fetch_corpus.py --sdi-url <URL_TO_SDI_ZIP>

# Filter against LOLDrivers + MSFT blocklist
python pipeline/filter_blocklist.py \
    --loldrivers-json path\to\loldrivers.json \
    --msft-blocklist  path\to\msft_blocklist.txt
```

Outputs: `corpus/wu_catalog/candidates.json`

---

## Phase P3–P4 — Static Analysis & Dedup

```powershell
# Run static analysis (replace deepzero with your tool)
python pipeline/run_deepzero.py --tool path\to\tool.exe --workers 4

# Deduplicate by driver family
python pipeline/dedup_families.py
```

Outputs: `corpus/wu_catalog/analysis/*.json`, `corpus/wu_catalog/deduped.json`

---

## Phase P5–P6 — LLM Triage + Adversarial Review (Gate)

For each candidate in `deduped.json`:

1. Fill `triage/prompt_mapper.txt` with driver name, sha256, and analysis JSON.
2. Send to LLM → save response as `<sha8>_assessment.json`.
3. Fill `triage/verifier_prompt.txt` with the assessment JSON.
4. Send to adversarial LLM → save as `<sha8>_review.json`.
5. **Gate:** only proceed if `revised_verdict == "VIABLE"` and `confidence != "LOW"`.

---

## Phase P7 — Write Adapter

1. Create `mapper/src/adapters/<sha8>_<name>.cpp` implementing `byovd::IPrimitive`.
2. Register it in `byovd::make_adapter()` by SHA-256.
3. Add the source to `CMakeLists.txt`.
4. Build:
   ```powershell
   cmake -S mapper -B mapper/build -DPHNT_DIR=vendor/phnt
   cmake --build mapper/build --config Release
   ```

---

## Phase P8 — Acceptance Test (Definition of Done)

**Rule: take a snapshot before every load. No exceptions.**

```powershell
# Full end-to-end run
.\harness\e2e.ps1 `
    -DriverPath "corpus\sdi_pack\<target>.sys" `
    -DriverSha256 "<full sha256>" `
    -ProbePath "mapper\build\Release\probe.exe"
```

Acceptance criteria (all three must pass):

| Test | Criterion |
|------|-----------|
| MZ read | `kread(ntoskrnl_base) == 0x5A4D` |
| Magic write | Write 0xDEADBEEFCAFEBABE, read back same value |
| Stability | 10 load/unload cycles, no bugcheck |

Evidence saved to `findings/<sha8>-e2e-<timestamp>/evidence/`.

---

## Generating a Finding Report

```powershell
python triage/report.py `
    --sha8     "<first 8 chars>" `
    --name     "<driver name>" `
    --sha256   "<full sha256>" `
    --assessment "<sha8>_assessment.json" `
    --review     "<sha8>_review.json"
```

Creates `findings/<sha8>-<name>/README.md` and inserts a row into `db/drivers.sqlite`.

---

## Repo Hygiene

- `corpus/sdi_pack/` and `db/` are gitignored — never commit binaries.
- Each finding gets its own directory under `findings/` with `README.md`,
  `METHODOLOGY.md`, `poc/`, and `evidence/`.
- Always restore to the pre-load snapshot after each test session.
