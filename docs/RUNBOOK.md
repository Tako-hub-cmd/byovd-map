# RUNBOOK — Repeat Run

Step-by-step instructions for repeating the BYOVD pipeline from scratch on a fresh VM.

**VM rule:** Snapshot before every driver load. No test without a prior snapshot.

---

## Prerequisites

### Host machine

```powershell
# Install build toolchain (once per machine)
winget install Microsoft.VisualStudio.2022.BuildTools
winget install Kitware.CMake
winget install Python.Python.3.12

# Install Python packages (all versions pinned in requirements.txt)
pip install -r requirements.txt

# Install semgrep
pip install semgrep
```

> **DeepZero install:** NEVER run `pip install deepzero` — that installs a different unrelated
> package that shadows the vendored engine on `sys.path`. Always use `pip install -r requirements.txt`.
>
> **PyGhidra version lock:** `pyghidra` must match Ghidra's minor version.
> `pyghidra==3.2.0` → Ghidra 12.2 (`C:\tools\ghidra_12.2_PUBLIC`).
> A mismatch causes silent failures — the stage exits 0 but writes no results.
> See `patches/deepzero-pyghidra.patch` for the fix applied to DeepZero's
> `ghidra_decompile.py` and `extract_dispatch.py`.

### VM (Hyper-V, disposable)

- Windows 10/11, 64-bit
- TestSigning mode **OFF** (we use real signed drivers)
- Secure Boot: ON
- WDAC: default policy (see NOTE below for reference test)
- Take "CLEAN" snapshot before any driver load

---

## Build

```powershell
cd C:\Users\110ha\Desktop\byovd-map

# Initialise submodule (vendor/phnt) — required on every fresh clone
git submodule update --init --recursive

cd mapper
cmake -B build -G "Visual Studio 17 2022" -A x64 -DPHNT_DIR=..\vendor\phnt
cmake --build build --config Release
```

Build products:
- `build\Release\byovd_mapper.lib`
- `build\Release\probe.exe`
- `build\Release\p6_ioctl_poc.exe`

Build detector:

```powershell
cd C:\Users\110ha\Desktop\byovd-map\detector
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
# build\Release\scan.exe
```

---

## DeepZero Pipeline (P3/P4)

> **Always use `run_deepzero.ps1`, never `python -m deepzero run` directly.**
> The wrapper runs the pipeline and then enforces the decompile health gate
> automatically — without it, the pipeline exits 0 even with 70 % failure.

```powershell
cd C:\Users\110ha\Desktop\byovd-map

# Normal run
.\run_deepzero.ps1 -Target corpus\sdi_pack

# After a Ghidra/tool fix, cascade from decompile:
.\run_deepzero.ps1 -Target corpus\sdi_pack -Redo decompile
```

### sink_filter calibration (dry-run)

**Time budget:** `-Redo sink_filter` reruns sink_filter AND every stage after it
(deepzero has no `--stop-after`). In dry-run mode nothing is filtered, so all
samples reach decompile. Budget ~1.5 h on a 16 GB VM at 2 workers before starting.
Use `-SkipGate` so a borderline decompile rate does not fail the calibration run.

```powershell
# Calibration run — threshold 3 (default):
.\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter -DryRun -SkipGate

# Sweep a different threshold (wrapper patches the YAML; original is never changed):
.\run_deepzero.ps1 -Target corpus\sdi_pack -Redo sink_filter -DryRun -Threshold 4 -SkipGate
```

The wrapper creates a temporary copy of `pipeline.yaml` with `sink_filter.dry_run=true` and
`sink_filter.pass_threshold=N` patched in, then deletes it after the run.
`deepzero run` has no `--config` flag; there is no other way to pass these overrides.

Aggregate cut rates from `state.json`, not log lines.
Read `sink_score` and `sink_filter_source` per entry for the full picture:

```powershell
# Cut-rate + source distribution for a given threshold
python -c "
import json, pathlib, sys
from collections import Counter
threshold = int(sys.argv[1]) if len(sys.argv) > 1 else 3
work = sorted(pathlib.Path('deepzero/work').glob('byovd-loldrivers/*/state.json'))[-1]
entries = json.loads(work.read_text())
scores  = [(e.get('sink_filter', {}).get('sink_score'),
            e.get('sink_filter', {}).get('sink_filter_source', 'unknown'))
           for e in entries.values()
           if 'sink_filter' in e]
scored  = [(s, src) for s, src in scores if s is not None]
would_filter = sum(1 for s, _ in scored if s < threshold)
src_pass   = Counter(src for s, src in scored if s >= threshold)
src_filter = Counter(src for s, src in scored if s < threshold)
print(f'threshold={threshold}  total={len(scored)}  filter={would_filter}  pass={len(scored)-would_filter}  cut={would_filter/len(scored):.1%}')
print('pass by source:  ', dict(src_pass))
print('filter by source:', dict(src_filter))
" 3
```

The wrapper:
1. Runs `python -m deepzero run`
2. Finds the work directory automatically
3. Calls `check_pipeline_health.py --stage decompile --min-success-rate 0.9`
4. **Exits 1 if the gate fails** — do not proceed to corpus expansion until it exits 0

If you must run `python -m deepzero run` directly (e.g. in background), run the
gate manually afterwards:

```powershell
python deepzero\check_pipeline_health.py `
    --work-dir deepzero\work\byovd-loldrivers\sdi_pack-* `
    --stage decompile --min-success-rate 0.9
```

---

## P1–P5 Pipeline

```powershell
cd C:\Users\110ha\Desktop\byovd-map

# 1. Download LOLDrivers blocklist
python pipeline\update_blocklist.py

# 2. Static analysis on corpus
python pipeline\static_analysis.py corpus\

# 3. Filter against blocklist
python pipeline\filter_blocklist.py

# 4. Signature verification (requires signtool and certutil in PATH)
.\harness\check_sigs.ps1

# 5. DeepZero analysis on candidates
python pipeline\run_deepzero.py

# Gate: 8 WHQL loadable candidates present in db/byovd.db
python db\query.py --gate p5
```

---

## P6 — IOCTL Discovery (VM)

**On VM (after CLEAN snapshot):**

```powershell
# Copy p6_ioctl_poc.exe and the target driver to VM
# Run as Administrator
.\p6_ioctl_poc.exe <path\to\driver.sys>

# Look for lines containing [MAP HIT] or [VA!]
# Record confirmed IOCTL codes
```

Revert VM to CLEAN snapshot after each attempt.

---

## P7–P8 — Mapper Tests (VM)

**On VM (after CLEAN snapshot):**

```powershell
# From host, invoke via Hyper-V remoting (see harness/e2e.ps1)
.\harness\e2e.ps1 -VMName "TestVM" -SnapshotName "CLEAN" -DriverPath <path>

# Acceptance criteria (P8):
#   test_mz_read:   nt!MZ read == 0x5A4D
#   test_magic:     write/readback 0xDEADBEEFCAFEBABE
#   stability:      10 cycles without bugcheck
```

---

## P9 — Stealth (VM)

Enable measures one at a time, verifying P8 after each:

```powershell
# Individual measure test
.\harness\e2e.ps1 -Stealth "tag"
.\harness\e2e.ps1 -Stealth "tag,regpath"
.\harness\e2e.ps1 -Stealth "tag,regpath,driverobj"
.\harness\e2e.ps1 -Stealth "tag,regpath,driverobj,cleanup"
.\harness\e2e.ps1 -Stealth "tag,regpath,driverobj,cleanup,headers"
.\harness\e2e.ps1 -Stealth "all"

# P9 acceptance checks (manual, on VM after full-stealth run):
#   sc query <prim-svc>           → SERVICE_STOPPED or not found
#   \Driver\ enumeration          → no payload object
#   pool scan via scan.exe        → score ≤ 35
#   P8 e2e with --stealth=all     → still green
#   10 cycles, no bugcheck        → pass
```

---

## P10 — Detector Validation (VM)

**NOTE on iqvw64e.sys (kdmapper reference):**  
`iqvw64e.sys` (Intel Network Adapter Diagnostic Driver) is on Microsoft's WDAC blocklist in Windows 24H2.  
To test with kdmapper as reference:  
- Option A: Use a VM running Windows 10 build ≤ 19045 (blocklist not present).  
- Option B: Temporarily remove the WDAC policy `Microsoft Windows Driver Policy` on the test VM.  
  ```powershell
  # On VM (dangerous — revert snapshot afterwards):
  Set-RuleOption -FilePath "$env:WinDir\System32\CodeIntegrity\SiPolicy.p7b" -Option 3  # Unsigned System Integrity Policy
  ```

```powershell
# 1. True-positive: load kdmapper reference on VM, run detector
.\detector\scan.ps1 -TruePositive

# 2. True-negative: unload kdmapper, load sc.exe-managed known-good driver
sc create testdrv binPath= C:\Windows\System32\drivers\<known-good.sys> type= kernel
sc start testdrv
.\detector\scan.ps1 -TrueNegative
sc stop testdrv
sc delete testdrv

# P10 acceptance:
#   kdmapper → score ≥ 50, runs 1+2 scores match
#   sc driver → score < 50, runs 1+2 scores match
#   Each check produces individual finding with evidence
```

---

## PyGhidra branch rebase (when upstream ships a new pyghidra version)

```powershell
# Add the upstream DeepZero remote if it does not exist yet
git remote add upstream https://github.com/416rehman/deepzero
git fetch upstream

# Rebase our isolated patch branch onto the upstream pyghidra branch
git rebase upstream/pyghidra local/pyghidra
```

The `local/pyghidra` branch contains only the pyghidra compatibility patch — keep
it isolated so a future rebase stays clean. Never merge it into `master` directly;
apply it via `git cherry-pick` or a patch file.

---

## Final deliverables checklist

- [ ] `mapper/build/Release/probe.exe` — P8 acceptance binary
- [ ] `db/byovd.db` — driver DB with N confirmed families
- [ ] `detector/build/Release/scan.exe` — P10 detector
- [ ] `docs/STEALTH.md` — stealth measure documentation
- [ ] `docs/METHODOLOGY.md` — per-driver methodology
- [ ] `docs/RUNBOOK.md` — this file
- [ ] `evidence/<sha8>_<family>/` — evidence folders per driver
