# BYOVD Research Methodology

Per-driver research methodology for the byovd-map pipeline.

---

## Driver investigation template

For each driver family identified by `pipeline/static_analysis.py`, the following
steps establish whether it is usable as a BYOVD primitive.

### Step 1 — Static classification

**Tool:** `pipeline/static_analysis.py`  
**Output:** `candidates.json`

Checks performed:
1. Architecture: must be x64 PE.
2. Signing: must have valid Authenticode chain.
3. Imports: `MmMapIoSpace`/`MmMapIoSpaceEx`, `ExAllocatePool*`, `RtlCopyMemory`, or similar.
4. IOCTL table: `IRP_MJ_DEVICE_CONTROL` handler present, candidate codes extracted.
5. Device name: `\Device\` or `\DosDevices\` string references.
6. Blocklist: SHA-256 not in `loldrivers.io` blocklist.

**Acceptance:** Candidates with score ≥ 3 of 6 proceed to P6.

### Step 2 — IOCTL discovery (P6, VM only)

**Tool:** `harness/p6_ioctl_poc.cpp`  
**VM rule:** Snapshot before each load. Never run outside a disposable VM.

Procedure:
1. Load driver as SCM service.
2. Open device handle.
3. Phase 1: blind probe — zero-filled input, all candidate IOCTLs.
4. Phase 2: `MmMapIoSpace`-style layout probe — `{phys_lo(4), phys_hi(4), size(8)}`.
5. Phase 3: device-family-specific probes (e.g. RTL8168 register read).

Success criteria: At least one IOCTL returns a VA from physical address mapping (`[MAP HIT]`).

**Output:** Confirmed IOCTL codes → update `adapters/<sha8>_<family>.cpp`.

### Step 3 — Adapter implementation

**File:** `mapper/src/adapters/<sha8>_<family>.cpp`  
**Interface:** `IPrimitive` from `primitive.hpp`

Required capabilities per adapter:
- `phys_rw` (minimum) — `map_physical` / `unmap_physical` via confirmed IOCTL
- `arb_read` / `arb_write` — derived from physical R/W + ntoskrnl base
- `alloc_pool` — optional, via secondary IOCTL if available
- `execute` — optional, via ROP chain or secondary IOCTL

If only `phys_rw` is available:
- Read ntoskrnl via `nt::find_ntoskrnl_base()` (MmMapIoSpace → scan for MZ at known range)
- Derive `arb_read`/`arb_write` via CR3-based physical page walk

### Step 4 — P7 unit tests

**Tool:** `harness/probe.cpp --unit`

Tests:
1. `test_mz_read()`: Read 2 bytes at ntoskrnl base → expect `0x5A4D`.
2. `test_magic_write()`: Write `0xDEADBEEFCAFEBABE` to a known address, read back.
3. Load/unload cycle × 10.

Gate: all three green → P7 PASS.

### Step 5 — P8 E2E test

**Tool:** `harness/e2e.ps1`

Tests the full map_driver() flow:
1. Snapshot VM.
2. Load driver + run probe.exe.
3. Verify ntoskrnl MZ read, magic write/readback.
4. 10 load/unload cycles without bugcheck.

Gate: P8 acceptance criteria fully green.

### Step 6 — P9 Stealth

**Tool:** `mapper.exe --stealth=<flags>` + `harness/e2e.ps1`

Procedure:
1. Enable one measure at a time, re-run e2e.ps1.
2. If P8 still green, add next measure.
3. Final: all six active, e2e.ps1 green, detector score ≤ 35.

### Step 7 — P10 Detector validation

**Tool:** `detector/scan.ps1 -TruePositive` / `-TrueNegative`

Procedure:
1. Load kdmapper reference on VM (see NOTE in RUNBOOK).
2. Run `scan.ps1 -TruePositive` → score ≥ 50 expected.
3. Unload kdmapper, load sc-managed driver.
4. Run `scan.ps1 -TrueNegative` → score < 50 expected.
5. Run each scenario twice → verify determinism (scores must match).

---

## Evidence folder structure

For each confirmed driver family, create:

```
evidence/
  <sha8>_<family>/
    static_analysis.json    # output of static_analysis.py
    ioctl_discovery.txt     # p6_ioctl_poc output (from VM)
    p8_acceptance.txt       # e2e.ps1 output
    p9_stealth.txt          # e2e.ps1 with --stealth=all
    p10_detector.json       # scan.ps1 output
    certificate.pem         # driver's Authenticode cert chain
    hashes.txt              # MD5, SHA1, SHA256
```

---

## Non-goals (verbatim from project spec)

- Anticheat bypass
- Obfuscation for malicious use
- Commercial distribution
- CVE disclosure
