# P9 Stealth Measures

Six individually-switchable measures. Enable via `--stealth=<comma-list>` or `--stealth=all`.

---

## Measure 1 — `headers` (HEADERS)

**What it does:**  
After `DriverEntry` returns, zeroes the first `SizeOfHeaders` bytes at the kernel VA.  
This destroys the MZ/PE/DOS-stub/NT-headers/section-table.

**Effect:**  
Pool scan for `4D 5A` (MZ) or `50 45 00 00` (PE\0\0) at the mapped address finds nothing.

**Counter-check:**  
`SystemBigPoolInformation` still shows the allocation (by tag and size).  
Check 1 of the detector (`pool_pe_scan`) cannot read pool content without a kernel primitive,  
so it falls back to tag-and-size heuristics.

**Order constraint:**  
Must run AFTER `CLEANUP` (see below), because CLEANUP uses section header data.  
Both run after entry returns. This order is enforced in `stealth_post_entry()`.

---

## Measure 2 — `free` (FREE)

**What it does:**  
Calls `ControlService(SERVICE_CONTROL_STOP)` then `DeleteService()` on the primitive driver's SCM entry.  
Waits up to 3 seconds for `SERVICE_STOPPED`.

**Effect:**  
`sc query <svc>` shows no entry.  
`\Device\<device>` object is removed when the driver unloads.  
Registry key `HKLM\SYSTEM\CCS\Services\<svc>` is deleted.

**Counter-check:**  
If the payload driver itself still runs (and has its own device), `\Device\` enumeration still finds it.  
This measure removes the *primitive* only, not the payload.

**Order constraint:**  
Runs last (after CLEANUP and HEADERS) so the primitive is still available to perform them.

---

## Measure 3 — `tag` (TAG)

**What it does:**  
Passes a benign-looking Windows component tag to `alloc_kernel()` instead of the default `'BYVd'` tag.  
Tag is selected per-run from: `'COnP'`, `'St  '`, `'Spre'`, `'NRtl'`.

**Effect:**  
`SystemBigPoolInformation` tag column shows a tag that blends with NDIS/storport pool entries.

**Counter-check:**  
Detector check 1 looks at ALL unknown tags in the driver-image size range, not just `'BYVd'`.  
Using a genuinely Windows-owned tag (e.g. `'MmSt'`) would be harder to detect but risks  
confusion with real allocations. The chosen tags are NDIS-plausible but rarely seen in that size class.

**Order constraint:**  
Applied at `alloc_kernel()` time (before map), not post-entry.

---

## Measure 4 — `regpath` (REGPATH)

**What it does:**  
Allocates a kernel-mode `UNICODE_STRING` containing a fake `DriverRegistryPath` and passes it  
as `RDX` to `DriverEntry(DriverObject, RegistryPath)`.

**Effect:**  
If the payload driver logs or exposes its registry path, it shows a system component path  
(`\REGISTRY\MACHINE\...\Services\disk`, etc.) rather than the real service name.

**Counter-check:**  
Detection via registry diff (check 3) is unaffected — the primitive service entry is what matters there.  
The fake path only helps if the payload driver itself reads and stores the path.

**Order constraint:**  
Applied before `DriverEntry` call. Temporary allocation is freed after entry returns.

---

## Measure 5 — `driverobj` (DRIVEROBJ)

**What it does:**  
Allocates a minimal `DRIVER_OBJECT` in kernel pool with:  
- `Type=4`, `Size=0x150`, `Flags=DRVO_INITIALIZED`  
- `DriverName` → `\Driver\disk`  
- `DeviceObject=nullptr` (no device chain)  
- Dispatch table zeroed  

Passes this VA as `RCX` to `DriverEntry`.

**Effect:**  
If the payload iterates the driver dispatch table or checks `DriverObject->DriverName`,  
it sees a fake/minimal structure that does not reveal the BYOVD payload's identity.

**Counter-check:**  
Detector check 2 (`driver_object_diff`) compares `\Driver\` namespace against `SystemModuleInformation`.  
The fake DRIVER_OBJECT is not inserted into the `\Driver\` namespace (no `ObInsertObject`), so  
check 2 is unaffected either way.

**Order constraint:**  
Applied before `DriverEntry`. Freed (via `free_kernel`) after entry returns.

---

## Measure 6 — `cleanup` (CLEANUP)

**What it does:**  
After entry returns, zeroes the `.reloc` section and `.idata` section contents in kernel pool.  
Section ranges are recorded from the PE's section table in `map_driver()` before writing.

**Effect:**  
Reduces the pool footprint's resemblance to a PE image:  
- `.reloc` data pattern (DWORDs with specific upper 4-bit types) is gone  
- Import table / IAT is gone  

A pool scan that dumps pool content and looks for typical PE sub-structures finds less.

**Counter-check:**  
Section contents are zeroed but the headers may still exist (until `HEADERS` runs).  
If `HEADERS` is also active, CLEANUP must run first (enforced in code).  
Without a kernel read primitive, the detector cannot inspect pool content anyway.

**Order constraint:**  
Runs before HEADERS, after entry returns.

---

## Combined effects on P10 detector checks

| Detector Check            | Effect of all-stealth |
|---------------------------|----------------------|
| 1 pool_pe_scan            | Tag changed, content partially zeroed; check falls back to size heuristic |
| 2 driver_object_diff      | Unaffected (payload not in \Driver\ namespace) |
| 3 service_registry_diff   | FREE removes primitive service entry → check 3 score drops |
| 4 base_plausibility       | Unaffected (EnumDeviceDrivers vs SystemModuleInformation diff) |
| 5 image_size_mismatch     | Unaffected without kernel read |
| 6 timing_pool_vs_boot     | Unaffected (timing is load-time, not content) |

P9 acceptance target: detector score ≤ 35 with all-stealth active.

---

## Risk: stealth can break P8

Zeroing headers before `DriverEntry` returns would corrupt the payload.  
The order contract prevents this: entry is called first, cleanup runs after.

However, `FREE` stops the primitive driver, so any **post-entry kernel operations**  
that re-use the primitive (e.g. a second `write_kernel` call) will fail.

**Countermeasure:** run `harness/e2e.ps1` after each individual measure activation.  
Gate: P8 acceptance must remain green with full stealth enabled.
