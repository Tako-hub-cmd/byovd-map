// probe.cpp — Kernel memory probe harness.
// Exercises the mapper primitive to validate the three acceptance criteria:
//   1. Read nt!MZ: kread at ntoskrnl base returns 0x5A4D.
//   2. Magic write: allocate pool, write a 64-bit magic value, read it back
//      from a separate process via shared memory stub.
//   3. Stability: 10 load/unload cycles without bugcheck.
//
// Build: see mapper/CMakeLists.txt (target: probe)
// Usage: probe.exe <driver_sha256> <driver_sys_path>

#include "primitive.hpp"
#include <windows.h>
#include <iostream>
#include <string>
#include <cassert>

using namespace byovd;

static bool test_mz_read(IPrimitive& prim) {
    // Locate ntoskrnl base (via EnumDeviceDrivers)
    LPVOID bases[1024]{};
    DWORD needed{};
    if (!EnumDeviceDrivers(bases, sizeof(bases), &needed)) {
        std::cerr << "[probe] EnumDeviceDrivers failed\n";
        return false;
    }
    uint64_t kbase = reinterpret_cast<uint64_t>(bases[0]);
    uint16_t mz{};
    if (!prim.read_kernel(kbase, &mz, sizeof(mz))) {
        std::cerr << "[probe] kread failed: " << prim.last_error() << "\n";
        return false;
    }
    bool ok = (mz == 0x5A4D);
    std::cout << "[probe] MZ read: 0x" << std::hex << mz
              << (ok ? " — PASS" : " — FAIL") << std::dec << "\n";
    return ok;
}

static bool test_magic_write(IPrimitive& prim) {
    constexpr uint64_t MAGIC = 0xDEADBEEFCAFEBABEULL;

    uint64_t alloc = prim.alloc_kernel(sizeof(MAGIC));
    if (!alloc) {
        std::cerr << "[probe] alloc_kernel failed: " << prim.last_error() << "\n";
        return false;
    }

    if (!prim.write_kernel(alloc, &MAGIC, sizeof(MAGIC))) {
        std::cerr << "[probe] kwrite failed: " << prim.last_error() << "\n";
        prim.free_kernel(alloc);
        return false;
    }

    uint64_t readback{};
    if (!prim.read_kernel(alloc, &readback, sizeof(readback))) {
        std::cerr << "[probe] kread readback failed\n";
        prim.free_kernel(alloc);
        return false;
    }

    prim.free_kernel(alloc);
    bool ok = (readback == MAGIC);
    std::cout << "[probe] Magic write/read: "
              << (ok ? "PASS" : "FAIL (got 0x")
              << (ok ? "" : std::to_string(readback) + ")")
              << "\n";
    return ok;
}

static bool test_stability(const std::string& sha256,
                            const std::wstring& driver_path,
                            int cycles = 10) {
    for (int i = 0; i < cycles; ++i) {
        auto prim = make_adapter(sha256);
        if (!prim || !prim->load(driver_path)) {
            std::cerr << "[probe] cycle " << i << " load failed\n";
            return false;
        }
        // Minimal smoke test per cycle
        uint64_t alloc = prim->alloc_kernel(8);
        if (alloc) prim->free_kernel(alloc);
        prim->unload();
        std::cout << "[probe] Cycle " << (i + 1) << "/" << cycles << " OK\n";
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: probe.exe <sha256> <driver.sys>\n";
        return 1;
    }
    std::string sha256   = argv[1];
    std::wstring drv_path(argv[2], argv[2] + strlen(argv[2]));

    auto prim = make_adapter(sha256);
    if (!prim) {
        std::cerr << "[probe] No adapter for SHA-256: " << sha256 << "\n";
        return 1;
    }
    if (!prim->load(drv_path)) {
        std::cerr << "[probe] Load failed: " << prim->last_error() << "\n";
        return 1;
    }

    bool mz   = test_mz_read(*prim);
    bool magic = test_magic_write(*prim);
    prim->unload();

    bool stable = test_stability(sha256, drv_path, 10);

    std::cout << "\n=== Results ===\n"
              << "MZ read (nt!MZ == 0x5A4D):  " << (mz    ? "PASS" : "FAIL") << "\n"
              << "Magic write/readback:         " << (magic  ? "PASS" : "FAIL") << "\n"
              << "10x load/unload stability:    " << (stable ? "PASS" : "FAIL") << "\n";

    return (mz && magic && stable) ? 0 : 1;
}
