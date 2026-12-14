// make_adapter.cpp — Adapter factory implementation.
// Register confirmed drivers here after P6 verification.
//
// To add a new driver:
//   1. Copy mapper/src/adapters/template_adapter.cpp → <sha8>_<name>.cpp
//   2. Fill in IOCTL codes and buffer layouts from P6 PoC findings
//   3. Add an #include and else-if branch below
//   4. Re-run cmake --build

#include "primitive.hpp"
#include <memory>
#include <string>

// Include confirmed adapters (uncomment as each passes P6)
// dbfd463c — rt640x64.sys (Realtek NIC, phys_rw via MmMapIoSpace) — PENDING P6 VM verification
#include "adapters/dbfd463c_realtek.cpp"

namespace byovd {

std::unique_ptr<IPrimitive> make_adapter(const std::string& sha256) {
    // sha8 prefix is enough to identify; full hash verified by callers
    if (sha256.substr(0, 8) == "dbfd463c")
        return std::make_unique<RealtekAdapter>();

    // No adapter found
    return nullptr;
}

} // namespace byovd
