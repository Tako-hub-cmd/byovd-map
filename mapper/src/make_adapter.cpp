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
// #include "adapters/a1b2c3d4_exampledriver.cpp"

namespace byovd {

std::unique_ptr<IPrimitive> make_adapter(const std::string& sha256) {
    // --- Registered drivers ---
    // if (sha256 == "a1b2c3d4...full64charhash...") return std::make_unique<ExampleDriverPrimitive>();

    // No adapter found
    return nullptr;
}

} // namespace byovd
