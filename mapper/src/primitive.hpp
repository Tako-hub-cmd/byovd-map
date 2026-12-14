#pragma once
// primitive.hpp — Mapper primitive interface + adapter factory.
// Each supported driver gets one Adapter subclass implementing these methods.

#include <windows.h>
#include <cstdint>
#include <string>
#include <memory>

namespace byovd {

// ------------------------------------------------------------
// IPrimitive — core mapper primitive interface.
// All implementations must be thread-safe from a single thread
// and must guarantee Unmap/Free in their destructor.
// ------------------------------------------------------------
class IPrimitive {
public:
    virtual ~IPrimitive() = default;

    // --- Lifecycle ---
    // Load the driver (registers SCM service if not already running)
    // and open the device. Returns true on success.
    virtual bool load(const std::wstring& driver_path) = 0;

    // Unload and clean up — called after each test cycle.
    virtual void unload() = 0;

    // --- Arbitrary Virtual R/W ---
    virtual bool read_kernel(uint64_t kva, void* buf, size_t size)       = 0;
    virtual bool write_kernel(uint64_t kva, const void* buf, size_t size) = 0;

    // --- Physical Memory R/W ---
    // Map `size` bytes of physical memory starting at `phys_addr`.
    // Returns a user-mode VA mapped over those pages (MmNonCached).
    // Returns 0 on failure. MUST be unmapped with unmap_physical.
    virtual uint64_t map_physical(uint64_t phys_addr, size_t size) = 0;
    virtual void     unmap_physical(uint64_t user_va, size_t size) = 0;

    // --- Pool Allocation ---
    // Allocate non-paged pool. `tag` is a 4-byte Windows pool tag
    // (e.g. 'BYVd'). Returns kernel VA or 0.
    static constexpr uint32_t DEFAULT_TAG = 'dVYB'; // 'BYVd' reversed
    virtual uint64_t alloc_kernel(size_t size, uint32_t tag = DEFAULT_TAG) = 0;
    virtual void     free_kernel(uint64_t kva, uint32_t tag = DEFAULT_TAG) = 0;

    // --- Execute ---
    // Call a kernel function at `kva` with optional args in RCX and RDX.
    // Maps to Windows x64 __fastcall: arg0 → RCX, arg1 → RDX.
    // Returns false if this adapter has no execute primitive.
    virtual bool execute_at(uint64_t kva, uint64_t rcx = 0, uint64_t rdx = 0) { return false; }

    // --- Diagnostics ---
    virtual std::string last_error() const = 0;

    // --- Capability query ---
    struct Caps {
        bool arb_read   : 1;
        bool arb_write  : 1;
        bool phys_rw    : 1;
        bool alloc_pool : 1;
        bool execute    : 1;
    };
    virtual Caps capabilities() const = 0;
};

// --- Typed helpers ---
template<typename T>
bool kread(IPrimitive& p, uint64_t kva, T& out) {
    return p.read_kernel(kva, &out, sizeof(T));
}

template<typename T>
bool kwrite(IPrimitive& p, uint64_t kva, const T& val) {
    return p.write_kernel(kva, &val, sizeof(T));
}

// --- Adapter factory ---
// Returns the IPrimitive implementation for a known driver SHA-256.
// Returns nullptr if unregistered.
std::unique_ptr<IPrimitive> make_adapter(const std::string& sha256);

} // namespace byovd
