#pragma once
// primitive.hpp — Mapper primitive interface + adapter base.
// Each supported driver gets one Adapter subclass implementing these methods.

#include <windows.h>
#include <cstdint>
#include <string>
#include <memory>

namespace byovd {

// Opaque handle to the loaded driver / device object.
struct DriverHandle {
    HANDLE device{ INVALID_HANDLE_VALUE };
    std::wstring device_path;
};

// Core mapper primitive interface.
// Implementations must be safe to call from a single thread.
// All addresses are kernel virtual unless noted.
class IPrimitive {
public:
    virtual ~IPrimitive() = default;

    // --- Lifecycle ---
    // Load the driver (if not already loaded) and open its device.
    // Returns true on success. Sets last_error() on failure.
    virtual bool load(const std::wstring& driver_path) = 0;

    // Unload the driver and close the device handle.
    virtual void unload() = 0;

    // --- Primitives ---
    // Arbitrary kernel read: copy `size` bytes from `kva` into `buf`.
    virtual bool read_kernel(uint64_t kva, void* buf, size_t size) = 0;

    // Arbitrary kernel write: copy `size` bytes from `buf` into `kva`.
    virtual bool write_kernel(uint64_t kva, const void* buf, size_t size) = 0;

    // Allocate non-paged pool of `size` bytes; returns kernel VA or 0.
    virtual uint64_t alloc_kernel(size_t size) = 0;

    // Free pool allocation returned by alloc_kernel.
    virtual void free_kernel(uint64_t kva) = 0;

    // --- Diagnostics ---
    virtual std::string last_error() const = 0;

    // --- Capability query ---
    struct Caps {
        bool arb_read   : 1;
        bool arb_write  : 1;
        bool phys_rw    : 1;
        bool alloc_pool : 1;
    };
    virtual Caps capabilities() const = 0;
};

// Convenience: typed kernel read/write helpers (single value).
template<typename T>
bool kread(IPrimitive& p, uint64_t kva, T& out) {
    return p.read_kernel(kva, &out, sizeof(T));
}

template<typename T>
bool kwrite(IPrimitive& p, uint64_t kva, const T& val) {
    return p.write_kernel(kva, &val, sizeof(T));
}

// Adapter factory: returns the appropriate IPrimitive for a known driver SHA-256.
// Returns nullptr if the SHA-256 is not registered.
std::unique_ptr<IPrimitive> make_adapter(const std::string& sha256);

} // namespace byovd
