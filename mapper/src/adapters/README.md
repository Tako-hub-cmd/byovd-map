# Adapters

Each subdirectory or `.cpp` file here implements `byovd::IPrimitive` for one specific
vulnerable driver family. Add a file per confirmed driver (after P6 gate).

## File naming convention

```
<sha8>_<family_name>.cpp
```

Example: `a1b2c3d4_winring0.cpp`

## Minimal adapter template

See `template_adapter.cpp` in this directory.

## Registering an adapter

In `../primitive.hpp` there is `make_adapter(sha256)`.  
Add a new `else if` branch there after implementing the adapter:

```cpp
#include "adapters/a1b2c3d4_winring0.cpp"

std::unique_ptr<IPrimitive> make_adapter(const std::string& sha256) {
    if (sha256 == "a1b2c3d4...") return std::make_unique<WinRing0Primitive>();
    return nullptr;
}
```
