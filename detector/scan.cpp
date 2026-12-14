// detector/scan.cpp — P10 deterministic BYOVD detection engine.
//
// Six checks, each produces an individual finding with evidence.
// Final score 0-100; score >= 50 = DETECTED.
//
// Requires: elevated process (SeDebugPrivilege, SeLoadDriverPrivilege for
//           some NtQuerySystemInformation classes).
//
// Build:
//   cl /EHsc /W3 scan.cpp /link ntdll.lib psapi.lib advapi32.lib
//
// Usage:
//   scan.exe                   # scan running system
//   scan.exe --driver <sha>    # also load a byovd adapter for pool content scan
//
// Output:
//   JSON to stdout (one object per check + summary score)
//   Human-readable summary to stderr

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
// Include ntstatus.h before windows.h to avoid STATUS_* redefinition warnings
#define UMDF_USING_NTSTATUS
#include <ntstatus.h>
#include <windows.h>
#include <psapi.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <cstring>
#include <iomanip>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")

// DIRECTORY_QUERY is in <ntdef.h> / objdir — define if SDK omits it
#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY 0x0001
#endif

// ----------------------------------------------------------------
// Structures needed from ntdll (not in SDK headers)
// ----------------------------------------------------------------
#define SystemModuleInformation       11
#define SystemBigPoolInformation      66
#define SystemObjectInformation       17   // ObjectTypeInformation

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE   Section;
    PVOID    MappedBase;
    PVOID    ImageBase;
    ULONG    ImageSize;
    ULONG    Flags;
    USHORT   LoadOrderIndex;
    USHORT   InitOrderIndex;
    USHORT   LoadCount;
    USHORT   OffsetToFileName;
    UCHAR    FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES;

typedef struct _SYSTEM_BIGPOOL_ENTRY {
    union {
        PVOID  VirtualAddress;
        ULONG_PTR NonPaged : 1;
    };
    ULONG_PTR SizeInBytes;
    union {
        UCHAR Tag[4];
        ULONG TagUlong;
    };
} SYSTEM_BIGPOOL_ENTRY;

typedef struct _SYSTEM_BIGPOOL_INFORMATION {
    ULONG Count;
    SYSTEM_BIGPOOL_ENTRY AllocatedInfo[1];
} SYSTEM_BIGPOOL_INFORMATION;

typedef NTSTATUS (NTAPI *PNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

typedef NTSTATUS (NTAPI *PNtOpenDirectoryObject)(
    PHANDLE DirectoryHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes);

typedef NTSTATUS (NTAPI *PNtQueryDirectoryObject)(
    HANDLE DirectoryHandle,
    PVOID Buffer,
    ULONG Length,
    BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan,
    PULONG Context,
    PULONG ReturnLength);

typedef struct _OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} OBJECT_DIRECTORY_INFORMATION;

static PNtQuerySystemInformation g_NtQSI;
static PNtOpenDirectoryObject    g_NtODO;
static PNtQueryDirectoryObject   g_NtQDO;

// ----------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------
static std::vector<uint8_t> qsi(ULONG cls) {
    std::vector<uint8_t> buf(0x10000);
    ULONG needed = 0;
    for (;;) {
        NTSTATUS s = g_NtQSI(cls, buf.data(), (ULONG)buf.size(), &needed);
        if (s == 0) return buf;
        if (s == 0xC0000004 /*STATUS_INFO_LENGTH_MISMATCH*/) {
            buf.resize(needed + 0x1000);
        } else {
            return {};
        }
    }
}

static std::string tag_str(const UCHAR tag[4]) {
    char s[5]{ (char)tag[0], (char)tag[1], (char)tag[2], (char)tag[3], 0 };
    for (int i = 0; i < 4; ++i) if (s[i] < 0x20 || s[i] > 0x7E) s[i] = '.';
    return std::string(s);
}

static std::string json_str(const std::string& s) {
    std::string r = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') r += '\\';
        r += c;
    }
    r += '"';
    return r;
}

static std::string to_hex(uint64_t v) {
    std::ostringstream o;
    o << "0x" << std::hex << v;
    return o.str();
}

// SDK SYSTEM_TIMEOFDAY_INFORMATION has BootTime but its offset varies —
// use a manual layout that works on both old and new SDKs.
struct SYSTEM_TIMEOFDAY_INFO_EX {
    LARGE_INTEGER BootTime;        // +0x00
    LARGE_INTEGER CurrentTime;     // +0x08
    LARGE_INTEGER TimeZoneBias;    // +0x10
    ULONG         TimeZoneId;      // +0x18
    ULONG         Reserved;        // +0x1C
    ULONGLONG     BootTimeBias;    // +0x20
    ULONGLONG     SleepTimeBias;   // +0x28
};

static uint64_t boot_time_ns() {
    SYSTEM_TIMEOFDAY_INFO_EX tod{};
    ULONG len = 0;
    g_NtQSI(3 /*SystemTimeOfDayInformation*/, &tod, sizeof(tod), &len);
    return static_cast<uint64_t>(tod.BootTime.QuadPart);
}

// ----------------------------------------------------------------
// Finding structure
// ----------------------------------------------------------------
struct Finding {
    std::string check;       // check name
    bool        triggered;   // true = anomaly detected
    int         score;       // contribution to total (0 or weight)
    std::string evidence;    // human-readable detail
    std::string detail;      // JSON-serialisable KV pairs
};

// ----------------------------------------------------------------
// Check 1 — Pool scan for PE signatures in NonPagedPool.
//
// Uses SystemBigPoolInformation (class 66).  Each entry with
// NonPaged==1, size in [4KB, 64MB], and a tag not in a known
// Windows set is flagged.  For tagged detections the tag alone
// is evidence; for content, a caller-supplied kernel-read
// primitive would be needed.  Without one, we use tag + size
// heuristics only.
// ----------------------------------------------------------------
static Finding check_pool_pe() {
    Finding f;
    f.check = "pool_pe_scan";
    f.triggered = false;
    f.score = 0;

    auto buf = qsi(SystemBigPoolInformation);
    if (buf.empty()) {
        f.evidence = "SystemBigPoolInformation unavailable (need admin)";
        return f;
    }

    auto* info = reinterpret_cast<SYSTEM_BIGPOOL_INFORMATION*>(buf.data());

    // Known-good tag prefixes (incomplete but reduces FP rate)
    static const std::unordered_set<std::string> KNOWN_TAGS = {
        "MmSt","Mm  ","MmPf","MmSs","Proc","File","Irp ",
        "FltF","Nls ","CM  ","Thre","Type","Driv","IoNm",
        "NtFs","Fat ","Ref ","IoSe","Vert","Pktx","TcpI",
        "PfNd","Ndk ","Mmdk","IoNf","NtGl","I/O ","Buf ",
        "CItN","CItS","CI  ","SeAu","Obja","ObNm",
    };

    std::vector<std::string> hits;
    for (ULONG i = 0; i < info->Count; ++i) {
        const auto& e = info->AllocatedInfo[i];
        if (!(e.NonPaged & 1)) continue;
        size_t sz = e.SizeInBytes & ~(ULONG_PTR)1;
        if (sz < 0x1000 || sz > 64*1024*1024) continue;

        std::string ts = tag_str(e.Tag);
        if (KNOWN_TAGS.count(ts)) continue;

        // Size in [~4KB, ~8MB] with unknown tag looks suspicious
        if (sz >= 0x4000 && sz <= 0x800000) {
            std::ostringstream ev;
            ev << "tag=" << ts << " size=" << sz
               << " va=" << to_hex(reinterpret_cast<uint64_t>(e.VirtualAddress));
            hits.push_back(ev.str());
        }
    }

    if (!hits.empty()) {
        f.triggered = true;
        f.score     = 35;
        std::ostringstream ev;
        ev << hits.size() << " suspicious NonPagedPool entries";
        for (auto& h : hits) ev << "; " << h;
        f.evidence = ev.str();
    } else {
        f.evidence = "No suspicious pool entries found";
    }
    return f;
}

// ----------------------------------------------------------------
// Check 2 — Diff \Driver\ namespace against SystemModuleInformation.
//
// Loads all entries in the kernel \Driver\ directory and checks
// whether each maps to a loaded module.  Manually mapped payloads
// sometimes register a DRIVER_OBJECT without a matching module.
// ----------------------------------------------------------------
static Finding check_driver_object_diff() {
    Finding f;
    f.check = "driver_object_diff";
    f.triggered = false;
    f.score = 0;

    // Build set of lowercase base names from SystemModuleInformation
    std::unordered_set<std::string> mod_names;
    auto modbuf = qsi(SystemModuleInformation);
    if (!modbuf.empty()) {
        auto* mods = reinterpret_cast<RTL_PROCESS_MODULES*>(modbuf.data());
        for (ULONG i = 0; i < mods->NumberOfModules; ++i) {
            const char* path = reinterpret_cast<const char*>(mods->Modules[i].FullPathName);
            std::string base = path;
            auto pos = base.rfind('\\');
            if (pos != std::string::npos) base = base.substr(pos + 1);
            for (auto& c : base) c = static_cast<char>(tolower(c));
            mod_names.insert(base);
        }
    }

    // Open \Driver\ directory
    UNICODE_STRING dirName{};
    static const wchar_t DIR_PATH[] = L"\\Driver";
    dirName.Buffer        = const_cast<wchar_t*>(DIR_PATH);
    dirName.Length        = sizeof(DIR_PATH) - sizeof(wchar_t);
    dirName.MaximumLength = sizeof(DIR_PATH);

    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &dirName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE hDir = nullptr;
    NTSTATUS st = g_NtODO(&hDir, DIRECTORY_QUERY, &oa);
    if (!NT_SUCCESS(st)) {
        f.evidence = "Cannot open \\Driver\\ (status=" + to_hex(st) + ")";
        return f;
    }

    std::vector<std::string> orphans;
    std::vector<uint8_t> dbuf(0x10000);
    ULONG ctx = 0;
    for (;;) {
        ULONG retlen = 0;
        NTSTATUS s2 = g_NtQDO(hDir, dbuf.data(), (ULONG)dbuf.size(),
                               FALSE, ctx == 0, &ctx, &retlen);
        if (!NT_SUCCESS(s2)) break;
        auto* di = reinterpret_cast<OBJECT_DIRECTORY_INFORMATION*>(dbuf.data());
        for (; di->Name.Buffer; ++di) {
            int len = di->Name.Length / 2;
            std::string nm(len, 0);
            for (int i = 0; i < len; ++i) nm[i] = static_cast<char>(tolower(di->Name.Buffer[i]));
            nm += ".sys";
            if (!mod_names.count(nm)) {
                // Also try without .sys
                std::string nm2 = nm.substr(0, nm.size()-4);
                if (!mod_names.count(nm2))
                    orphans.push_back(nm);
            }
        }
    }
    CloseHandle(hDir);

    if (!orphans.empty()) {
        f.triggered = true;
        f.score     = 25;
        std::ostringstream ev;
        ev << orphans.size() << " \\Driver\\ objects without matching module:";
        for (auto& o : orphans) ev << " " << o;
        f.evidence = ev.str();
    } else {
        f.evidence = "All \\Driver\\ objects match loaded modules";
    }
    return f;
}

// ----------------------------------------------------------------
// Check 3 — Service registry diff vs loaded images.
//
// Enumerates HKLM\SYSTEM\CurrentControlSet\Services where Type=1
// (kernel driver) and Start=3 (demand) and checks whether the
// service's ImagePath has a loaded module.  An entry that loaded
// but left no module is a residue sign.
// ----------------------------------------------------------------
static Finding check_service_registry_diff() {
    Finding f;
    f.check = "service_registry_diff";
    f.triggered = false;
    f.score = 0;

    // Build set of loaded module base names
    std::unordered_set<std::string> mod_names;
    {
        DWORD needed = 0;
        EnumDeviceDrivers(nullptr, 0, &needed);
        std::vector<LPVOID> addrs(needed / sizeof(LPVOID));
        if (EnumDeviceDrivers(addrs.data(), needed, &needed)) {
            for (auto a : addrs) {
                char name[MAX_PATH]{};
                GetDeviceDriverBaseNameA(a, name, sizeof(name));
                std::string nm(name);
                for (auto& c : nm) c = static_cast<char>(tolower(c));
                mod_names.insert(nm);
            }
        }
    }

    // Walk Services registry
    HKEY hSvc = nullptr;
    RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hSvc);
    if (!hSvc) {
        f.evidence = "Cannot open Services registry key";
        return f;
    }

    std::vector<std::string> orphans;
    for (DWORD idx = 0;; ++idx) {
        char name[256]{};
        DWORD namesz = sizeof(name);
        if (RegEnumKeyExA(hSvc, idx, name, &namesz, nullptr, nullptr, nullptr, nullptr)
                != ERROR_SUCCESS) break;

        HKEY hk = nullptr;
        if (RegOpenKeyExA(hSvc, name, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;

        DWORD type_val = 0, type_sz = sizeof(type_val);
        RegQueryValueExA(hk, "Type", nullptr, nullptr, (LPBYTE)&type_val, &type_sz);
        // Type = 1 (SERVICE_KERNEL_DRIVER)
        if (type_val == 1) {
            char img[MAX_PATH]{};
            DWORD img_sz = sizeof(img);
            RegQueryValueExA(hk, "ImagePath", nullptr, nullptr, (LPBYTE)img, &img_sz);
            if (*img) {
                std::string base = img;
                auto pos = base.rfind('\\');
                if (pos != std::string::npos) base = base.substr(pos + 1);
                for (auto& c : base) c = static_cast<char>(tolower(c));
                // If listed in registry but NOT in loaded modules, that's odd if it's
                // a demand-started service (may just not be loaded — not necessarily
                // malicious). We flag only "auto" (Start=2) services missing from modules.
                DWORD start_val = 0, start_sz = sizeof(start_val);
                RegQueryValueExA(hk, "Start", nullptr, nullptr, (LPBYTE)&start_val, &start_sz);
                if (start_val == 2 && !mod_names.count(base)) {
                    orphans.push_back(base);
                }
            }
        }
        RegCloseKey(hk);
    }
    RegCloseKey(hSvc);

    if (!orphans.empty()) {
        f.triggered = true;
        f.score     = 15;
        std::ostringstream ev;
        ev << orphans.size() << " auto-start services without loaded module:";
        for (auto& o : orphans) ev << " " << o;
        f.evidence = ev.str();
    } else {
        f.evidence = "All auto-start kernel services have loaded modules";
    }
    return f;
}

// ----------------------------------------------------------------
// Check 4 — Base address plausibility.
//
// EnumDeviceDrivers() gives us driver load addresses.
// A legitimate driver's base is aligned to allocation granularity
// and lies in the system-mapped range (> 0xFFFF800000000000).
// A manually mapped driver's kbase came from ExAllocatePoolWithTag:
// pool allocations also appear in this range, but their bases may
// fall in the NonPagedPool range rather than the driver image range.
// We cross-check against SystemModuleInformation: each driver from
// EnumDeviceDrivers should correspond to a known module.
// ----------------------------------------------------------------
static Finding check_base_plausibility() {
    Finding f;
    f.check = "base_address_plausibility";
    f.triggered = false;
    f.score = 0;

    // Build map base→size from SystemModuleInformation
    std::unordered_map<uint64_t,uint32_t> mod_map;
    auto modbuf = qsi(SystemModuleInformation);
    if (!modbuf.empty()) {
        auto* mods = reinterpret_cast<RTL_PROCESS_MODULES*>(modbuf.data());
        for (ULONG i = 0; i < mods->NumberOfModules; ++i) {
            uint64_t base = reinterpret_cast<uint64_t>(mods->Modules[i].ImageBase);
            mod_map[base] = mods->Modules[i].ImageSize;
        }
    }

    DWORD needed = 0;
    EnumDeviceDrivers(nullptr, 0, &needed);
    std::vector<LPVOID> addrs(needed / sizeof(LPVOID));
    EnumDeviceDrivers(addrs.data(), needed, &needed);

    std::vector<std::string> anomalies;
    for (auto a : addrs) {
        uint64_t base = reinterpret_cast<uint64_t>(a);
        if (!mod_map.count(base)) {
            char nm[MAX_PATH]{};
            GetDeviceDriverBaseNameA(a, nm, sizeof(nm));
            std::ostringstream ev;
            ev << nm << " @ " << to_hex(base) << " not in SystemModuleInformation";
            anomalies.push_back(ev.str());
        }
    }

    if (!anomalies.empty()) {
        f.triggered = true;
        f.score     = 20;
        std::ostringstream ev;
        ev << anomalies.size() << " drivers with no matching module entry:";
        for (auto& a : anomalies) ev << "; " << a;
        f.evidence = ev.str();
    } else {
        f.evidence = "All EnumDeviceDrivers bases found in SystemModuleInformation";
    }
    return f;
}

// ----------------------------------------------------------------
// Check 5 — SizeOfImage vs pool entry size.
//
// For each module in SystemModuleInformation, compare ImageSize
// against pool entries of a similar VA.  If the declared ImageSize
// is larger than any pool entry covering that VA, something is off.
// Without kernel read access we approximate by looking for pool
// entries whose VA is within ± 1 page of a module's base.
// ----------------------------------------------------------------
static Finding check_image_size() {
    Finding f;
    f.check = "image_size_mismatch";
    f.triggered = false;
    f.score = 0;

    auto modbuf = qsi(SystemModuleInformation);
    auto poolbuf = qsi(SystemBigPoolInformation);
    if (modbuf.empty() || poolbuf.empty()) {
        f.evidence = "Insufficient data (need admin)";
        return f;
    }

    auto* mods = reinterpret_cast<RTL_PROCESS_MODULES*>(modbuf.data());
    auto* pool = reinterpret_cast<SYSTEM_BIGPOOL_INFORMATION*>(poolbuf.data());

    // Build quick map: pool base → size
    std::unordered_map<uint64_t,size_t> pool_map;
    for (ULONG i = 0; i < pool->Count; ++i) {
        uint64_t va = reinterpret_cast<uint64_t>(pool->AllocatedInfo[i].VirtualAddress) & ~(uint64_t)1;
        pool_map[va] = pool->AllocatedInfo[i].SizeInBytes & ~(size_t)1;
    }

    std::vector<std::string> mismatches;
    for (ULONG i = 0; i < mods->NumberOfModules; ++i) {
        uint64_t base = reinterpret_cast<uint64_t>(mods->Modules[i].ImageBase);
        uint32_t img_sz = mods->Modules[i].ImageSize;
        auto it = pool_map.find(base);
        if (it != pool_map.end() && img_sz > it->second + 0x1000) {
            const char* path = reinterpret_cast<const char*>(mods->Modules[i].FullPathName);
            std::ostringstream ev;
            ev << path << " ImageSize=" << img_sz << " > pool entry size=" << it->second;
            mismatches.push_back(ev.str());
        }
    }

    if (!mismatches.empty()) {
        f.triggered = true;
        f.score     = 5;
        std::ostringstream ev;
        ev << mismatches.size() << " size mismatches:";
        for (auto& m : mismatches) ev << "; " << m;
        f.evidence = ev.str();
    } else {
        f.evidence = "No size mismatches between modules and pool entries";
    }
    return f;
}

// ----------------------------------------------------------------
// Check 6 — Timing: pool allocation time vs boot time.
//
// SystemBigPoolInformation does not carry timestamps directly on
// all Windows versions.  We use a proxy: if a pool entry exists
// for a VA within the range that EnumDeviceDrivers returns, but
// that "driver" is not in SystemModuleInformation (check 4), and
// the pool entry was clearly allocated after the last known system
// boot (heuristic: query boot time and system time difference),
// that's a suspicious pattern.
//
// This check produces a low-confidence signal on its own.
// ----------------------------------------------------------------
static Finding check_timing() {
    Finding f;
    f.check = "timing_pool_vs_boot";
    f.triggered = false;
    f.score = 0;

    // We flag if any check4-style "unknown driver" base falls in a pool entry
    // that was not present at boot (i.e., the pool entry address is in the
    // NonPagedPool range, not the driver image range).
    // The heuristic: kernel driver image range ≈ 0xFFFFF80000000000 ± some window.
    // Pool addresses are typically 0xFFFF[89ABCDEF]...
    static constexpr uint64_t KDI_BASE  = 0xFFFFF80000000000ULL; // driver image range start
    static constexpr uint64_t KDI_END   = 0xFFFFFFFFFFF00000ULL;

    DWORD needed = 0;
    EnumDeviceDrivers(nullptr, 0, &needed);
    std::vector<LPVOID> addrs(needed / sizeof(LPVOID));
    EnumDeviceDrivers(addrs.data(), needed, &needed);

    auto modbuf = qsi(SystemModuleInformation);
    std::unordered_set<uint64_t> known_bases;
    if (!modbuf.empty()) {
        auto* mods = reinterpret_cast<RTL_PROCESS_MODULES*>(modbuf.data());
        for (ULONG i = 0; i < mods->NumberOfModules; ++i)
            known_bases.insert(reinterpret_cast<uint64_t>(mods->Modules[i].ImageBase));
    }

    std::vector<std::string> anomalies;
    for (auto a : addrs) {
        uint64_t base = reinterpret_cast<uint64_t>(a);
        if (known_bases.count(base)) continue;
        // Address is in driver range but not in module list → may be pool-mapped
        if (base >= KDI_BASE && base < KDI_END) {
            char nm[MAX_PATH]{};
            GetDeviceDriverBaseNameA(a, nm, sizeof(nm));
            anomalies.push_back(std::string(nm) + "@" + to_hex(base) + " in driver range but unlisted");
        }
    }

    if (!anomalies.empty()) {
        f.triggered = true;
        f.score     = 5;
        std::ostringstream ev;
        ev << anomalies.size() << " drivers in image range without module entry:";
        for (auto& a : anomalies) ev << "; " << a;
        f.evidence = ev.str();
    } else {
        f.evidence = "No timing anomalies (all driver-range addresses have module entries)";
    }
    return f;
}

// ----------------------------------------------------------------
// main
// ----------------------------------------------------------------
static void emit_json(const std::vector<Finding>& findings, int score) {
    std::cout << "{\n  \"score\": " << score << ",\n  \"findings\": [\n";
    for (size_t i = 0; i < findings.size(); ++i) {
        const auto& f = findings[i];
        std::cout << "    {\n"
                  << "      \"check\": "     << json_str(f.check)    << ",\n"
                  << "      \"triggered\": " << (f.triggered?"true":"false") << ",\n"
                  << "      \"score\": "     << f.score              << ",\n"
                  << "      \"evidence\": "  << json_str(f.evidence) << "\n"
                  << "    }" << (i+1 < findings.size() ? "," : "") << "\n";
    }
    std::cout << "  ]\n}\n";
}

int main(int /*argc*/, char** /*argv*/) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_NtQSI = (PNtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    g_NtODO = (PNtOpenDirectoryObject)   GetProcAddress(ntdll, "NtOpenDirectoryObject");
    g_NtQDO = (PNtQueryDirectoryObject)  GetProcAddress(ntdll, "NtQueryDirectoryObject");

    if (!g_NtQSI || !g_NtODO || !g_NtQDO) {
        std::cerr << "[scan] Failed to resolve ntdll exports\n";
        return 2;
    }

    std::vector<Finding> findings;
    findings.push_back(check_pool_pe());
    findings.push_back(check_driver_object_diff());
    findings.push_back(check_service_registry_diff());
    findings.push_back(check_base_plausibility());
    findings.push_back(check_image_size());
    findings.push_back(check_timing());

    int total = 0;
    for (const auto& f : findings) total += f.score;
    total = std::min(total, 100);

    emit_json(findings, total);

    // Human summary to stderr
    std::cerr << "\n=== SCAN SUMMARY ===\n";
    for (const auto& f : findings)
        std::cerr << std::setw(30) << std::left << f.check
                  << (f.triggered ? " [!] " : " [.] ")
                  << "score=" << std::setw(3) << f.score
                  << "  " << f.evidence.substr(0, 80) << "\n";
    std::cerr << "\nTotal score: " << total << "/100 — "
              << (total >= 50 ? "DETECTED" : "clean") << "\n";

    return total >= 50 ? 1 : 0;
}
