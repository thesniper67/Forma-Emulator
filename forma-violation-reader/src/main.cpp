// Forma Violation Reader — terminal reader for the Luau VM security ("violation") bits.
//
// Reads the top bits of global_State::registryfree (bits 28..30) for every live
// Luau VM state in a running Roblox client. A set bit means the VM has not
// flagged that violation class; a cleared bit means the client detected it:
//   28 vm-operand   29 gc-object   30 bytecode-sig   31 (unknown)
//
// Usage:
//   ViolationReader.exe [--pid N] [--once] [--json] [--all] [--interval MS] [--no-color]
//
// Default mode watches the process and prints one status line per second.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <TlHelp32.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <thread>
#include <vector>

namespace
{
constexpr uint8_t kLuaThread = 9; // LUA_TTHREAD (LUA_VECTOR_DOUBLE == 0)
constexpr uintptr_t kLuaStateGlobal = 0x20;
constexpr uintptr_t kGlobalStateMainThread = 0x1E8;
constexpr uintptr_t kGlobalStateRegistryFree = 0x630;
constexpr uint32_t kViolationMask = 0x7u;
constexpr uint32_t kViolationShift = 28;

struct Options
{
    DWORD pid = 0;
    bool once = false;
    bool json = false;
    bool all = false;
    bool color = true;
    int intervalMs = 1000;
};

struct StateInfo
{
    uintptr_t thread = 0;
    uintptr_t global = 0;
    uintptr_t mainThread = 0;
    uint32_t flags = 0;
    uint32_t bits = 0;
};

HANDLE g_proc = nullptr;
uintptr_t g_base = 0;

bool ReadMem(uintptr_t addr, void* out, size_t size)
{
    SIZE_T got = 0;
    return ReadProcessMemory(g_proc, reinterpret_cast<LPCVOID>(addr), out, size, &got) && got == size;
}

template <typename T> bool Read(uintptr_t addr, T& out)
{
    return ReadMem(addr, &out, sizeof(T));
}

bool LooksLikePtr(uintptr_t p)
{
    return p >= 0x10000 && p < 0x00007FFFFFFE0000ULL;
}

DWORD FindPid(const wchar_t* exeName)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD found = 0;
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            if (_wcsicmp(pe.szExeFile, exeName) == 0)
            {
                found = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

uintptr_t FindModuleBase(DWORD pid, const wchar_t* moduleName)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    uintptr_t result = 0;
    if (Module32FirstW(snap, &me))
    {
        do
        {
            if (_wcsicmp(me.szModule, moduleName) == 0)
            {
                result = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return result;
}

// Validates a candidate lua_State: thread tag, global pointer, and the
// global_State -> mainthread -> global_State backlink.
bool ValidateState(uintptr_t L, uintptr_t& outGlobal, uintptr_t& outMain)
{
    outGlobal = 0;
    outMain = 0;
    if (!LooksLikePtr(L))
        return false;
    uint8_t tt = 0;
    if (!Read(L, tt) || tt != kLuaThread)
        return false;
    uintptr_t G = 0;
    if (!Read(L + kLuaStateGlobal, G) || !LooksLikePtr(G))
        return false;
    uintptr_t M = 0;
    if (!Read(G + kGlobalStateMainThread, M) || !LooksLikePtr(M))
        return false;
    uintptr_t back = 0;
    if (!Read(M + kLuaStateGlobal, back) || back != G)
        return false;

    // global_State sanity: GCthreshold/totalbytes are small counters and the
    // GC state machine is a small enum. This filters freed/reused thread
    // objects whose "global" pointer lands on unrelated memory.
    uint64_t gcThreshold = 0, totalBytes = 0;
    uint8_t gcState = 0;
    if (!Read(G + 0x0, gcThreshold) || !Read(G + 0x8, totalBytes) || !Read(G + 0x11, gcState))
        return false;
    if (totalBytes < 0x1000 || totalBytes >= 0x80000000ULL || gcThreshold >= 0x80000000ULL || gcState > 8)
        return false;

    outGlobal = G;
    outMain = M;
    return true;
}

struct Region
{
    uintptr_t start;
    uintptr_t size;
};

std::vector<Region> g_regions;
uint64_t g_lastRegionRefresh = 0;

void RefreshRegions()
{
    g_regions.clear();
    uintptr_t addr = 0x10000;
    const uintptr_t limit = 0x00007FFFFFFE0000ULL;
    while (addr < limit)
    {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(g_proc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)))
            break;
        const uintptr_t start = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t size = static_cast<uintptr_t>(mbi.RegionSize);
        if (!size)
            break;

        const DWORD protect = mbi.Protect & 0xFF;
        const bool readable = mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_GUARD) &&
                              (protect == PAGE_READONLY || protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
                               protect == PAGE_EXECUTE_READ || protect == PAGE_EXECUTE_READWRITE ||
                               protect == PAGE_EXECUTE_WRITECOPY);
        // Luau states live in the process heap (MEM_PRIVATE); mapped files and
        // images never hold them and are the bulk of the address space.
        if (readable && mbi.Type == MEM_PRIVATE)
            g_regions.push_back({start, size});

        if (start + size <= addr)
            break;
        addr = start + size;
    }
    g_lastRegionRefresh = GetTickCount64();
}

std::vector<StateInfo> ScanStates()
{
    if (g_regions.empty() || GetTickCount64() - g_lastRegionRefresh > 5000)
        RefreshRegions();

    const size_t chunk = 8u << 20;
    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    const unsigned workers = std::min<unsigned>(hw, 8u);

    std::vector<std::vector<StateInfo>> partial(workers);
    std::vector<std::thread> threads;
    threads.reserve(workers);

    for (unsigned w = 0; w < workers; ++w)
    {
        threads.emplace_back(
            [w, workers, chunk, &partial]()
            {
                std::vector<uint8_t> buf;
                std::vector<uintptr_t> seen;
                for (size_t r = w; r < g_regions.size(); r += workers)
                {
                    const Region& region = g_regions[r];
                    for (uintptr_t off = 0; off < region.size; off += chunk)
                    {
                        const size_t n = static_cast<size_t>(std::min<uintptr_t>(chunk, region.size - off));
                        buf.resize(n);
                        SIZE_T got = 0;
                        if (!ReadProcessMemory(g_proc, reinterpret_cast<LPCVOID>(region.start + off), buf.data(), n,
                                               &got) ||
                            got != n)
                            continue;

                        const uint8_t* base = buf.data();
                        const uint8_t* end = base + n;
                        for (const uint8_t* p = base; p + 0x28 <= end;)
                        {
                            const void* hit = std::memchr(p, kLuaThread, static_cast<size_t>(end - p - 0x28 + 1));
                            if (!hit)
                                break;
                            p = static_cast<const uint8_t*>(hit);
                            const size_t i = static_cast<size_t>(p - base);
                            if ((i & 7) != 0 || p[1] > 0x40)
                            {
                                ++p;
                                continue;
                            }
                            uintptr_t G = 0;
                            std::memcpy(&G, p + kLuaStateGlobal, sizeof(G));
                            if (!LooksLikePtr(G))
                            {
                                ++p;
                                continue;
                            }

                            const uintptr_t L = region.start + off + i;
                            uintptr_t vG = 0, vM = 0;
                            if (!ValidateState(L, vG, vM) || vG != G)
                            {
                                ++p;
                                continue;
                            }
                            ++p;
                            if (std::find(seen.begin(), seen.end(), G) != seen.end())
                                continue;
                            seen.push_back(G);

                            StateInfo info{};
                            info.thread = L;
                            info.global = G;
                            info.mainThread = vM;
                            if (Read(G + kGlobalStateRegistryFree, info.flags))
                                info.bits = (info.flags >> kViolationShift) & kViolationMask;
                            else
                                info.bits = 0;
                            partial[w].push_back(info);
                        }
                    }
                }
            });
    }
    for (std::thread& t : threads)
        t.join();

    std::vector<StateInfo> out;
    std::vector<uintptr_t> seenGlobals;
    for (std::vector<StateInfo>& part : partial)
    {
        for (const StateInfo& s : part)
        {
            if (std::find(seenGlobals.begin(), seenGlobals.end(), s.global) != seenGlobals.end())
                continue;
            seenGlobals.push_back(s.global);
            out.push_back(s);
        }
    }
    std::sort(out.begin(), out.end(), [](const StateInfo& a, const StateInfo& b) { return a.global < b.global; });
    return out;
}

const char* BitName(unsigned bit)
{
    switch (bit)
    {
    case 28:
        return "vm-operand";
    case 29:
        return "gc-object";
    case 30:
        return "bytecode-sig";
    case 31:
        return "unknown";
    default:
        return "?";
    }
}

std::string ClearedList(uint32_t bits)
{
    std::string out;
    const uint32_t cleared = (~bits) & kViolationMask;
    for (unsigned i = 0; i < 3; ++i)
    {
        if (cleared & (1u << i))
        {
            if (!out.empty())
                out += ",";
            out += BitName(28 + i);
            out += "(";
            out += std::to_string(28 + i);
            out += ")";
        }
    }
    return out;
}

std::string Timestamp()
{
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32];
    snprintf(buf, sizeof(buf), "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string JsonEscape(const std::string& s)
{
    std::string out;
    for (char c : s)
    {
        if (c == '"' || c == '\\')
            out += '\\';
        out += c;
    }
    return out;
}

void PrintOnce(const std::vector<StateInfo>& states, const Options& opt)
{
    uint32_t worst = 0x8;
    for (const StateInfo& s : states)
        worst = std::min(worst, s.bits);
    if (states.empty())
        worst = 0;

    if (opt.json)
    {
        printf("{\"pid\":%lu,\"base\":\"0x%llX\",\"states\":[", static_cast<unsigned long>(opt.pid),
               static_cast<unsigned long long>(g_base));
        for (size_t i = 0; i < states.size(); ++i)
        {
            const StateInfo& s = states[i];
            printf("%s{\"thread\":\"0x%llX\",\"global\":\"0x%llX\",\"mainthread\":\"0x%llX\",\"flags\":\"0x%X\",\"bits\":%u,"
                   "\"clean\":%s,\"cleared\":\"%s\"}",
                   i ? "," : "", static_cast<unsigned long long>(s.thread), static_cast<unsigned long long>(s.global),
                   static_cast<unsigned long long>(s.mainThread), s.flags, s.bits, s.bits == 7 ? "true" : "false",
                   JsonEscape(ClearedList(s.bits)).c_str());
        }
        printf("],\"worst\":%u,\"clean\":%s,\"cleared\":\"%s\"}\n", worst, worst == 7 ? "true" : "false",
               JsonEscape(ClearedList(worst)).c_str());
        return;
    }

    printf("Forma Violation Reader\n");
    printf("  pid       %lu\n", static_cast<unsigned long>(opt.pid));
    printf("  base      0x%llX\n", static_cast<unsigned long long>(g_base));
    printf("  states    %zu\n", states.size());
    printf("\n");
    printf("  %-18s %-18s %-18s %-8s %-6s %s\n", "thread", "global", "mainthread", "flags", "bits", "status");
    for (const StateInfo& s : states)
    {
        const std::string cleared = ClearedList(s.bits);
        printf("  0x%016llX 0x%016llX 0x%016llX 0x%08X 0x%X    %s%s%s\n", static_cast<unsigned long long>(s.thread),
               static_cast<unsigned long long>(s.global), static_cast<unsigned long long>(s.mainThread), s.flags,
               s.bits, s.bits == 7 ? "clean" : "DETECTED", cleared.empty() ? "" : " cleared=", cleared.c_str());
    }
    printf("\n");
    printf("  violations: 0x%X (%s)", worst, worst == 7 ? "clean" : "detected");
    const std::string cleared = ClearedList(worst);
    if (!cleared.empty())
        printf(" cleared=%s", cleared.c_str());
    printf("\n");
}

void PrintWatchLine(const std::vector<StateInfo>& states, const Options& opt, uint32_t& lastWorst)
{
    uint32_t worst = 0x8;
    for (const StateInfo& s : states)
        worst = std::min(worst, s.bits);
    if (states.empty())
        worst = 0;

    if (opt.json)
    {
        printf("{\"ts\":\"%s\",\"pid\":%lu,\"states\":%zu,\"worst\":%u,\"clean\":%s,\"cleared\":\"%s\"}\n",
               Timestamp().c_str(), static_cast<unsigned long>(opt.pid), states.size(), worst,
               worst == 7 ? "true" : "false", JsonEscape(ClearedList(worst)).c_str());
        fflush(stdout);
        lastWorst = worst;
        return;
    }

    const std::string cleared = ClearedList(worst);
    printf("[%s] violations: 0x%X (%s)  states: %zu", Timestamp().c_str(), worst,
           worst == 7 ? "clean" : "detected", states.size());
    if (!cleared.empty())
        printf("  cleared=%s", cleared.c_str());
    if (worst != lastWorst)
        printf("  <-- changed");
    printf("\n");
    fflush(stdout);
    lastWorst = worst;
}

void PrintUsage()
{
    printf("Usage: ViolationReader.exe [--pid N] [--once] [--json] [--all] [--interval MS] [--no-color]\n");
    printf("  --pid N        target RobloxPlayerBeta.exe PID (default: first running instance)\n");
    printf("  --once         print one detailed report and exit\n");
    printf("  --json         machine-readable output\n");
    printf("  --all          list every VM state in --once output\n");
    printf("  --interval MS  watch refresh interval (default 1000)\n");
    printf("  --no-color     disable ANSI colors\n");
}

bool ParseArgs(int argc, char** argv, Options& opt)
{
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if (a == "--pid" && i + 1 < argc)
            opt.pid = static_cast<DWORD>(strtoul(argv[++i], nullptr, 10));
        else if (a == "--once")
            opt.once = true;
        else if (a == "--json")
            opt.json = true;
        else if (a == "--all")
            opt.all = true;
        else if (a == "--no-color")
            opt.color = false;
        else if (a == "--interval" && i + 1 < argc)
            opt.intervalMs = std::max(50, atoi(argv[++i]));
        else if (a == "--help" || a == "-h")
        {
            PrintUsage();
            return false;
        }
        else
        {
            fprintf(stderr, "unknown argument: %s\n", a.c_str());
            PrintUsage();
            return false;
        }
    }
    return true;
}
} // namespace

int main(int argc, char** argv)
{
    Options opt;
    if (!ParseArgs(argc, argv, opt))
        return 2;

    if (!opt.pid)
        opt.pid = FindPid(L"RobloxPlayerBeta.exe");
    if (!opt.pid)
    {
        fprintf(stderr, "RobloxPlayerBeta.exe not found\n");
        return 1;
    }

    g_proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, opt.pid);
    if (!g_proc)
    {
        fprintf(stderr, "OpenProcess failed for pid %lu (error %lu)\n", static_cast<unsigned long>(opt.pid),
                static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    g_base = FindModuleBase(opt.pid, L"RobloxPlayerBeta.exe");

    if (opt.once)
    {
        const std::vector<StateInfo> states = ScanStates();
        PrintOnce(states, opt);
        CloseHandle(g_proc);
        return states.empty() ? 1 : 0;
    }

    uint32_t lastWorst = 0xFFFFFFFFu;
    for (;;)
    {
        const std::vector<StateInfo> states = ScanStates();
        PrintWatchLine(states, opt, lastWorst);
        Sleep(static_cast<DWORD>(opt.intervalMs));
    }
}
