#include <Windows.h>
#include <conio.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <numeric>
#include <random>
#include <string>
#include <vector>

#include "patches.h"
#include "process.h"
#include "memory.h"
#include "shellcode.h"
#include "inject.h"
#include "external.h"
#include "ntdll.h"

#define TARGET_EXE "RobloxPlayerBeta.exe"
#define TARGET_DLL "RobloxPlayerBeta.dll"
#define MODULE_DLL "FormaModule.dll"
#define FORMA_VERSION "2.0.0"

namespace
{
struct Rgb
{
    int r;
    int g;
    int b;
};

bool g_console = false;
bool g_color = false;

struct Palette
{
    const char* reset = "";
    const char* dim = "";
    const char* green = "";
    const char* red = "";
    const char* yellow = "";
    const char* white = "";
} P;

struct Options
{
    DWORD pid = 0;
    std::string module = MODULE_DLL;
    bool patches = true;
    bool external = true;
    bool quiet = false;
    DWORD timeout_ms = 15000;
};

void InitConsole()
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    g_console = GetConsoleMode(out, &mode) != 0;
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleA("Forma");

    if (g_console && SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    {
        g_color = true;
        P.reset = "\x1b[0m";
        P.dim = "\x1b[38;2;112;112;128m";
        P.green = "\x1b[38;2;120;225;165m";
        P.red = "\x1b[38;2;255;120;130m";
        P.yellow = "\x1b[38;2;255;205;120m";
        P.white = "\x1b[38;2;238;238;245m";
    }
}

void PrintHeader()
{
    const char* word = "FORMA";
    const Rgb from{ 176, 138, 255 };
    const Rgb to{ 104, 190, 255 };

    printf("\n  ");
    for (int i = 0; i < 5; ++i)
    {
        if (g_color)
        {
            const float t = i / 4.0f;
            const int r = static_cast<int>(from.r + (to.r - from.r) * t);
            const int g = static_cast<int>(from.g + (to.g - from.g) * t);
            const int b = static_cast<int>(from.b + (to.b - from.b) * t);
            printf("\x1b[1m\x1b[38;2;%d;%d;%dm%c%s", r, g, b, word[i], P.reset);
            if (i < 4)
                printf(" ");
        }
        else
        {
            putchar(word[i]);
        }
    }
    printf("\n  %s────────────────────────────%s\n\n", P.dim, P.reset);
}

void Row(const char* mark, const char* mark_color, const char* label, const char* value)
{
    printf("  %s%s%s  %s%-8s%s  %s%s%s\n", mark_color, mark, P.reset, P.dim, label, P.reset, P.white, value, P.reset);
}

void Pause()
{
    if (!g_console)
        return;
    printf("\n  %sPress any key to exit%s", P.dim, P.reset);
    fflush(stdout);
    (void)_getch();
    printf("\n");
}

[[noreturn]] void Fail(const char* message)
{
    Row("✗", P.red, "Error", message);
    Pause();
    exit(1);
}

void Usage(const char* prog)
{
    printf("Forma Injector %s\n\n", FORMA_VERSION);
    printf("usage: %s [options] [pid] [module_dll]\n\n", prog);
    printf("  -h, --help            show this help\n");
    printf("  -V, --version         show version\n");
    printf("  -q, --quiet           suppress the header and status rows\n");
    printf("      --pid <pid>       target RobloxPlayerBeta.exe PID\n");
    printf("      --module <dll>    module to inject (default: %s)\n", MODULE_DLL);
    printf("      --timeout <ms>    injection timeout (default: 15000)\n");
    printf("      --no-patches      skip the client patch set\n");
    printf("      --no-external     skip the external scanner hooks\n");
}

bool ParseOptions(int argc, char** argv, Options& options, std::string& error)
{
    bool module_set = false;

    for (int i = 1; i < argc; i++)
    {
        const std::string arg = argv[i];

        if (arg == "-h" || arg == "--help")
        {
            Usage(argv[0]);
            exit(0);
        }
        if (arg == "-V" || arg == "--version")
        {
            printf("Forma Injector %s\n", FORMA_VERSION);
            exit(0);
        }
        if (arg == "-q" || arg == "--quiet")
        {
            options.quiet = true;
            continue;
        }
        if (arg == "--no-patches")
        {
            options.patches = false;
            continue;
        }
        if (arg == "--no-external")
        {
            options.external = false;
            continue;
        }
        if (arg == "--pid" || arg == "--module" || arg == "--timeout")
        {
            if (i + 1 >= argc)
            {
                error = arg + " needs a value";
                return false;
            }

            const std::string value = argv[++i];

            if (arg == "--pid")
            {
                char* end = nullptr;
                const unsigned long parsed = strtoul(value.c_str(), &end, 10);
                if (!end || *end || parsed == 0)
                {
                    error = "invalid pid: " + value;
                    return false;
                }
                options.pid = (DWORD)parsed;
            }
            else if (arg == "--module")
            {
                options.module = value;
                module_set = true;
            }
            else
            {
                char* end = nullptr;
                const unsigned long parsed = strtoul(value.c_str(), &end, 10);
                if (!end || *end || parsed == 0)
                {
                    error = "invalid timeout: " + value;
                    return false;
                }
                options.timeout_ms = (DWORD)parsed;
            }
            continue;
        }
        if (!arg.empty() && arg[0] == '-')
        {
            error = "unknown option: " + arg;
            return false;
        }

        char* end = nullptr;
        const unsigned long parsed = strtoul(arg.c_str(), &end, 10);
        const bool numeric = end && *end == '\0' && parsed != 0;

        if (numeric && options.pid == 0)
        {
            options.pid = (DWORD)parsed;
        }
        else if (!module_set)
        {
            options.module = arg;
            module_set = true;
        }
        else
        {
            error = "unexpected argument: " + arg;
            return false;
        }
    }

    return true;
}

std::string ResolveModulePath(const std::string& name)
{
    std::error_code ec;
    std::filesystem::path path(name);

    if (path.is_absolute())
        return path.string();

    char exe[MAX_PATH]{};
    if (GetModuleFileNameA(nullptr, exe, MAX_PATH))
    {
        const auto candidate = std::filesystem::path(exe).parent_path() / path;
        if (std::filesystem::exists(candidate, ec))
            return candidate.string();
    }

    const auto cwd = std::filesystem::current_path(ec) / path;
    if (!ec && std::filesystem::exists(cwd, ec))
        return cwd.string();

    return path.string();
}

bool read_remote(HANDLE process, uintptr_t address, void* out, size_t size)
{
    SIZE_T got = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), out, size, &got) && got == size;
}

bool patch_build_matches(HANDLE process, uintptr_t module)
{
    uint32_t lfanew = 0;
    if (!read_remote(process, module + 0x3C, &lfanew, sizeof(lfanew)) || lfanew == 0 || lfanew >= 0x1000)
        return false;
    uint32_t timestamp = 0;
    uint32_t size_of_image = 0;
    if (!read_remote(process, module + lfanew + 8, &timestamp, sizeof(timestamp)))
        return false;
    if (!read_remote(process, module + lfanew + 24 + 56, &size_of_image, sizeof(size_of_image)))
        return false;
    return timestamp == TARGET_TIMESTAMP && size_of_image == TARGET_SIZE_OF_IMAGE;
}

struct ThreadSuspender
{
    std::vector<DWORD> threads;

    void suspend(DWORD pid)
    {
        threads = suspend_threads(pid);
    }

    void resume()
    {
        if (threads.empty())
            return;
        resume_threads(threads);
        threads.clear();
    }

    ~ThreadSuspender()
    {
        resume();
    }
};
} // namespace

int main(int argc, char** argv)
{
    Options options;
    std::string parse_error;

    if (!ParseOptions(argc, argv, options, parse_error))
    {
        fprintf(stderr, "error: %s\n\n", parse_error.c_str());
        Usage(argv[0]);
        return 2;
    }

    InitConsole();
    if (!options.quiet)
        PrintHeader();

    DWORD pid = options.pid ? options.pid : pick_process(TARGET_EXE);

    if (!pid)
        Fail("Roblox is not running");

    const std::string name = process_name(pid);
    if (name.empty())
        Fail("Could not query the target process (run as administrator)");

    if (!options.quiet)
    {
        const std::string process_text = name + " (" + std::to_string(pid) + ")";
        Row("✓", P.green, "Process", process_text.c_str());
    }

    HANDLE process = nullptr;
    {
        CLIENT_ID cid{};
        cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
        cid.UniqueThread = nullptr;
        OBJECT_ATTRIBUTES oa{};
        oa.Length = sizeof(oa);
        NtOpenProcess(&process,
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION |
                PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE | SYNCHRONIZE,
            &oa, &cid);
    }
    if (!process)
        Fail("Could not open Roblox process (run as administrator)");

    uintptr_t module = module_base(process, TARGET_DLL);
    if (!module)
    {
        CloseHandle(process);
        Fail("RobloxPlayerBeta.dll not found");
    }

    if (options.external)
    {
        const int hooked = hook_external_scanners(pid);
        if (!options.quiet)
        {
            char text[48]{};
            snprintf(text, sizeof(text), "%d hooked", hooked);
            Row(hooked > 0 ? "✓" : "!", hooked > 0 ? P.green : P.yellow, "External", text);
        }
    }

    if (options.patches)
    {
        const bool build_matches = patch_build_matches(process, module);
        if (!build_matches)
        {
            if (!options.quiet)
                Row("!", P.yellow, "Patches", "skipped (patch set is for 0.751.0.7511605)");
        }
        else
        {
        ThreadSuspender suspender;
        suspender.suspend(pid);

        const bool remapped = remap_section(process, module, ".byfron");
        if (!options.quiet)
            Row(remapped ? "✓" : "!", remapped ? P.green : P.yellow, "Remap", remapped ? ".byfron" : "failed");

        auto groups = GetPatches();

        std::vector<std::pair<uintptr_t, std::vector<uint8_t>>> patches;
        for (const Patch& group : groups)
        {
            for (uintptr_t rva : group.rvas)
                patches.emplace_back(rva, group.bytes);
        }

        const size_t count = patches.size();

        std::vector<size_t> order(count);
        std::iota(order.begin(), order.end(), 0);
        std::mt19937 rng((unsigned)std::chrono::high_resolution_clock::now().time_since_epoch().count());
        std::shuffle(order.begin(), order.end(), rng);

        size_t applied = 0;
        for (size_t index : order)
        {
            const auto& patch = patches[index];
            if (write_bytes(process, module + patch.first, patch.second) &&
                verify_bytes(process, module + patch.first, patch.second))
                applied++;
        }

        suspender.resume();

        char patch_text[48]{};
        snprintf(patch_text, sizeof(patch_text), "%zu/%zu", applied, count);
        const bool all_patched = applied == count;
        if (!options.quiet)
            Row(all_patched ? "✓" : "!", all_patched ? P.green : P.yellow, "Patches", patch_text);
        }
    }

    const std::string module_path = ResolveModulePath(options.module);
    std::string inject_error;

    if (!inject_dll(process, module_path, options.timeout_ms, inject_error))
    {
        CloseHandle(process);
        const std::string message = "Could not inject " + options.module + ": " + inject_error;
        Fail(message.c_str());
    }

    if (!options.quiet)
        Row("✓", P.green, "Module", options.module.c_str());

    CloseHandle(process);
    Pause();
    return 0;
}
