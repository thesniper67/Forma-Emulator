#include "process.h"

#include <TlHelp32.h>
#include <Psapi.h>
#include <vector>
#include <cstring>

#include "ntdll.h"

#pragma comment(lib, "psapi.lib")

namespace {
HANDLE open_process_nt(DWORD pid, ACCESS_MASK access)
{
    HANDLE process = nullptr;
    CLIENT_ID cid{};
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
    cid.UniqueThread = nullptr;
    OBJECT_ATTRIBUTES oa{};
    oa.Length = sizeof(oa);
    if (!NT_SUCCESS(NtOpenProcess(&process, access, &oa, &cid)))
        return nullptr;
    return process;
}

bool read_nt(HANDLE process, uintptr_t address, void* buffer, SIZE_T size)
{
    SIZE_T read = 0;
    return NT_SUCCESS(NtReadVirtualMemory(process, (PVOID)address, buffer, size, &read)) && read == size;
}
} // namespace

std::vector<DWORD> find_processes(const char* exe_name)
{
    std::vector<DWORD> pids;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return pids;

    PROCESSENTRY32 entry{};
    entry.dwSize = sizeof(entry);

    if (Process32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szExeFile, exe_name) == 0 && entry.th32ProcessID != GetCurrentProcessId())
                pids.push_back(entry.th32ProcessID);
        } while (Process32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return pids;
}

DWORD find_process(const char* exe_name)
{
    std::vector<DWORD> pids = find_processes(exe_name);
    return pids.empty() ? 0 : pids.front();
}

namespace {
struct WindowSearch {
    DWORD pid;
    bool found;
};

BOOL CALLBACK find_window_proc(HWND window, LPARAM param)
{
    auto* search = (WindowSearch*)param;
    DWORD owner = 0;
    GetWindowThreadProcessId(window, &owner);

    if (owner == search->pid && IsWindowVisible(window) && GetWindow(window, GW_OWNER) == nullptr) {
        search->found = true;
        return FALSE;
    }

    return TRUE;
}

bool has_window(DWORD pid)
{
    WindowSearch search{ pid, false };
    EnumWindows(find_window_proc, (LPARAM)&search);
    return search.found;
}

uint64_t start_time(DWORD pid)
{
    HANDLE process = open_process_nt(pid, PROCESS_QUERY_LIMITED_INFORMATION);
    if (!process)
        return 0;

    FILETIME created{}, exited{}, kernel{}, user{};
    uint64_t value = 0;

    if (GetProcessTimes(process, &created, &exited, &kernel, &user))
        value = ((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime;

    CloseHandle(process);
    return value;
}
} // namespace

// Prefer the instance that actually has a game window, then the newest one.
DWORD pick_process(const char* exe_name)
{
    std::vector<DWORD> pids = find_processes(exe_name);
    if (pids.empty())
        return 0;

    for (DWORD pid : pids) {
        if (has_window(pid))
            return pid;
    }

    DWORD best = pids.front();
    uint64_t best_time = start_time(best);

    for (DWORD pid : pids) {
        uint64_t time = start_time(pid);
        if (time > best_time) {
            best_time = time;
            best = pid;
        }
    }

    return best;
}

std::string process_name(DWORD pid)
{
    HANDLE process = open_process_nt(pid, PROCESS_QUERY_LIMITED_INFORMATION);
    if (!process)
        return {};

    char path[MAX_PATH * 2]{};
    DWORD size = sizeof(path);

    std::string name;
    if (QueryFullProcessImageNameA(process, 0, path, &size)) {
        const char* slash = strrchr(path, '\\');
        name = slash ? slash + 1 : path;
    }

    CloseHandle(process);
    return name;
}

uintptr_t module_base(HANDLE process, const char* module_name)
{
    std::vector<HMODULE> modules(1024);
    DWORD needed = 0;

    for (int attempt = 0; attempt < 4; attempt++) {
        if (!EnumProcessModulesEx(process, modules.data(), (DWORD)(modules.size() * sizeof(HMODULE)),
                &needed, LIST_MODULES_ALL)) {
            if (GetLastError() == ERROR_BAD_LENGTH && needed > modules.size() * sizeof(HMODULE)) {
                modules.resize(needed / sizeof(HMODULE) + 16);
                continue;
            }
            return 0;
        }

        if (needed > modules.size() * sizeof(HMODULE)) {
            modules.resize(needed / sizeof(HMODULE) + 16);
            continue;
        }

        break;
    }

    const size_t count = needed / sizeof(HMODULE);

    for (size_t i = 0; i < count && i < modules.size(); i++) {
        char name[MAX_PATH]{};

        if (!GetModuleBaseNameA(process, modules[i], name, sizeof(name)))
            continue;

        if (_stricmp(name, module_name) == 0)
            return (uintptr_t)modules[i];
    }

    return 0;
}

uintptr_t remote_export(HANDLE process, uintptr_t module, const char* name)
{
    IMAGE_DOS_HEADER dos{};
    if (!read_nt(process, module, &dos, sizeof(dos)))
        return 0;

    if (dos.e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    IMAGE_NT_HEADERS nt{};
    if (!read_nt(process, module + dos.e_lfanew, &nt, sizeof(nt)))
        return 0;

    if (nt.Signature != IMAGE_NT_SIGNATURE)
        return 0;

    auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return 0;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!read_nt(process, module + directory.VirtualAddress, &exports, sizeof(exports)))
        return 0;

    if (!exports.NumberOfNames || exports.NumberOfNames > 0x10000 || !exports.NumberOfFunctions ||
        exports.NumberOfFunctions > 0x40000)
        return 0;

    std::vector<DWORD> names(exports.NumberOfNames);
    std::vector<WORD> ordinals(exports.NumberOfNames);
    std::vector<DWORD> functions(exports.NumberOfFunctions);

    if (!read_nt(process, module + exports.AddressOfNames, names.data(), names.size() * sizeof(DWORD)))
        return 0;

    if (!read_nt(process, module + exports.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(WORD)))
        return 0;

    if (!read_nt(process, module + exports.AddressOfFunctions, functions.data(), functions.size() * sizeof(DWORD)))
        return 0;

    char buffer[256];

    for (size_t i = 0; i < names.size(); i++) {
        if (!read_nt(process, module + names[i], buffer, sizeof(buffer)))
            continue;

        buffer[sizeof(buffer) - 1] = '\0';

        if (strcmp(buffer, name) != 0)
            continue;

        WORD index = ordinals[i];
        if (index >= functions.size())
            return 0;

        return module + functions[index];
    }

    return 0;
}
