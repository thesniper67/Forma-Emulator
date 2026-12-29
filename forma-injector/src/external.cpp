#include "external.h"

#include <Psapi.h>
#include <TlHelp32.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

#include "ntdll.h"
#include "process.h"
#include "shellcode.h"

#define HOOK_SENTINEL 0x10000000000ull
#define STATUS_DENIED ((NTSTATUS)0xC0000022L)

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

PVOID alloc_nt(HANDLE process, PVOID base, SIZE_T size, ULONG protect)
{
    PVOID addr = base;
    SIZE_T region = size;
    if (!NT_SUCCESS(NtAllocateVirtualMemory(process, &addr, 0, &region, MEM_COMMIT | MEM_RESERVE, protect)))
        return nullptr;
    return addr;
}

bool write_nt(HANDLE process, PVOID base, const void* data, SIZE_T size)
{
    SIZE_T written = 0;
    return NT_SUCCESS(NtWriteVirtualMemory(process, base, (PVOID)data, size, &written)) && written == size;
}

bool protect_nt(HANDLE process, PVOID base, SIZE_T size, ULONG protect, ULONG* old)
{
    PVOID addr = base;
    SIZE_T region = size;
    ULONG prev = 0;
    NTSTATUS status = NtProtectVirtualMemory(process, &addr, &region, protect, &prev);
    if (old)
        *old = prev;
    return NT_SUCCESS(status);
}

void free_nt(HANDLE process, PVOID base)
{
    if (!base)
        return;
    PVOID addr = base;
    SIZE_T region = 0;
    NtFreeVirtualMemory(process, &addr, &region, MEM_RELEASE);
}

// mov r10, rcx / mov eax, <ssn> / syscall / ret
std::vector<uint8_t> make_open_process_stub()
{
    uint32_t ssn = 0x26;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    const uint8_t* fn = ntdll ? (const uint8_t*)GetProcAddress(ntdll, "NtOpenProcess") : nullptr;

    if (fn && fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8)
        memcpy(&ssn, fn + 4, sizeof(ssn));

    return {
        0x4C, 0x8B, 0xD1,
        0xB8, (uint8_t)(ssn & 0xFF), (uint8_t)((ssn >> 8) & 0xFF),
        (uint8_t)((ssn >> 16) & 0xFF), (uint8_t)((ssn >> 24) & 0xFF),
        0x0F, 0x05,
        0xC3
    };
}

#pragma optimize("", off)
__declspec(noinline) static NTSTATUS NTAPI nt_open_process_hook(
    PHANDLE process_handle,
    ACCESS_MASK desired_access,
    POBJECT_ATTRIBUTES object_attributes,
    PCLIENT_ID client_id)
{
    auto* ctx = (hook_context*)HOOK_SENTINEL;

    if (ctx && client_id && client_id->UniqueProcess == (HANDLE)(ULONG_PTR)ctx->target_pid)
        return STATUS_DENIED;

    return ctx->original(process_handle, desired_access, object_attributes, client_id);
}
#pragma optimize("", on)

bool is_elevated(HANDLE process)
{
    HANDLE token = nullptr;

    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return false;

    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    bool elevated = false;

    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size))
        elevated = elevation.TokenIsElevated != 0;

    CloseHandle(token);
    return elevated;
}

bool is_native(HANDLE process)
{
    BOOL wow64 = FALSE;

    if (!IsWow64Process(process, &wow64))
        return false;

    return wow64 == FALSE;
}

std::wstring image_path(HANDLE process)
{
    wchar_t path[MAX_PATH * 2]{};
    DWORD size = (DWORD)(sizeof(path) / sizeof(path[0]));

    if (!QueryFullProcessImageNameW(process, 0, path, &size))
        return {};

    return std::wstring(path, size);
}

bool starts_with_ci(const std::wstring& value, const wchar_t* prefix)
{
    const size_t n = wcslen(prefix);
    return value.size() >= n && _wcsnicmp(value.c_str(), prefix, n) == 0;
}

// Never touch Roblox's own processes or anything living under %WINDIR%: the
// crash handler and the client's helper processes are the last places a hook
// should show up, and system binaries are not scanners.
bool skip_process(HANDLE process)
{
    const std::wstring path = image_path(process);
    if (path.empty())
        return true;

    const size_t slash = path.find_last_of(L"\\/");
    const std::wstring base = slash == std::wstring::npos ? path : path.substr(slash + 1);
    if (starts_with_ci(base, L"Roblox"))
        return true;

    wchar_t windir[MAX_PATH]{};
    const DWORD n = GetWindowsDirectoryW(windir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring prefix(windir, n);
        prefix.push_back(L'\\');
        if (starts_with_ci(path, prefix.c_str()))
            return true;
    }

    return false;
}

void scan_targets(std::vector<DWORD>& out, DWORD target_pid)
{
    const DWORD self = GetCurrentProcessId();

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (!Process32FirstW(snapshot, &entry)) {
        CloseHandle(snapshot);
        return;
    }

    do {
        DWORD pid = entry.th32ProcessID;

        if (pid == 0 || pid == 4 || pid == self || pid == target_pid)
            continue;

        HANDLE process = open_process_nt(pid, PROCESS_QUERY_LIMITED_INFORMATION);
        if (!process)
            continue;

        if (is_native(process) && !is_elevated(process) && !skip_process(process))
            out.push_back(pid);

        CloseHandle(process);
    } while (Process32NextW(snapshot, &entry));

    CloseHandle(snapshot);
}

// Prefer a page within +/-2GB of ntdll so the prologue patch is a 5-byte E9
// instead of a 14-byte absolute jump.
PVOID alloc_near(HANDLE process, uintptr_t anchor, SIZE_T size)
{
    const uintptr_t step = 0x1000000ull;
    const uintptr_t reach = 0x40000000ull;

    for (uintptr_t delta = step; delta <= reach; delta += step) {
        for (int dir = 0; dir < 2; dir++) {
            uintptr_t candidate = dir == 0 ? anchor + delta : anchor - delta;
            if (candidate < 0x10000 || candidate > 0x7FFFFFFEFFFFull)
                continue;

            PVOID page = alloc_nt(process, (PVOID)candidate, size, PAGE_READWRITE);
            if (page)
                return page;
        }
    }

    return alloc_nt(process, nullptr, size, PAGE_READWRITE);
}

bool hook_one(DWORD pid, DWORD target_pid, const std::vector<uint8_t>& stub)
{
    HANDLE process = open_process_nt(pid, PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
            PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME);
    if (!process)
        return false;

    const uintptr_t ntdll = module_base(process, "ntdll.dll");
    const uintptr_t target = ntdll ? remote_export(process, ntdll, "NtOpenProcess") : 0;

    if (!target) {
        CloseHandle(process);
        return false;
    }

    const auto syscall_stub_bytes = make_open_process_stub();

    PVOID hook_page = alloc_near(process, ntdll, 0x1000);
    PVOID shared = alloc_nt(process, nullptr, sizeof(hook_context), PAGE_READWRITE);
    PVOID syscall_stub = alloc_nt(process, nullptr, syscall_stub_bytes.size() + 0x100, PAGE_READWRITE);

    if (!hook_page || !shared || !syscall_stub) {
        free_nt(process, hook_page);
        free_nt(process, shared);
        free_nt(process, syscall_stub);
        CloseHandle(process);
        return false;
    }

    bool ok = write_nt(process, syscall_stub, syscall_stub_bytes.data(), syscall_stub_bytes.size());

    hook_context ctx{};
    ctx.target_pid = target_pid;
    ctx.original = (open_process_fn)syscall_stub;

    ok = ok && write_nt(process, shared, &ctx, sizeof(ctx));

    auto code = stub;
    rebase_pointer(code, HOOK_SENTINEL, (uintptr_t)shared);

    ok = ok && !code.empty() && write_nt(process, hook_page, code.data(), code.size());

    if (ok) {
        ULONG old = 0;
        ok = protect_nt(process, syscall_stub, syscall_stub_bytes.size() + 0x100, PAGE_EXECUTE_READ, &old);
        old = 0;
        ok = ok && protect_nt(process, hook_page, 0x1000, PAGE_EXECUTE_READ, &old);
    }

    if (ok) {
        auto jump = make_jump(target, (uintptr_t)hook_page);
        const auto threads = suspend_threads(pid);

        ULONG target_old = 0;
        if (protect_nt(process, (PVOID)target, jump.size(), PAGE_READWRITE, &target_old)) {
            ok = write_nt(process, (PVOID)target, jump.data(), jump.size());
            ULONG ignored = 0;
            protect_nt(process, (PVOID)target, jump.size(), target_old, &ignored);
        } else {
            ok = false;
        }

        resume_threads(threads);
    }

    if (!ok) {
        free_nt(process, hook_page);
        free_nt(process, shared);
        free_nt(process, syscall_stub);
    }

    CloseHandle(process);
    return ok;
}

struct HookJob {
    const std::vector<DWORD>* targets;
    DWORD target_pid;
    const std::vector<uint8_t>* stub;
    std::atomic<size_t>* next;
    std::atomic<int>* hooked;
};

DWORD WINAPI hook_worker(LPVOID param)
{
    auto* job = (HookJob*)param;

    for (;;) {
        const size_t index = job->next->fetch_add(1);
        if (index >= job->targets->size())
            break;

        if (hook_one((*job->targets)[index], job->target_pid, *job->stub))
            job->hooked->fetch_add(1);
    }

    return 0;
}
} // namespace

int hook_external_scanners(DWORD target_pid)
{
    if (!target_pid)
        return 0;

    std::vector<DWORD> targets;
    scan_targets(targets, target_pid);

    if (targets.empty())
        return 0;

    auto stub = copy_function((uintptr_t)nt_open_process_hook);
    if (stub.empty())
        return 0;

    std::atomic<size_t> next{ 0 };
    std::atomic<int> hooked{ 0 };

    HookJob job{ &targets, target_pid, &stub, &next, &hooked };

    const size_t worker_count = targets.size() < 8 ? targets.size() : 8;
    std::vector<HANDLE> workers;
    workers.reserve(worker_count);

    for (size_t i = 0; i < worker_count; i++) {
        HANDLE thread = CreateThread(nullptr, 0, hook_worker, &job, 0, nullptr);
        if (thread)
            workers.push_back(thread);
    }

    if (!workers.empty())
        WaitForMultipleObjects((DWORD)workers.size(), workers.data(), TRUE, INFINITE);

    for (HANDLE thread : workers)
        CloseHandle(thread);

    return hooked.load();
}
