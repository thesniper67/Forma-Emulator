#include "inject.h"

#include <filesystem>
#include <cstring>
#include <iterator>
#include <vector>

#include "ntdll.h"
#include "process.h"
#include "thread_pool.h"

namespace {
bool wait_flag(HANDLE process, uintptr_t flag, DWORD timeout_ms)
{
    const uint64_t deadline = GetTickCount64() + timeout_ms;

    for (;;) {
        DWORD value = 0;
        SIZE_T read = 0;

        if (NT_SUCCESS(NtReadVirtualMemory(process, (PVOID)flag, &value, sizeof(value), &read)) &&
            read == sizeof(value) && value != 0)
            return true;

        if (GetTickCount64() >= deadline)
            return false;

        Sleep(5);
    }
}

bool wait_module(HANDLE process, const char* module_name, DWORD timeout_ms)
{
    const uint64_t deadline = GetTickCount64() + timeout_ms;

    for (;;) {
        if (module_base(process, module_name))
            return true;

        if (GetTickCount64() >= deadline)
            return false;

        Sleep(5);
    }
}

// sub rsp, 0x28 / mov rcx, ctx / mov rax, fn / call rax / mov rax, flag /
// mov dword ptr [rax], 1 / add rsp, 0x28 / ret
std::vector<uint8_t> make_call_stub(uintptr_t argument, uintptr_t function, uintptr_t flag)
{
    std::vector<uint8_t> stub;
    stub.reserve(48);

    const uint8_t prologue[] = { 0x48, 0x83, 0xEC, 0x28 };
    stub.insert(stub.end(), std::begin(prologue), std::end(prologue));

    stub.push_back(0x48);
    stub.push_back(0xB9);
    const uint8_t* arg_bytes = (const uint8_t*)&argument;
    stub.insert(stub.end(), arg_bytes, arg_bytes + sizeof(argument));

    stub.push_back(0x48);
    stub.push_back(0xB8);
    const uint8_t* fn_bytes = (const uint8_t*)&function;
    stub.insert(stub.end(), fn_bytes, fn_bytes + sizeof(function));

    stub.push_back(0xFF);
    stub.push_back(0xD0);

    stub.push_back(0x48);
    stub.push_back(0xB8);
    const uint8_t* flag_bytes = (const uint8_t*)&flag;
    stub.insert(stub.end(), flag_bytes, flag_bytes + sizeof(flag));

    const uint8_t store[] = { 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00 };
    stub.insert(stub.end(), std::begin(store), std::end(store));

    const uint8_t epilogue[] = { 0x48, 0x83, 0xC4, 0x28, 0xC3 };
    stub.insert(stub.end(), std::begin(epilogue), std::end(epilogue));

    return stub;
}

bool queue_stub(HANDLE process, const std::vector<uint8_t>& stub, PVOID* out_stub, PVOID* out_block, std::string& error)
{
    PVOID remote_stub = nullptr;
    SIZE_T stub_size = stub.size();

    NTSTATUS status = NtAllocateVirtualMemory(process, &remote_stub, 0, &stub_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!NT_SUCCESS(status) || !remote_stub) {
        error = "NtAllocateVirtualMemory failed for stub";
        return false;
    }

    SIZE_T written = 0;
    status = NtWriteVirtualMemory(process, remote_stub, (PVOID)stub.data(), stub.size(), &written);

    if (!NT_SUCCESS(status) || written != stub.size()) {
        NtFreeVirtualMemory(process, &remote_stub, &stub_size, MEM_RELEASE);
        error = "NtWriteVirtualMemory failed for stub";
        return false;
    }

    ULONG old = 0;
    status = NtProtectVirtualMemory(process, &remote_stub, &stub_size, PAGE_EXECUTE_READ, &old);

    if (!NT_SUCCESS(status)) {
        NtFreeVirtualMemory(process, &remote_stub, &stub_size, MEM_RELEASE);
        error = "NtProtectVirtualMemory failed for stub";
        return false;
    }

    if (!run_in_thread_pool(process, remote_stub, out_block)) {
        NtFreeVirtualMemory(process, &remote_stub, &stub_size, MEM_RELEASE);
        error = "thread pool dispatch failed";
        return false;
    }

    if (out_stub)
        *out_stub = remote_stub;

    return true;
}

void wipe_and_free(HANDLE process, PVOID base, SIZE_T size)
{
    if (!base)
        return;

    std::vector<uint8_t> zeros(size, 0);
    SIZE_T written = 0;
    NtWriteVirtualMemory(process, base, zeros.data(), zeros.size(), &written);

    PVOID address = base;
    SIZE_T region = size;
    NtFreeVirtualMemory(process, &address, &region, MEM_RELEASE);
}
} // namespace

bool inject_dll(HANDLE process, const std::string& dll_path, DWORD timeout_ms, std::string& error)
{
    std::error_code ec;
    std::filesystem::path path(dll_path);

    if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
        error = "module not found: " + dll_path;
        return false;
    }

    const std::string full = std::filesystem::absolute(path, ec).string();
    if (ec || full.empty()) {
        error = "cannot resolve module path";
        return false;
    }

    inject_context ctx{};
    if (full.size() >= sizeof(ctx.dll_path)) {
        error = "module path is too long";
        return false;
    }

    strcpy_s(ctx.dll_path, full.c_str());

    const uintptr_t kernel32 = module_base(process, "kernel32.dll");
    if (!kernel32) {
        error = "kernel32.dll not found in target";
        return false;
    }

    ctx.load_library = (decltype(&LoadLibraryA))remote_export(process, kernel32, "LoadLibraryA");
    if (!ctx.load_library) {
        error = "LoadLibraryA export not found";
        return false;
    }

    PVOID remote_ctx = nullptr;
    SIZE_T ctx_size = sizeof(inject_context);
    NTSTATUS status = NtAllocateVirtualMemory(process, &remote_ctx, 0, &ctx_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status) || !remote_ctx) {
        error = "NtAllocateVirtualMemory failed for context";
        return false;
    }

    SIZE_T written = 0;
    status = NtWriteVirtualMemory(process, remote_ctx, &ctx, sizeof(ctx), &written);
    if (!NT_SUCCESS(status) || written != sizeof(ctx)) {
        NtFreeVirtualMemory(process, &remote_ctx, &ctx_size, MEM_RELEASE);
        error = "NtWriteVirtualMemory failed for context";
        return false;
    }

    PVOID flag = nullptr;
    SIZE_T flag_size = 0x1000;
    status = NtAllocateVirtualMemory(process, &flag, 0, &flag_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status) || !flag) {
        NtFreeVirtualMemory(process, &remote_ctx, &ctx_size, MEM_RELEASE);
        error = "NtAllocateVirtualMemory failed for flag";
        return false;
    }

    DWORD zero = 0;
    NtWriteVirtualMemory(process, flag, &zero, sizeof(zero), &written);

    PVOID block = nullptr;
    PVOID loader_stub = nullptr;
    const auto loader = make_call_stub((uintptr_t)remote_ctx, (uintptr_t)ctx.load_library, (uintptr_t)flag);

    if (!queue_stub(process, loader, &loader_stub, &block, error)) {
        wipe_and_free(process, flag, flag_size);
        wipe_and_free(process, remote_ctx, ctx_size);
        return false;
    }

    if (!wait_flag(process, (uintptr_t)flag, timeout_ms)) {
        error = "LoadLibraryA did not complete in time";
        wipe_and_free(process, flag, flag_size);
        wipe_and_free(process, remote_ctx, ctx_size);
        return false;
    }

    Sleep(50);
    if (block)
        wipe_and_free(process, block, 0x1000);
    if (loader_stub)
        wipe_and_free(process, loader_stub, loader.size());
    wipe_and_free(process, flag, flag_size);
    wipe_and_free(process, remote_ctx, ctx_size);

    const std::string module_name = path.filename().string();
    if (!wait_module(process, module_name.c_str(), timeout_ms)) {
        error = "LoadLibraryA returned but " + module_name + " is not loaded";
        return false;
    }

    const uintptr_t loaded_module = module_base(process, module_name.c_str());
    const uintptr_t attach_export = remote_export(process, loaded_module, "forma_emu_attach");

    if (attach_export) {
        PVOID attach_flag = nullptr;
        SIZE_T attach_flag_size = 0x1000;
        status = NtAllocateVirtualMemory(process, &attach_flag, 0, &attach_flag_size,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(status) || !attach_flag) {
            error = "NtAllocateVirtualMemory failed for attach flag";
            return false;
        }

        NtWriteVirtualMemory(process, attach_flag, &zero, sizeof(zero), &written);

        PVOID attach_block = nullptr;
        PVOID attach_stub = nullptr;
        const auto attach = make_call_stub(0, attach_export, (uintptr_t)attach_flag);

        if (!queue_stub(process, attach, &attach_stub, &attach_block, error)) {
            wipe_and_free(process, attach_flag, attach_flag_size);
            return false;
        }

        const bool attached = wait_flag(process, (uintptr_t)attach_flag, timeout_ms);

        if (attached) {
            Sleep(50);
            if (attach_block)
                wipe_and_free(process, attach_block, 0x1000);
            if (attach_stub)
                wipe_and_free(process, attach_stub, attach.size());
        }
        wipe_and_free(process, attach_flag, attach_flag_size);

        if (!attached) {
            error = "forma_emu_attach did not complete in time";
            return false;
        }
    }

    return true;
}
