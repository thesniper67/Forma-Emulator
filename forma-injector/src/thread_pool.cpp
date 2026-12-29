#include "thread_pool.h"

#include <vector>
#include <cstring>

#include "ntdll.h"

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)
#endif

using set_io_completion_fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR);

static bool query_object_type(HANDLE handle, std::vector<uint8_t>& buffer, object_type_info*& out)
{
    for (int attempt = 0; attempt < 4; attempt++) {
        ULONG returned = 0;
        NTSTATUS status = NtQueryObject(handle, (OBJECT_INFORMATION_CLASS)2,
            buffer.data(), (ULONG)buffer.size(), &returned);

        if (NT_SUCCESS(status)) {
            out = (object_type_info*)buffer.data();
            return true;
        }

        if (status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_OVERFLOW)
            return false;

        SIZE_T next = returned ? returned + 0x1000 : buffer.size() * 2;
        if (next > 0x40000)
            return false;

        buffer.resize(next);
    }

    return false;
}

// Snapshot the target's handles and duplicate the first IoCompletion handle.
static HANDLE find_completion_handle(HANDLE process)
{
    std::vector<uint8_t> buffer(0x20000);
    ULONG returned = 0;
    NTSTATUS status = STATUS_INFO_LENGTH_MISMATCH;

    for (int attempt = 0; attempt < 8 && status == STATUS_INFO_LENGTH_MISMATCH; attempt++) {
        status = NtQueryInformationProcess(process, (PROCESSINFOCLASS)51,
            buffer.data(), (ULONG)buffer.size(), &returned);

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            SIZE_T next = returned ? returned + 0x1000 : buffer.size() * 2;
            if (next > 0x4000000)
                return nullptr;
            buffer.resize(next);
        }
    }

    if (!NT_SUCCESS(status))
        return nullptr;

    auto* snapshot = (handle_snapshot*)buffer.data();
    if (!snapshot->count || snapshot->count > 0x10000)
        return nullptr;

    std::vector<uint8_t> type_buffer(0x4000);

    for (ULONG_PTR i = 0; i < snapshot->count; i++) {
        HANDLE duplicate = nullptr;

        if (!DuplicateHandle(process, snapshot->entries[i].handle, GetCurrentProcess(),
            &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
            continue;

        object_type_info* type = nullptr;

        if (query_object_type(duplicate, type_buffer, type) && type->type_name.Buffer &&
            type->type_name.Length > 0 && wcscmp(type->type_name.Buffer, L"IoCompletion") == 0)
            return duplicate;

        CloseHandle(duplicate);
    }

    return nullptr;
}

bool run_in_thread_pool(HANDLE process, PVOID function, PVOID* out_block)
{
    if (out_block)
        *out_block = nullptr;

    if (!process || !function)
        return false;

    HANDLE completion = find_completion_handle(process);
    if (!completion)
        return false;

    // Keep the task block in its own allocation so game/module heap reuse
    // cannot corrupt the queued callback.
    PVOID block = nullptr;
    SIZE_T block_size = 0x1000;
    NTSTATUS status = NtAllocateVirtualMemory(process, &block, 0, &block_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(status) || !block) {
        CloseHandle(completion);
        return false;
    }

    tp_direct direct{};
    direct.callback = function;

    SIZE_T written = 0;
    status = NtWriteVirtualMemory(process, block, &direct, sizeof(direct), &written);
    if (!NT_SUCCESS(status) || written != sizeof(direct)) {
        NtFreeVirtualMemory(process, &block, &block_size, MEM_RELEASE);
        CloseHandle(completion);
        return false;
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) {
        NtFreeVirtualMemory(process, &block, &block_size, MEM_RELEASE);
        CloseHandle(completion);
        return false;
    }

    auto set_io_completion = (set_io_completion_fn)GetProcAddress(ntdll, "NtSetIoCompletion");
    if (!set_io_completion) {
        NtFreeVirtualMemory(process, &block, &block_size, MEM_RELEASE);
        CloseHandle(completion);
        return false;
    }

    status = set_io_completion(completion, block, nullptr, 0, 0);

    CloseHandle(completion);

    if (!NT_SUCCESS(status)) {
        NtFreeVirtualMemory(process, &block, &block_size, MEM_RELEASE);
        return false;
    }

    if (out_block)
        *out_block = block;

    return true;
}
