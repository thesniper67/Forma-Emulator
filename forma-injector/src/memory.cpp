#include "memory.h"
#include "ntdll.h"

#include <vector>
#include <cstring>

namespace {
bool read_nt(HANDLE process, uintptr_t address, void* buffer, SIZE_T size)
{
    SIZE_T read = 0;
    return NT_SUCCESS(NtReadVirtualMemory(process, (PVOID)address, buffer, size, &read)) && read == size;
}

bool write_nt(HANDLE process, uintptr_t address, const void* buffer, SIZE_T size)
{
    SIZE_T written = 0;
    return NT_SUCCESS(NtWriteVirtualMemory(process, (PVOID)address, (PVOID)buffer, size, &written)) &&
        written == size;
}

bool protect_nt(HANDLE process, uintptr_t address, SIZE_T size, ULONG protect, ULONG* old)
{
    PVOID base = (PVOID)address;
    SIZE_T region = size;
    ULONG prev = 0;
    NTSTATUS status = NtProtectVirtualMemory(process, &base, &region, protect, &prev);
    if (old)
        *old = prev;
    return NT_SUCCESS(status);
}

PVOID alloc_nt(HANDLE process, PVOID base, SIZE_T size, ULONG protect)
{
    PVOID addr = base;
    SIZE_T region = size;
    if (!NT_SUCCESS(NtAllocateVirtualMemory(process, &addr, 0, &region, MEM_COMMIT | MEM_RESERVE, protect)))
        return nullptr;
    return addr;
}

void free_nt(HANDLE process, PVOID base)
{
    if (!base)
        return;
    PVOID addr = base;
    SIZE_T region = 0;
    NtFreeVirtualMemory(process, &addr, &region, MEM_RELEASE);
}

bool read_section_header(HANDLE process, uintptr_t base, const char* section_name, IMAGE_SECTION_HEADER& out)
{
    IMAGE_DOS_HEADER dos{};
    if (!read_nt(process, base, &dos, sizeof(dos)))
        return false;

    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000)
        return false;

    uintptr_t nt_address = base + dos.e_lfanew;

    IMAGE_NT_HEADERS nt{};
    if (!read_nt(process, nt_address, &nt, sizeof(nt)))
        return false;

    if (nt.Signature != IMAGE_NT_SIGNATURE)
        return false;

    WORD count = nt.FileHeader.NumberOfSections;
    if (!count || count > 0x60)
        return false;

    uintptr_t table = nt_address + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;

    std::vector<IMAGE_SECTION_HEADER> sections(count);
    if (!read_nt(process, table, sections.data(), count * sizeof(IMAGE_SECTION_HEADER)))
        return false;

    for (WORD i = 0; i < count; i++) {
        if (strncmp((const char*)sections[i].Name, section_name, IMAGE_SIZEOF_SHORT_NAME) == 0) {
            out = sections[i];
            return true;
        }
    }

    return false;
}

DWORD normalized_protection(DWORD protect)
{
    DWORD base = protect & 0xFF;

    if (base == PAGE_EXECUTE_WRITECOPY)
        return PAGE_EXECUTE_READ;
    if (base == PAGE_WRITECOPY)
        return PAGE_READWRITE;
    if (base == 0)
        return PAGE_EXECUTE_READ;

    return base;
}

bool map_section_file(HANDLE process, uintptr_t start, const std::vector<uint8_t>& original, DWORD protect)
{
    // Pagefile-backed section: no temp file on disk, no RWX view. The view is
    // mapped RW, filled, then flipped to the section's original protection.
    HANDLE section = nullptr;
    LARGE_INTEGER maximum{};
    maximum.QuadPart = (LONGLONG)original.size();

    NTSTATUS status = NtCreateSection(&section, SECTION_ALL_ACCESS, nullptr, &maximum,
        PAGE_EXECUTE_READWRITE, SEC_COMMIT, nullptr);

    if (!NT_SUCCESS(status))
        return false;

    PVOID target = (PVOID)start;
    SIZE_T view = 0;

    status = NtMapViewOfSection(section, process, &target, 0, 0, nullptr, &view,
        ViewUnmap, 0, PAGE_READWRITE);

    CloseHandle(section);

    if (!NT_SUCCESS(status))
        return false;

    if (!write_nt(process, (uintptr_t)target, original.data(), original.size())) {
        NtUnmapViewOfSection(process, target);
        return false;
    }

    ULONG old = 0;
    protect_nt(process, (uintptr_t)target, view, protect, &old);

    return true;
}
} // namespace

bool write_bytes(HANDLE process, uintptr_t address, const std::vector<uint8_t>& bytes, DWORD protect)
{
    if (!address || bytes.empty())
        return false;

    ULONG old = 0;
    if (!protect_nt(process, address, bytes.size(), protect, &old))
        return false;

    bool ok = write_nt(process, address, bytes.data(), bytes.size());

    ULONG ignored = 0;
    protect_nt(process, address, bytes.size(), old, &ignored);

    return ok;
}

bool verify_bytes(HANDLE process, uintptr_t address, const std::vector<uint8_t>& bytes)
{
    if (!address || bytes.empty())
        return false;

    std::vector<uint8_t> current(bytes.size());

    if (!read_nt(process, address, current.data(), current.size()))
        return false;

    return memcmp(current.data(), bytes.data(), bytes.size()) == 0;
}

// Replace the section's memory copy with a private copy so the on-disk image
// and the in-memory image no longer match.
bool remap_section(HANDLE process, uintptr_t base, const char* section_name)
{
    IMAGE_SECTION_HEADER header{};
    if (!read_section_header(process, base, section_name, header))
        return false;

    uintptr_t start = base + header.VirtualAddress;
    SIZE_T size = header.Misc.VirtualSize ? header.Misc.VirtualSize : header.SizeOfRawData;

    if (!start || !size)
        return false;

    std::vector<uint8_t> original(size);
    if (!read_nt(process, start, original.data(), size))
        return false;

    DWORD protect = PAGE_EXECUTE_READ;
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQueryEx(process, (LPCVOID)start, &info, sizeof(info)) == sizeof(info) && info.Protect)
        protect = normalized_protection(info.Protect);

    if (!NT_SUCCESS(NtUnmapViewOfSection(process, (PVOID)start)))
        return false;

    // The replacement has to land at the same address or every pointer breaks.
    // Allocate RW and flip to the original protection after the copy so the
    // section is never left RWX.
    PVOID mapped = alloc_nt(process, (PVOID)start, size, PAGE_READWRITE);

    if (mapped && mapped != (PVOID)start) {
        free_nt(process, mapped);
        mapped = nullptr;
    }

    if (!mapped)
        return map_section_file(process, start, original, protect);

    if (!write_nt(process, (uintptr_t)mapped, original.data(), size))
        return false;

    ULONG old = 0;
    protect_nt(process, (uintptr_t)mapped, size, protect, &old);

    return true;
}

bool remap_section_file(HANDLE process, uintptr_t base, const char* section_name)
{
    IMAGE_SECTION_HEADER header{};
    if (!read_section_header(process, base, section_name, header))
        return false;

    uintptr_t start = base + header.VirtualAddress;
    SIZE_T size = header.Misc.VirtualSize ? header.Misc.VirtualSize : header.SizeOfRawData;

    if (!start || !size)
        return false;

    std::vector<uint8_t> original(size);
    if (!read_nt(process, start, original.data(), size))
        return false;

    DWORD protect = PAGE_EXECUTE_READ;
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQueryEx(process, (LPCVOID)start, &info, sizeof(info)) == sizeof(info) && info.Protect)
        protect = normalized_protection(info.Protect);

    if (!NT_SUCCESS(NtUnmapViewOfSection(process, (PVOID)start)))
        return false;

    return map_section_file(process, start, original, protect);
}
