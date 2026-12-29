#pragma once

#include <Windows.h>
#include <string>

// Both sides have to match: the stub reads dll_path first, then the function.
struct inject_context {
    char dll_path[MAX_PATH];
    decltype(&LoadLibraryA) load_library;
};

bool inject_dll(HANDLE process, const std::string& dll_path, DWORD timeout_ms, std::string& error);
