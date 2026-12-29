#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

std::vector<DWORD> find_processes(const char* exe_name);
DWORD find_process(const char* exe_name);
DWORD pick_process(const char* exe_name);
std::string process_name(DWORD pid);
uintptr_t module_base(HANDLE process, const char* module_name);
uintptr_t remote_export(HANDLE process, uintptr_t module, const char* name);
