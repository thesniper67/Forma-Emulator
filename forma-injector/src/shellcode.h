#pragma once

#include <Windows.h>
#include <cstdint>
#include <vector>

std::vector<uint8_t> copy_function(uintptr_t function);
void rebase_pointer(std::vector<uint8_t>& code, uint64_t placeholder, uint64_t replacement);
std::vector<uint8_t> make_jump(uint64_t from, uint64_t to);
std::vector<DWORD> suspend_threads(DWORD pid);
void resume_threads(const std::vector<DWORD>& threads);
