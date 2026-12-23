// FormaModule.dll — native module host for the Forma Emulator.
//
// The emulator loads this DLL after restoring the client and hands over the
// control ABI through forma_emu_attach (v1) and forma_emu_attach_v2 (v2).
// The module keeps the ABI pointer, registers an instance file under
// %LOCALAPPDATA%\Forma\instances and serves a small line protocol on
// 127.0.0.1 so the emulator surface can be driven and inspected live.

#include "../include/forma_api.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

constexpr const char* kModuleVersion = "forma-module 1.0";

std::atomic<const forma::forma_api::Api*> g_api{nullptr};
std::atomic<const forma::forma_api::ApiV2*> g_api_v2{nullptr};
std::atomic<bool> g_stop{false};
std::atomic<uint16_t> g_port{0};
HANDLE g_thread = nullptr;
std::wstring g_instance_path;
SOCKET g_listen = INVALID_SOCKET;

std::string narrow(const wchar_t* w) {
    if (!w) return {};
    char buf[1024]{};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf), nullptr, nullptr);
    if (n <= 0) return {};
    return std::string(buf, static_cast<size_t>(n - 1));
}

std::string status_flat() {
    const auto* api = g_api.load(std::memory_order_acquire);
    if (!api || !api->status) return "no api";
    char buf[4096]{};
    int n = api->status(buf, sizeof(buf));
    if (n <= 0) return "no status";
    std::string out;
    out.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        char c = buf[i];
        if (c == '\r') continue;
        out.push_back(c == '\n' ? '|' : c);
    }
    return out;
}

std::string handle_line(const std::string& line) {
    const auto* api = g_api.load(std::memory_order_acquire);
    const auto* api2 = g_api_v2.load(std::memory_order_acquire);
    if (line == "PING") return "PONG";
    if (line == "VERSION") return kModuleVersion;
    if (line == "BUILD") return api && api->build ? api->build : "unknown";
    if (line == "STATUS") return status_flat();
    if (line == "MODULE") return api && api->module_status ? api->module_status() : "unknown";
    if (line == "SEED") {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%08X", api && api->seed ? api->seed() : 0u);
        return buf;
    }
    if (line.rfind("SEED ", 0) == 0) {
        if (!api || !api->seed_set) return "ERR";
        return std::to_string(api->seed_set(line.c_str() + 5));
    }
    if (line.rfind("FLAG ", 0) == 0) {
        if (!api) return "ERR";
        std::string rest = line.substr(5);
        size_t sp = rest.find(' ');
        if (sp == std::string::npos) {
            int v = api->flag_get ? api->flag_get(rest.c_str()) : -1;
            return std::to_string(v);
        }
        std::string name = rest.substr(0, sp);
        int value = std::atoi(rest.c_str() + sp + 1);
        int r = api->flag_set ? api->flag_set(name.c_str(), value) : -1;
        return std::to_string(r);
    }
    if (line.rfind("CONSOLE ", 0) == 0) {
        if (!api || !api->console) return "ERR";
        return std::to_string(api->console(std::atoi(line.c_str() + 8)));
    }
    if (line == "SELFTEST") {
        char buf[256]{};
        if (api2 && api2->selftest) {
            int fails = api2->selftest(buf, sizeof(buf));
            char out[300]{};
            std::snprintf(out, sizeof(out), "%s (fails=%d)", buf, fails);
            return out;
        }
        return "no v2 api";
    }
    if (line == "MASK") {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%08X", api2 && api2->discovered_mask ? api2->discovered_mask() : 0u);
        return buf;
    }
    if (line == "QUIT") return "BYE";
    return "ERR unknown";
}

void write_instance() {
    wchar_t local[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    std::wstring dir = std::wstring(local) + L"\\Forma";
    CreateDirectoryW(dir.c_str(), nullptr);
    dir += L"\\instances";
    CreateDirectoryW(dir.c_str(), nullptr);

    const DWORD pid = GetCurrentProcessId();
    {
        wchar_t modpat[96]{};
        swprintf_s(modpat, L"pid_%lu_*_*.json", pid);
        const std::wstring pattern = dir + L"\\" + modpat;
        for (int i = 0; i < 20; ++i) {
            WIN32_FIND_DATAW fd{};
            HANDLE hf = FindFirstFileW(pattern.c_str(), &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                FindClose(hf);
                return;
            }
            Sleep(100);
        }
    }
    const uint16_t port = g_port.load(std::memory_order_acquire);
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    const uint32_t token = static_cast<uint32_t>(qpc.QuadPart) ^ (pid * 2654435761u);
    wchar_t name[96]{};
    swprintf_s(name, L"pid_%lu_%08x.json", pid, token);
    g_instance_path = dir + L"\\" + name;

    const auto* api = g_api.load(std::memory_order_acquire);
    char json[512]{};
    std::snprintf(json, sizeof(json),
                  "{\"id\":\"pid_%lu_%08x\",\"pid\":%lu,\"port\":%u,\"token\":\"%08x\",\"version\":\"%s\","
                  "\"build\":\"%s\"}\n",
                  pid, token, pid, static_cast<unsigned>(port), token, kModuleVersion,
                  api && api->build ? api->build : "unknown");
    HANDLE h = CreateFileW(g_instance_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, json, static_cast<DWORD>(std::strlen(json)), &written, nullptr);
    CloseHandle(h);
}

DWORD WINAPI server_thread(LPVOID) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        WSACleanup();
        return 0;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        WSACleanup();
        return 0;
    }
    int alen = sizeof(addr);
    getsockname(s, reinterpret_cast<sockaddr*>(&addr), &alen);
    g_port.store(ntohs(addr.sin_port), std::memory_order_release);
    g_listen = s;
    write_instance();

    while (!g_stop.load(std::memory_order_acquire)) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        timeval tv{0, 200000};
        int ready = select(0, &rd, nullptr, nullptr, &tv);
        if (ready <= 0) continue;
        SOCKET c = accept(s, nullptr, nullptr);
        if (c == INVALID_SOCKET) continue;
        DWORD timeout = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        std::string pending;
        char buf[1024];
        bool quit = false;
        while (!quit && !g_stop.load(std::memory_order_acquire)) {
            int got = recv(c, buf, sizeof(buf), 0);
            if (got <= 0) break;
            pending.append(buf, static_cast<size_t>(got));
            size_t nl;
            while ((nl = pending.find('\n')) != std::string::npos) {
                std::string line = pending.substr(0, nl);
                pending.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) continue;
                std::string reply = handle_line(line);
                reply.push_back('\n');
                send(c, reply.data(), static_cast<int>(reply.size()), 0);
                if (line == "QUIT") {
                    quit = true;
                    break;
                }
            }
        }
        closesocket(c);
    }
    closesocket(s);
    g_listen = INVALID_SOCKET;
    WSACleanup();
    return 0;
}

void start_server() {
    if (g_thread) return;
    g_stop.store(false, std::memory_order_release);
    g_thread = CreateThread(nullptr, 0, server_thread, nullptr, 0, nullptr);
    // Wait briefly for the listener so the port is known by the time attach
    // returns; a module that reports port 0 is indistinguishable from a failed
    // bind to the caller.
    for (int i = 0; i < 100 && g_port.load(std::memory_order_acquire) == 0; ++i) Sleep(10);
}

void stop_server() {
    g_stop.store(true, std::memory_order_release);
    if (g_listen != INVALID_SOCKET) {
        shutdown(g_listen, SD_BOTH);
        closesocket(g_listen);
        g_listen = INVALID_SOCKET;
    }
    if (g_thread) {
        WaitForSingleObject(g_thread, 2000);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    if (!g_instance_path.empty()) {
        DeleteFileW(g_instance_path.c_str());
        g_instance_path.clear();
    }
}

} // namespace

extern "C" {

__declspec(dllexport) void forma_emu_attach(const forma::forma_api::Api* api) {
    if (!api || api->version != forma::forma_api::VERSION) return;
    g_api.store(api, std::memory_order_release);
    start_server();
}

__declspec(dllexport) void forma_emu_attach_v2(const forma::forma_api::ApiV2* api) {
    if (!api || api->base.version != forma::forma_api::VERSION) return;
    g_api_v2.store(api, std::memory_order_release);
    g_api.store(&api->base, std::memory_order_release);
    start_server();
}

__declspec(dllexport) int forma_module_selftest(char* out, int cap) {
    const auto* api = g_api.load(std::memory_order_acquire);
    const auto* api2 = g_api_v2.load(std::memory_order_acquire);
    const uint16_t port = g_port.load(std::memory_order_acquire);
    int fails = 0;
    if (!api) ++fails;
    if (!api2) ++fails;
    if (port == 0) ++fails;
    if (out && cap > 0) {
        std::snprintf(out, static_cast<size_t>(cap), "module: api=%d v2=%d port=%u fails=%d", api ? 1 : 0,
                      api2 ? 1 : 0, static_cast<unsigned>(port), fails);
    }
    return fails;
}

__declspec(dllexport) unsigned forma_module_port() {
    return g_port.load(std::memory_order_acquire);
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
    } else if (reason == DLL_PROCESS_DETACH) {
        stop_server();
    }
    return TRUE;
}

} // extern "C"
