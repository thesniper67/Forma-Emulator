// Deterministic fuzz harness for the Forma emulator parsers. Runs a fixed
// number of randomized inputs through every pure parser and checks the
// invariants that must hold for arbitrary bytes: no crash, bounded output,
// no state corruption.

#include "config.hpp"
#include "detlog.hpp"
#include "forma_control.hpp"
#include "hooks.hpp"
#include "hwid.hpp"
#include "image.hpp"
#include "module_trust.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "resolver.hpp"
#include "services.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"
#include "zstd.hpp"

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {

uint64_t g_state = 0x9E3779B97F4A7C15ULL;

uint32_t rnd() {
    g_state ^= g_state << 13;
    g_state ^= g_state >> 7;
    g_state ^= g_state << 17;
    return static_cast<uint32_t>(g_state >> 16);
}

uint32_t rnd_below(uint32_t n) {
    return n == 0 ? 0 : rnd() % n;
}

void fill_bytes(uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(rnd());
}

std::wstring random_wide(size_t max_len) {
    static const wchar_t kPool[] = L"abcXYZ019 .,;:\\/\"'=+-_[]#\t\r\n\0\x00E9\x4E2D";
    const size_t pool = sizeof(kPool) / sizeof(kPool[0]) - 1;
    size_t len = rnd_below(static_cast<uint32_t>(max_len + 1));
    std::wstring s;
    s.reserve(len);
    for (size_t i = 0; i < len; ++i) s.push_back(kPool[rnd_below(static_cast<uint32_t>(pool))]);
    return s;
}

int g_fail = 0;

#define FCHECK(cond)                                                                                                   \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("FUZZ FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                                         \
            ++g_fail;                                                                                                  \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void fuzz_config(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        uint8_t buf[512];
        size_t len = rnd_below(sizeof(buf) + 1);
        fill_bytes(buf, len);
        config::ConfigValues cfg{};
        config::init_defaults(cfg);
        const uint32_t defaults = cfg.bits;
        config::parse_ini_text(reinterpret_cast<const char*>(buf), len, cfg);
        // Only the known flag bits may change.
        FCHECK((cfg.bits & ~0x3FFFu) == 0);
        FCHECK(cfg.module_dll[1023] == L'\0');
        FCHECK(cfg.module_sha256[1023] == L'\0');
        (void)defaults;

        std::wstring w = random_wide(48);
        uint32_t seed = 0;
        (void)config::parse_seed_str(w.c_str(), w.size(), seed);
        bool b = false;
        (void)config::parse_bool_str(w.c_str(), w.size(), b);
        auto mods = config::parse_module_list(w.c_str());
        FCHECK(mods.size() <= 64);
    }
}

void fuzz_pins(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        std::wstring w = random_wide(300);
        uint8_t pins[module_trust::MAX_SLOTS][32]{};
        size_t count = 0;
        bool ok = module_trust::parse_pins(w.c_str(), w.size(), pins, module_trust::MAX_SLOTS, count);
        FCHECK(count <= module_trust::MAX_SLOTS);
        if (ok) {
            for (size_t k = 0; k < count; ++k) (void)pins[k][0];
        }
    }
}

void fuzz_directory(uint32_t iters) {
    static const uint32_t kClasses[] = {63, 78, 79, 80, 81, 0, 999};
    for (uint32_t i = 0; i < iters; ++i) {
        uint8_t buf[1024];
        size_t len = rnd_below(sizeof(buf) + 1);
        fill_bytes(buf, len);
        uint32_t bytes = static_cast<uint32_t>(len);
        uint32_t cls = kClasses[rnd_below(sizeof(kClasses) / sizeof(kClasses[0]))];
        probes::filter_directory_raw(buf, bytes, cls);
        FCHECK(bytes <= len);
    }
}

void fuzz_json(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        char buf[256];
        size_t len = rnd_below(sizeof(buf));
        fill_bytes(reinterpret_cast<uint8_t*>(buf), len);
        buf[len] = '\0';
        char out[64]{};
        (void)detlog::extract_json_field(buf, len, "UserId", out, sizeof(out));
        FCHECK(out[sizeof(out) - 1] == '\0');
    }
}

void fuzz_zstd(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        uint8_t buf[256];
        size_t len = rnd_below(sizeof(buf) + 1);
        fill_bytes(buf, len);
        // Half the time start from a real frame header so the decoder gets past
        // the magic check and exercises the header/block paths.
        if (len >= 4 && (rnd() & 1)) {
            buf[0] = 0x28;
            buf[1] = 0xB5;
            buf[2] = 0x2F;
            buf[3] = 0xFD;
        }
        std::vector<uint8_t> out;
        (void)zstd::decompress(buf, len, out, 0);
        FCHECK(out.size() <= 512ull * 1024 * 1024);
    }
}

void fuzz_hwid(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        uint8_t buf[256];
        size_t len = rnd_below(sizeof(buf) + 1);
        fill_bytes(buf, len);
        hwid::spoof_smbios(buf, len, rnd());
        hwid::spoof_edid(buf, len, rnd(), rnd());
        wchar_t name[32]{};
        hwid::machine_name(rnd(), name, 32);
        FCHECK(name[31] == L'\0');
        uint8_t mac[8]{};
        hwid::adapter_mac(rnd(), rnd(), mac, sizeof(mac));
        (void)hwid::volume_serial_for(rnd(), L"C:\\");
        wchar_t user[24]{};
        hwid::user_name(rnd(), user, 24);
        FCHECK(user[23] == L'\0');
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        hwid::spoof_memory_status(&ms, rnd());
        FCHECK(ms.ullTotalPhys >= (8ull << 30) && ms.ullTotalPhys <= (64ull << 30));
        FCHECK(ms.ullAvailPhys <= ms.ullTotalPhys);
        SYSTEM_INFO si{};
        hwid::spoof_system_info(&si, rnd());
        FCHECK(si.dwNumberOfProcessors >= 8 && si.dwNumberOfProcessors <= 32);
    }
}

void fuzz_misc(uint32_t iters) {
    for (uint32_t i = 0; i < iters; ++i) {
        std::wstring w = random_wide(64);
        auto p = util::path(w.c_str(), w.size(), w.c_str(), w.size());
        FCHECK(p.empty() || p.back() == L'\0');
        std::string s;
        for (wchar_t c : w) s.push_back(static_cast<char>(c & 0x7F));
        (void)image::proc_name_for_symbol(s.c_str());
        auto sp = hooks::spoof_value(rnd() % 3, rnd(), reinterpret_cast<const uint8_t*>(s.data()), s.size());
        FCHECK(sp.size() == s.size());
        hooks::Sv sv{reinterpret_cast<const uint8_t*>(s.data()), s.size()};
        (void)hooks::id_kind(&sv);
        char out[128]{};
        (void)services::selftest_report(out, sizeof(out));
        FCHECK(out[sizeof(out) - 1] == '\0');
    }
}

} // namespace

int main(int argc, char** argv) {
    uint32_t iters = 4000;
    if (argc > 1) {
        int v = std::atoi(argv[1]);
        if (v > 0) iters = static_cast<uint32_t>(v);
    }
    fuzz_config(iters);
    fuzz_pins(iters);
    fuzz_directory(iters);
    fuzz_json(iters);
    fuzz_zstd(iters);
    fuzz_hwid(iters);
    fuzz_misc(iters / 4);
    std::printf("fuzz: %u iterations per parser, %d failures\n", iters, g_fail);
    return g_fail == 0 ? 0 : 1;
}
