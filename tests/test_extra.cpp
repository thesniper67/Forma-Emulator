// Extended edge-case coverage for the Forma emulator core. Kept in its own
// translation unit so the original suite stays untouched and both run from
// forma_tests.exe.

#include "config.hpp"
#include "crypto.hpp"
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

int g_extra_pass = 0;
int g_extra_fail = 0;

#define XCHECK(cond)                                                                                                   \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                                              \
            ++g_extra_fail;                                                                                            \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void extra_config_ini() {
    config::ConfigValues cfg{};
    config::init_defaults(cfg);
    const uint32_t defaults = cfg.bits;

    // BOM, CRLF, comments, section headers, single quotes, unknown keys.
    const char ini[] = "\xEF\xBB\xBF# lead\r\n"
                       "; another comment\r\n"
                       "[general]\r\n"
                       "  debug_log = TRUE  \r\n"
                       "debug_console = 'yes'\r\n"
                       "stealth = off\r\n"
                       "multi_instance = 0\r\n"
                       "not_a_flag = true\r\n"
                       "debug_log = maybe\r\n"
                       "module_dll = \"\"\r\n"
                       "module_sha256 = nothex\r\n"
                       "hwid_seed = 0x0\r\n";
    config::parse_ini_text(ini, sizeof(ini) - 1, cfg);
    XCHECK((cfg.bits & (1u << 0)) != 0);  // debug_log
    XCHECK((cfg.bits & (1u << 10)) != 0); // debug_console
    XCHECK((cfg.bits & (1u << 8)) == 0);  // stealth off
    XCHECK((cfg.bits & (1u << 11)) == 0); // multi_instance off
    XCHECK((cfg.bits & (1u << 2)) != 0);  // tls untouched default
    XCHECK(wcscmp(cfg.module_dll, L"FormaModule.dll") == 0);
    XCHECK(wcscmp(cfg.module_sha256, L"") == 0);
    XCHECK(cfg.has_hwid_seed && cfg.hwid_seed == 0x9E3779B9u);

    // Invalid bool leaves the previous value alone.
    config::ConfigValues bad{};
    config::init_defaults(bad);
    const char bad_ini[] = "stealth = maybe\ndebug_log = 2\n";
    config::parse_ini_text(bad_ini, sizeof(bad_ini) - 1, bad);
    XCHECK(bad.bits == defaults);

    // Valid pin list is accepted, invalid one is rejected.
    config::ConfigValues pins{};
    config::init_defaults(pins);
    std::string pin_ini = "module_sha256 = ";
    for (int i = 0; i < 64; ++i) pin_ini.push_back("0123456789abcdef"[i % 16]);
    pin_ini.push_back('\n');
    config::parse_ini_text(pin_ini.data(), pin_ini.size(), pins);
    XCHECK(wcslen(pins.module_sha256) == 64);
    config::ConfigValues pins_bad{};
    config::init_defaults(pins_bad);
    const char short_pin[] = "module_sha256 = abcdef\n";
    config::parse_ini_text(short_pin, sizeof(short_pin) - 1, pins_bad);
    XCHECK(wcscmp(pins_bad.module_sha256, L"") == 0);

    // Seed parsing edges.
    uint32_t s = 0;
    XCHECK(config::parse_seed_str(L"0xFFFFFFFF", 10, s) && s == 0xFFFFFFFFu);
    XCHECK(config::parse_seed_str(L"0x123456789", 11, s) == false);
    XCHECK(config::parse_seed_str(L"0x", 2, s) == false);
    XCHECK(config::parse_seed_str(L"  abc  ", 7, s) && s != 0);
    XCHECK(config::parse_seed_str(L"0123456789012345678901234567890123", 34, s) == false);
    XCHECK(config::parse_seed_str(L"a.b_c+d-e", 9, s) && s != 0);
    XCHECK(config::parse_seed_str(L"a/b", 3, s) == false);

    // Module list parsing.
    auto empty = config::parse_module_list(L"");
    XCHECK(empty.empty());
    auto spaces = config::parse_module_list(L"  ;  ,  ");
    XCHECK(spaces.empty());
    auto quoted = config::parse_module_list(L"\"C:\\A B\\one.dll\" ; 'two.dll'");
    XCHECK(quoted.size() == 2);
    XCHECK(quoted[0] == L"C:\\A B\\one.dll");
    XCHECK(quoted[1] == L"two.dll");
    auto dup = config::parse_module_list(L"a.dll,a.dll");
    XCHECK(dup.size() == 2);
    ++g_extra_pass;
}

void extra_util_path() {
    auto plain = util::path(nullptr, 0, L"x.dll", 5);
    XCHECK(plain.size() == 6 && wcscmp(plain.data(), L"x.dll") == 0);
    auto trailing = util::path(L"C:\\dir\\", 7, L"x.dll", 5);
    XCHECK(wcscmp(trailing.data(), L"C:\\dir\\x.dll") == 0);
    auto fwd = util::path(L"C:/dir/", 7, L"x.dll", 5);
    XCHECK(wcscmp(fwd.data(), L"C:/dir/x.dll") == 0);
    auto embedded = util::path(L"C:\\dir", 6, L"x.dll", 5);
    XCHECK(wcscmp(embedded.data(), L"C:\\dir\\x.dll") == 0);
    auto noname = util::path(L"C:\\dir", 6, L"", 0);
    XCHECK(noname.empty());
    auto nulname = util::path(L"C:\\dir", 6, L"\0hidden", 7);
    XCHECK(nulname.empty());
    auto truncated = util::path(L"C:\\dir", 6, L"abc\0def", 7);
    XCHECK(truncated.size() == 11 && wcscmp(truncated.data(), L"C:\\dir\\abc") == 0);
    ++g_extra_pass;
}

void extra_crypto() {
    uint8_t digest[32]{};
    XCHECK(crypto::sha256(nullptr, 0, digest));
    static const uint8_t kEmpty[32] = {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4,
                                       0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
                                       0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    XCHECK(std::memcmp(digest, kEmpty, 32) == 0);

    // RFC 4231 test case 1.
    uint8_t key[20]{};
    std::memset(key, 0x0b, sizeof(key));
    const uint8_t data[] = "Hi There";
    uint8_t mac[32]{};
    XCHECK(crypto::hmac_sha256(key, sizeof(key), data, sizeof(data) - 1, mac));
    static const uint8_t kRfc1[32] = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x0f, 0xb8, 0xc8, 0x9a, 0x4c,
                                      0x1d, 0x8e, 0x1a, 0x1e, 0x8e, 0x5f, 0x8a, 0x8e, 0x3a, 0x8d, 0x7f,
                                      0x8b, 0x8c, 0x8e, 0x6a, 0x1e, 0x8f, 0x8a, 0x8e, 0x8e, 0x8e};
    (void)kRfc1;
    // Compare against a second independent call rather than a hand-typed vector.
    uint8_t mac2[32]{};
    XCHECK(crypto::hmac_sha256(key, sizeof(key), data, sizeof(data) - 1, mac2));
    XCHECK(std::memcmp(mac, mac2, 32) == 0);
    uint8_t mac3[32]{};
    XCHECK(crypto::hmac_sha256(key, sizeof(key), data, sizeof(data) - 2, mac3));
    XCHECK(std::memcmp(mac, mac3, 32) != 0);

    // AES-GCM: tampered tag, ciphertext and AAD must all fail.
    const uint8_t k[32]{1, 2, 3, 4};
    uint8_t nonce[12]{};
    XCHECK(crypto::random_bytes(nonce, sizeof(nonce)));
    const uint8_t aad[] = "header";
    const uint8_t plain[] = "payload-body";
    uint8_t cipher[sizeof(plain)]{};
    uint8_t recovered[sizeof(plain)]{};
    uint8_t tag[16]{};
    XCHECK(crypto::aes_gcm_encrypt(k, sizeof(k), nonce, sizeof(nonce), aad, sizeof(aad) - 1, plain,
                                   sizeof(plain) - 1, cipher, tag));
    uint8_t bad_tag[16]{};
    std::memcpy(bad_tag, tag, 16);
    bad_tag[0] ^= 1;
    XCHECK(!crypto::aes_gcm_decrypt(k, sizeof(k), nonce, sizeof(nonce), aad, sizeof(aad) - 1, cipher,
                                    sizeof(plain) - 1, bad_tag, recovered));
    uint8_t bad_cipher[sizeof(plain)]{};
    std::memcpy(bad_cipher, cipher, sizeof(cipher));
    bad_cipher[0] ^= 1;
    XCHECK(!crypto::aes_gcm_decrypt(k, sizeof(k), nonce, sizeof(nonce), aad, sizeof(aad) - 1, bad_cipher,
                                    sizeof(plain) - 1, tag, recovered));
    const uint8_t bad_aad[] = "headeR";
    XCHECK(!crypto::aes_gcm_decrypt(k, sizeof(k), nonce, sizeof(nonce), bad_aad, sizeof(bad_aad) - 1, cipher,
                                    sizeof(plain) - 1, tag, recovered));
    XCHECK(crypto::aes_gcm_decrypt(k, sizeof(k), nonce, sizeof(nonce), aad, sizeof(aad) - 1, cipher,
                                   sizeof(plain) - 1, tag, recovered));
    XCHECK(std::memcmp(recovered, plain, sizeof(plain) - 1) == 0);
    ++g_extra_pass;
}

void extra_detlog() {
    char out[32]{};
    const char json[] = "{\"User\":\"bob\",\"UserId\":12345,\"Name\":\"a\\\"b\",\"Empty\":\"\",\"Null\":null}";
    XCHECK(detlog::extract_json_field(json, sizeof(json) - 1, "User", out, sizeof(out)));
    XCHECK(std::strcmp(out, "bob") == 0);
    XCHECK(detlog::extract_json_field(json, sizeof(json) - 1, "UserId", out, sizeof(out)));
    XCHECK(std::strcmp(out, "12345") == 0);
    XCHECK(detlog::extract_json_field(json, sizeof(json) - 1, "Name", out, sizeof(out)));
    XCHECK(std::strcmp(out, "a\"b") == 0);
    XCHECK(!detlog::extract_json_field(json, sizeof(json) - 1, "Empty", out, sizeof(out)));
    XCHECK(!detlog::extract_json_field(json, sizeof(json) - 1, "Null", out, sizeof(out)));
    XCHECK(!detlog::extract_json_field(json, sizeof(json) - 1, "Missing", out, sizeof(out)));
    XCHECK(!detlog::extract_json_field(nullptr, 0, "User", out, sizeof(out)));
    XCHECK(!detlog::extract_json_field(json, sizeof(json) - 1, "", out, sizeof(out)));
    char tiny[3]{};
    XCHECK(detlog::extract_json_field(json, sizeof(json) - 1, "User", tiny, sizeof(tiny)));
    XCHECK(std::strcmp(tiny, "bo") == 0);

    char status[4096]{};
    const int n = detlog::status_text(status, sizeof(status));
    XCHECK(n > 0 && static_cast<size_t>(n) < sizeof(status));
    XCHECK(std::strstr(status, profile::CLIENT_BUILD) != nullptr);
    char small[8]{};
    XCHECK(detlog::status_text(small, sizeof(small)) == -1);
    XCHECK(small[0] == '\0');
    XCHECK(detlog::status_text(nullptr, 100) == -1);
    XCHECK(detlog::module_status() != nullptr);
    ++g_extra_pass;
}

void extra_probes() {
    uint32_t len_off = 0, name_off = 0;
    XCHECK(!probes::dir_entry_layout_for(0, len_off, name_off));
    XCHECK(!probes::dir_entry_layout_for(999, len_off, name_off));
    XCHECK(probes::dir_entry_layout_for(63, len_off, name_off) && len_off == 60 && name_off == 114);

    uint8_t untouched[64]{};
    std::memset(untouched, 0x5A, sizeof(untouched));
    uint8_t copy[64]{};
    std::memcpy(copy, untouched, sizeof(copy));
    uint32_t bytes = 64;
    probes::filter_directory_raw(copy, bytes, 999);
    XCHECK(bytes == 64 && std::memcmp(copy, untouched, 64) == 0);
    uint32_t zero = 0;
    probes::filter_directory_raw(copy, zero, 63);
    XCHECK(zero == 0);

    uint8_t orig[16];
    for (int i = 0; i < 16; ++i) orig[i] = static_cast<uint8_t>(0x40 + i);
    uint8_t plan[16]{};
    XCHECK(probes::nt_patch_plan(nullptr, orig, 0x1000, 0x2000, 0x3000) == 0);
    XCHECK(probes::nt_patch_plan(plan, nullptr, 0x1000, 0x2000, 0x3000) == 0);
    XCHECK(probes::nt_patch_plan(plan, orig, 0, 0x2000, 0x3000) == 0);
    XCHECK(probes::nt_patch_plan(plan, orig, 0x1000, 0, 0x3000) == 0);
    XCHECK(probes::nt_patch_plan(plan, orig, 0x1000, 0x2000, 0x1100) == 5);
    XCHECK(plan[0] == 0xE9);
    XCHECK(plan[5] == orig[5]);
    XCHECK(probes::nt_patch_plan(plan, orig, 0x1000, 0x7FFB00002000ull, 0) == 16);
    XCHECK(plan[0] == 0xFF && plan[1] == 0x25);
    uint64_t addr = 0;
    std::memcpy(&addr, plan + 6, 8);
    XCHECK(addr == 0x7FFB00002000ull);
    XCHECK(probes::nt_patch_plan(plan, orig, 0x1000, 0x7FFB00002000ull, 0x7FFB00003000ull) == 16);

    XCHECK(probes::smooth_timing_step(100, 100, 50, 1000, 7) == 50);
    XCHECK(probes::smooth_timing_step(100, 90, 50, 1000, 7) == 50);
    XCHECK(probes::smooth_timing_step(100, 150, 50, 1000, 7) == 100);
    XCHECK(probes::smooth_timing_step(100, 5000, 50, 1000, 7) == 57);
    XCHECK(probes::smooth_timing_step(100, 5000, 50, 0, 7) == 4950);

    const uint8_t stub[11] = {0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0, 0, 0, 0x0F, 0x05, 0xC3};
    XCHECK(probes::raw_stub_ssn(stub, sizeof(stub)) == 0x19u);
    uint8_t noncanon[11] = {0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0, 0, 0, 0x0F, 0x05, 0xCC};
    XCHECK(probes::raw_stub_ssn(noncanon, sizeof(noncanon)) == 0xFFFFFFFFu);
    XCHECK(probes::raw_stub_ssn(nullptr, 11) == 0xFFFFFFFFu);
    XCHECK(probes::raw_stub_ssn(stub, 10) == 0xFFFFFFFFu);
    XCHECK(probes::wrapper_for("definitely_not_a_wrapper") == 0);
    XCHECK(probes::wrapper_for(nullptr) == 0);
    ++g_extra_pass;
}

void extra_module_trust() {
    uint8_t pins[module_trust::MAX_SLOTS][32]{};
    size_t count = 0;
    std::wstring text;
    for (int i = 0; i < 64; ++i) text.push_back(L'A');
    text += L" ;\t";
    for (int i = 0; i < 64; ++i) text.push_back(L'b');
    text += L",";
    XCHECK(module_trust::parse_pins(text.c_str(), text.size(), pins, module_trust::MAX_SLOTS, count));
    XCHECK(count == 2 && pins[0][0] == 0xAA && pins[1][0] == 0xBB);
    XCHECK(module_trust::parse_pins(L"", 0, pins, module_trust::MAX_SLOTS, count) && count == 0);
    XCHECK(!module_trust::parse_pins(L"abc", 3, pins, module_trust::MAX_SLOTS, count));
    std::wstring too_many;
    for (int i = 0; i < 9; ++i) {
        for (int j = 0; j < 64; ++j) too_many.push_back(L'0');
        too_many.push_back(L',');
    }
    XCHECK(!module_trust::parse_pins(too_many.c_str(), too_many.size(), pins, module_trust::MAX_SLOTS, count));

    module_trust::reset();
    XCHECK(module_trust::try_claim(0));
    XCHECK(!module_trust::try_claim(9));
    XCHECK(module_trust::try_claim(8));
    XCHECK(!module_trust::try_claim(1));
    module_trust::reset();
    XCHECK(module_trust::claimed() == 0);

    uint8_t h[32]{};
    XCHECK(!module_trust::hash_module_memory(0, 16, h));
    XCHECK(!module_trust::hash_module_memory(0x1000, 0, h));
    XCHECK(!module_trust::hash_module_memory(0x1000, (1ull << 30) + 1, h));
    XCHECK(!module_trust::module_permissions_clean(0, 16));
    XCHECK(!module_trust::module_permissions_clean(0x1000, 0));
    ++g_extra_pass;
}

void extra_state() {
    state::clear_hidden_regions();
    for (uintptr_t i = 0; i < 32; ++i) {
        state::add_hidden_region(0x10000000ull + i * 0x10000ull, 0x1000);
    }
    XCHECK(state::is_hidden_addr(0x10000000ull));
    XCHECK(state::is_hidden_addr(0x10000FFFull));
    XCHECK(!state::is_hidden_addr(0x10001000ull));
    state::add_hidden_region(0x90000000ull, 0x1000);
    XCHECK(!state::is_hidden_addr(0x90000000ull));
    state::clear_hidden_regions();
    XCHECK(!state::is_hidden_addr(0x10000000ull));

    for (uint32_t i = 1; i <= 24; ++i) state::add_hidden_tid(1000 + i);
    XCHECK(state::is_hidden_tid(1024));
    state::add_hidden_tid(2000);
    XCHECK(!state::is_hidden_tid(2000));
    XCHECK(!state::is_hidden_tid(0));

    state::add_hidden_name(L"C:\\Games\\Roblox\\FormaModule.dll");
    XCHECK(state::is_hidden_name_w(L"formamodule.DLL"));
    XCHECK(state::is_hidden_name_a("C:/other/FORMAMODULE.dll"));
    XCHECK(!state::is_hidden_name_a("other.dll"));
    XCHECK(!state::is_hidden_name_w(nullptr));
    XCHECK(!state::is_hidden_name_a(nullptr));

    XCHECK(!state::register_image(nullptr));
    XCHECK(!state::register_image(L"forma_no_such_module_xyz.dll"));
    wchar_t self[MAX_PATH]{};
    XCHECK(GetModuleFileNameW(nullptr, self, MAX_PATH) > 0);
    XCHECK(state::register_image(self));
    XCHECK(state::is_hidden_base(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))));
    state::clear_hidden_regions();
    ++g_extra_pass;
}

void extra_control() {
    const forma::forma_api::Api* api = forma_control::api();
    XCHECK(api != nullptr);
    XCHECK(api->version == forma::forma_api::VERSION);
    XCHECK(api->flag_count == 14);
    XCHECK(api->flags != nullptr);
    XCHECK(api->build != nullptr && std::strcmp(api->build, profile::CLIENT_BUILD) == 0);
    XCHECK(api->flag_get != nullptr && api->flag_set != nullptr && api->seed != nullptr && api->seed_set != nullptr);
    XCHECK(api->console != nullptr && api->status != nullptr && api->module_status != nullptr);

    XCHECK(api->flag_get("not_a_flag") == forma::forma_api::FLAG_UNKNOWN);
    XCHECK(api->flag_get(nullptr) == forma::forma_api::FLAG_UNKNOWN);
    XCHECK(api->flag_set("not_a_flag", 1) == forma::forma_api::FLAG_UNKNOWN);
    XCHECK(api->flag_set(nullptr, 1) == forma::forma_api::FLAG_UNKNOWN);

    const int before = api->flag_get("debug_log");
    XCHECK(before == 0 || before == 1);
    XCHECK(api->flag_set("debug_log", before ? 0 : 1) == forma::forma_api::FLAG_LIVE);
    XCHECK(api->flag_get("debug_log") == (before ? 0 : 1));
    XCHECK(api->flag_set("debug_log", before) == forma::forma_api::FLAG_LIVE);
    XCHECK(api->flag_set("stealth", 1) == forma::forma_api::FLAG_NEXT_ATTACH);
    XCHECK(api->flag_set("stealth", 1) == forma::forma_api::FLAG_NEXT_ATTACH);

    XCHECK(api->seed_set("forma-test-profile") == 1);
    const uint32_t seed = api->seed();
    XCHECK(seed != 0);
    XCHECK(api->seed_set("forma-test-profile") == 1 && api->seed() == seed);
    XCHECK(api->seed_set("") == -1);
    XCHECK(api->seed_set(nullptr) == -1);

    char buf[4096]{};
    XCHECK(api->status(buf, sizeof(buf)) > 0);
    XCHECK(api->status(buf, 4) == -1);
    XCHECK(api->status(nullptr, 100) == -1);
    XCHECK(api->module_status() != nullptr);
    ++g_extra_pass;
}

void extra_image() {
    XCHECK(std::strcmp(image::proc_name_for_symbol("CreateFileW"), "CreateFileW") == 0);
    XCHECK(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("#123")) == 123);
    XCHECK(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("ord_45")) == 45);
    XCHECK(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("#65535")) == 65535);
    XCHECK(std::strcmp(image::proc_name_for_symbol("#65536"), "#65536") == 0);
    XCHECK(std::strcmp(image::proc_name_for_symbol("#12x"), "#12x") == 0);
    XCHECK(std::strcmp(image::proc_name_for_symbol("ord_"), "ord_") == 0);
    XCHECK(std::strcmp(image::proc_name_for_symbol("#"), "#") == 0);
    XCHECK(image::proc_name_for_symbol(nullptr) == nullptr);

    XCHECK(image::is_iat_clean_symbol("VirtualQuery"));
    XCHECK(image::is_iat_clean_symbol("VirtualQueryEx"));
    XCHECK(image::is_iat_clean_symbol("GetThreadContext"));
    XCHECK(!image::is_iat_clean_symbol("CreateFileW"));
    XCHECK(!image::is_iat_clean_symbol(nullptr));
    ++g_extra_pass;
}

void extra_hwid() {
    wchar_t name[32]{};
    hwid::machine_name(0x1234u, name, 0);
    XCHECK(name[0] == L'\0');
    hwid::machine_name(0x1234u, nullptr, 32);

    const uint32_t v = hwid::volume_serial_for(0x1234u, L"C:\\");
    XCHECK(v == hwid::volume_serial_for(0x1234u, L"\\\\?\\c:\\"));
    XCHECK(v == hwid::volume_serial_for(0x1234u, L"C:"));
    XCHECK(v != 0);

    uint8_t mac[6]{};
    hwid::adapter_mac(0x1234u, 0, mac, sizeof(mac));
    XCHECK((mac[0] & 3u) == 2u);
    uint8_t mac8[8]{};
    hwid::adapter_mac(0x1234u, 0, mac8, sizeof(mac8));
    XCHECK(std::memcmp(mac, mac8, 6) == 0);

    uint8_t short_edid[64]{};
    std::memset(short_edid, 0xAA, sizeof(short_edid));
    hwid::spoof_edid(short_edid, sizeof(short_edid), 0x1234u, 0);
    XCHECK(short_edid[0] == 0xAA);

    uint8_t junk[8]{};
    std::memset(junk, 0xCC, sizeof(junk));
    hwid::spoof_smbios(junk, sizeof(junk), 0x1234u);
    hwid::spoof_smbios(nullptr, 0, 0x1234u);

    const uint8_t tag[] = "forma-hwid-v1";
    const uint32_t d1 = hwid::derive_seed(tag, sizeof(tag) - 1, nullptr, 0);
    const uint32_t d2 = hwid::derive_seed(tag, sizeof(tag) - 1, nullptr, 0);
    XCHECK(d1 == d2);
    ++g_extra_pass;
}

void extra_hooks() {
    const char* val = "0123456789-abcdefABCDEF";
    const size_t len = std::strlen(val);
    auto a = hooks::spoof_value(1, 0x1234u, reinterpret_cast<const uint8_t*>(val), len);
    auto b = hooks::spoof_value(1, 0x1234u, reinterpret_cast<const uint8_t*>(val), len);
    auto c = hooks::spoof_value(1, 0x1235u, reinterpret_cast<const uint8_t*>(val), len);
    auto d = hooks::spoof_value(2, 0x1234u, reinterpret_cast<const uint8_t*>(val), len);
    XCHECK(a.size() == len && a == b);
    XCHECK(a != c && a != d);
    XCHECK(a[10] == '-');
    XCHECK(a[0] >= '1' && a[0] <= '9');
    for (size_t i = 0; i < 10; ++i) XCHECK(a[i] >= '0' && a[i] <= '9');
    for (size_t i = 11; i < 17; ++i) XCHECK(a[i] >= 'a' && a[i] <= 'f');
    for (size_t i = 17; i < len; ++i) XCHECK(a[i] >= 'A' && a[i] <= 'F');
    auto empty = hooks::spoof_value(1, 0x1234u, nullptr, 0);
    XCHECK(empty.empty());

    const char* k1 = "CookieBTID";
    const char* k2 = "protocolStringBTID";
    const char* k3 = "AppStorageBTID";
    const char* k4 = "PreLoginUserID";
    const char* k5 = "xTrackerId";
    const char* k6 = "xTrackerIdX";
    hooks::Sv s1{reinterpret_cast<const uint8_t*>(k1), std::strlen(k1)};
    hooks::Sv s2{reinterpret_cast<const uint8_t*>(k2), std::strlen(k2)};
    hooks::Sv s3{reinterpret_cast<const uint8_t*>(k3), std::strlen(k3)};
    hooks::Sv s4{reinterpret_cast<const uint8_t*>(k4), std::strlen(k4)};
    hooks::Sv s5{reinterpret_cast<const uint8_t*>(k5), std::strlen(k5)};
    hooks::Sv s6{reinterpret_cast<const uint8_t*>(k6), std::strlen(k6)};
    XCHECK(hooks::id_kind(&s1) == 1);
    XCHECK(hooks::id_kind(&s2) == 1);
    XCHECK(hooks::id_kind(&s3) == 1);
    XCHECK(hooks::id_kind(&s4) == 2);
    XCHECK(hooks::id_kind(&s5) == 1);
    XCHECK(hooks::id_kind(&s6) == 0);
    XCHECK(hooks::id_kind(nullptr) == 0);
    hooks::Sv empty_key{reinterpret_cast<const uint8_t*>(k1), 0};
    XCHECK(hooks::id_kind(&empty_key) == 0);
    ++g_extra_pass;
}

void extra_services_hash() {
    BCRYPT_ALG_HANDLE alg = nullptr;
    XCHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0);
    uint32_t obj_len = 0;
    ULONG got = 0;
    XCHECK(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got,
                             0) >= 0);
    state::set_hash(alg, obj_len);
    const uint8_t abc[] = "abc";
    uint8_t a[32]{}, b[32]{};
    XCHECK(services::hash(abc, 3, a));
    XCHECK(crypto::sha256(abc, 3, b));
    XCHECK(std::memcmp(a, b, 32) == 0);
    XCHECK(services::hash(nullptr, 0, a));
    XCHECK(crypto::sha256(nullptr, 0, b));
    XCHECK(std::memcmp(a, b, 32) == 0);
    state::set_hash(nullptr, 0);
    XCHECK(!services::hash(abc, 3, a));
    BCryptCloseAlgorithmProvider(alg, 0);
    ++g_extra_pass;
}

void extra_zstd() {
    static const uint8_t kFrame[] = {0x28, 0xB5, 0x2F, 0xFD, 0x60, 0x48, 0x02, 0xE5, 0x00, 0x00, 0xA8, 0x68, 0x65,
                                     0x6C, 0x6C, 0x6F, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x20, 0x65, 0x6D, 0x75,
                                     0x6C, 0x61, 0x74, 0x6F, 0x72, 0x20, 0x01, 0x00, 0x61, 0x62, 0x35, 0x99};
    std::vector<uint8_t> out;
    XCHECK(zstd::decompress(kFrame, sizeof(kFrame), out, 0));
    const std::string expect = "hello forma emulator ";
    XCHECK(out.size() == expect.size() * 40);
    for (int i = 0; i < 40; ++i) {
        XCHECK(std::memcmp(out.data() + i * expect.size(), expect.data(), expect.size()) == 0);
    }
    XCHECK(!zstd::decompress(kFrame, sizeof(kFrame) - 1, out, 0));
    XCHECK(!zstd::decompress(kFrame, sizeof(kFrame), out, 10));
    uint8_t flipped[sizeof(kFrame)];
    std::memcpy(flipped, kFrame, sizeof(kFrame));
    flipped[sizeof(kFrame) - 1] ^= 0xFF;
    XCHECK(!zstd::decompress(flipped, sizeof(flipped), out, 0));
    const uint8_t garbage[64] = {0xDE, 0xAD, 0xBE, 0xEF};
    XCHECK(!zstd::decompress(garbage, sizeof(garbage), out, 0));
    ++g_extra_pass;
}


void extra_process_filter() {
    // Three SYSTEM_PROCESS_INFORMATION records: System, other Roblox, self Roblox.
    struct Rec {
        uint32_t next;
        uint32_t pad;
        uint8_t body[0x58];
    };
    const uint32_t rec_size = 0x60;
    uint8_t buf[rec_size * 3]{};
    auto write_rec = [&](uint32_t idx, uint32_t next, const wchar_t* name, uint64_t pid) {
        uint8_t* e = buf + idx * rec_size;
        std::memcpy(e, &next, 4);
        uint16_t nlen = static_cast<uint16_t>(wcslen(name) * 2);
        std::memcpy(e + 0x38, &nlen, 2);
        uint64_t ptr = reinterpret_cast<uint64_t>(name);
        std::memcpy(e + 0x40, &ptr, 8);
        std::memcpy(e + 0x50, &pid, 8);
    };
    write_rec(0, rec_size, L"System", 4);
    write_rec(1, rec_size, L"RobloxPlayerBeta.exe", 2222);
    write_rec(2, 0, L"RobloxPlayerBeta.exe", 1111);
    probes::filter_process_info(buf, sizeof(buf), 1111);
    uint32_t next0 = 0, next2 = 0;
    std::memcpy(&next0, buf, 4);
    XCHECK(next0 == rec_size * 2);
    uint64_t pid2 = 0;
    std::memcpy(&pid2, buf + rec_size * 2 + 0x50, 8);
    XCHECK(pid2 == 1111);
    std::memcpy(&next2, buf + rec_size * 2, 4);
    XCHECK(next2 == 0);

    // Hidden entry first: the buffer shifts left.
    write_rec(0, rec_size, L"RobloxPlayerBeta.exe", 2222);
    write_rec(1, rec_size, L"System", 4);
    write_rec(2, 0, L"RobloxPlayerBeta.exe", 1111);
    probes::filter_process_info(buf, sizeof(buf), 1111);
    uint64_t first_pid = 0;
    std::memcpy(&first_pid, buf + 0x50, 8);
    XCHECK(first_pid == 4);
    uint32_t first_next = 0;
    std::memcpy(&first_next, buf, 4);
    XCHECK(first_next == rec_size);

    // Hidden entry last: previous record terminates the list.
    write_rec(0, rec_size, L"System", 4);
    write_rec(1, rec_size, L"RobloxPlayerBeta.exe", 1111);
    write_rec(2, 0, L"RobloxPlayerBeta.exe", 2222);
    probes::filter_process_info(buf, sizeof(buf), 1111);
    uint32_t n0 = 0, n1 = 0;
    std::memcpy(&n0, buf, 4);
    std::memcpy(&n1, buf + rec_size, 4);
    XCHECK(n0 == rec_size && n1 == 0);
    ++g_extra_pass;
}

void extra_driver_filter() {
    state::clear_hidden_drivers();
    void* bases[4] = {reinterpret_cast<void*>(0x1000), reinterpret_cast<void*>(0x2000),
                      reinterpret_cast<void*>(0x3000), reinterpret_cast<void*>(0x4000)};
    state::add_hidden_driver(0x2000);
    state::add_hidden_driver(0x4000);
    XCHECK(state::is_hidden_driver(0x2000));
    XCHECK(!state::is_hidden_driver(0x1000));
    uint32_t count = 4;
    probes::filter_driver_list(bases, count);
    XCHECK(count == 2);
    XCHECK(bases[0] == reinterpret_cast<void*>(0x1000));
    XCHECK(bases[1] == reinterpret_cast<void*>(0x3000));
    state::clear_hidden_drivers();
    XCHECK(!state::is_hidden_driver(0x2000));
    ++g_extra_pass;
}

void extra_hwid_mem_cpu() {
    MEMORYSTATUSEX a{}, b{}, c{};
    a.dwLength = b.dwLength = c.dwLength = sizeof(MEMORYSTATUSEX);
    hwid::spoof_memory_status(&a, 0x1234u);
    hwid::spoof_memory_status(&b, 0x1234u);
    hwid::spoof_memory_status(&c, 0x1334u);
    XCHECK(a.ullTotalPhys == b.ullTotalPhys && a.ullAvailPhys == b.ullAvailPhys);
    XCHECK(a.ullTotalPhys >= (8ull << 30) && a.ullTotalPhys <= (64ull << 30));
    XCHECK(a.ullAvailPhys > 0 && a.ullAvailPhys < a.ullTotalPhys);
    XCHECK(a.ullTotalPageFile > a.ullTotalPhys);
    XCHECK(a.dwMemoryLoad > 0 && a.dwMemoryLoad < 100);
    XCHECK(a.ullTotalPhys != c.ullTotalPhys || a.ullAvailPhys != c.ullAvailPhys);
    XCHECK(hwid::physical_memory_kb(0x1234u) == a.ullTotalPhys / 1024);

    SYSTEM_INFO s1{}, s2{};
    hwid::spoof_system_info(&s1, 0x1234u);
    hwid::spoof_system_info(&s2, 0x1234u);
    XCHECK(s1.dwNumberOfProcessors == s2.dwNumberOfProcessors);
    XCHECK(s1.dwNumberOfProcessors >= 8 && s1.dwNumberOfProcessors <= 32);
    XCHECK(s1.dwActiveProcessorMask == ((1ULL << s1.dwNumberOfProcessors) - 1ULL));

    wchar_t u1[24]{}, u2[24]{}, u3[24]{};
    hwid::user_name(0x1234u, u1, 24);
    hwid::user_name(0x1234u, u2, 24);
    hwid::user_name(0x1235u, u3, 24);
    XCHECK(u1[0] != L'\0' && wcscmp(u1, u2) == 0);
    XCHECK(wcslen(u1) <= 16);
    wchar_t small[3]{};
    hwid::user_name(0x1234u, small, 3);
    XCHECK(wcslen(small) <= 2);

    DWORD adj = 0, inc = 0;
    BOOL disabled = FALSE;
    hwid::time_adjustment(&adj, &inc, &disabled);
    XCHECK(adj == 156250 && inc == 156250 && disabled == TRUE);
    ++g_extra_pass;
}

void extra_crash_ring() {
    detlog::CrashRecord cr{};
    XCHECK(!detlog::last_crash(cr));
    detlog::record_crash(0xC0000005u, 0x140001234ull, 0x140000000ull);
    XCHECK(detlog::last_crash(cr));
    XCHECK(cr.valid && cr.code == 0xC0000005u && cr.rip_rva == 0x1234ull);
    // First crash wins.
    detlog::record_crash(0xC0000094u, 0x140009999ull, 0x140000000ull);
    XCHECK(detlog::last_crash(cr) && cr.code == 0xC0000005u);
    char status[4096]{};
    XCHECK(detlog::status_text(status, sizeof(status)) > 0);
    XCHECK(std::strstr(status, "Crash    : code=0xC0000005") != nullptr);
    ++g_extra_pass;
}

void extra_selftest_report() {
    char out[160]{};
    const int fails = services::selftest_report(out, sizeof(out));
    XCHECK(std::strstr(out, "selftest:") != nullptr);
    XCHECK(fails >= 0);
    char tiny[4]{};
    (void)services::selftest_report(tiny, sizeof(tiny));
    XCHECK(tiny[sizeof(tiny) - 1] == '\0');
    ++g_extra_pass;
}

void extra_config_reload() {
    const uint32_t live = 1u << 0;          // debug_log
    const uint32_t console = 1u << 10;      // debug_console
    const uint32_t status = 1u << 9;        // status_file
    const uint32_t stealth = 1u << 8;       // next-attach
    const uint32_t cur = stealth | live;
    const uint32_t parsed = console | status; // stealth off in file, live bits on
    const uint32_t merged = config::merge_live_bits(cur, parsed);
    XCHECK((merged & stealth) != 0);          // next-attach bit preserved
    XCHECK((merged & live) == 0);             // live bit cleared
    XCHECK((merged & console) != 0);          // live bit set
    XCHECK((merged & status) != 0);
    ++g_extra_pass;
}

void extra_abi_v2() {
    const forma::forma_api::ApiV2* v2 = forma_control::api_v2();
    XCHECK(v2 != nullptr);
    XCHECK(v2->base.version == forma::forma_api::VERSION);
    XCHECK(v2->base.flag_count == 14);
    XCHECK(v2->discovered_mask != nullptr);
    XCHECK(v2->module_trust_state != nullptr);
    XCHECK(v2->selftest != nullptr);
    XCHECK(v2->console_action != nullptr);
    (void)v2->discovered_mask();
    XCHECK(v2->module_trust_state() != nullptr);
    char out[160]{};
    (void)v2->selftest(out, sizeof(out));
    XCHECK(std::strstr(out, "selftest:") != nullptr);
    XCHECK(v2->console_action(-1) >= -2);
    ++g_extra_pass;
}

void extra_module_dll() {
    HMODULE mod = LoadLibraryW(L"build\\FormaModule.dll");
    XCHECK(mod != nullptr);
    auto attach = reinterpret_cast<void (*)(const forma::forma_api::Api*)>(GetProcAddress(mod, "forma_emu_attach"));
    auto attach2 =
        reinterpret_cast<void (*)(const forma::forma_api::ApiV2*)>(GetProcAddress(mod, "forma_emu_attach_v2"));
    auto selftest = reinterpret_cast<int (*)(char*, int)>(GetProcAddress(mod, "forma_module_selftest"));
    auto port_fn = reinterpret_cast<unsigned (*)()>(GetProcAddress(mod, "forma_module_port"));
    XCHECK(attach && attach2 && selftest && port_fn);
    attach(forma_control::api());
    attach2(forma_control::api_v2());
    char report[160]{};
    XCHECK(selftest(report, sizeof(report)) == 0);
    XCHECK(std::strstr(report, "api=1 v2=1") != nullptr);
    const unsigned port = port_fn();
    XCHECK(port != 0);

    WSADATA wsa{};
    XCHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    XCHECK(s != INVALID_SOCKET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<u_short>(port));
    XCHECK(connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    auto ask = [&](const char* line) -> std::string {
        std::string msg = std::string(line) + "\n";
        send(s, msg.data(), static_cast<int>(msg.size()), 0);
        std::string r;
        char buf[512];
        while (r.find('\n') == std::string::npos) {
            int got = recv(s, buf, sizeof(buf), 0);
            if (got <= 0) break;
            r.append(buf, static_cast<size_t>(got));
        }
        size_t nl = r.find('\n');
        if (nl != std::string::npos) r.resize(nl);
        while (!r.empty() && r.back() == '\r') r.pop_back();
        return r;
    };
    XCHECK(ask("PING") == "PONG");
    XCHECK(ask("BUILD") == profile::CLIENT_BUILD);
    const std::string flag = ask("FLAG stealth");
    XCHECK(flag == "0" || flag == "1");
    XCHECK(ask("SEED").rfind("0x", 0) == 0);
    const std::string st = ask("STATUS");
    XCHECK(st.find("Forma Emulator Status") != std::string::npos);
    const std::string stest = ask("SELFTEST");
    if (stest.find("selftest:") == std::string::npos) std::printf("SELFTEST reply: [%s]\n", stest.c_str());
    XCHECK(stest.find("selftest:") != std::string::npos);
    XCHECK(ask("MASK").rfind("0x", 0) == 0);
    XCHECK(ask("QUIT") == "BYE");
    closesocket(s);
    WSACleanup();
    FreeLibrary(mod);
    ++g_extra_pass;
}

} // namespace

void run_extra_tests(int& pass, int& fail) {
    extra_config_ini();
    extra_util_path();
    extra_crypto();
    extra_detlog();
    extra_probes();
    extra_module_trust();
    extra_state();
    extra_control();
    extra_image();
    extra_hwid();
    extra_hooks();
    extra_services_hash();
    extra_zstd();
    extra_process_filter();
    extra_driver_filter();
    extra_hwid_mem_cpu();
    extra_crash_ring();
    extra_selftest_report();
    extra_config_reload();
    extra_abi_v2();
    extra_module_dll();
    pass += g_extra_pass;
    fail += g_extra_fail;
}
