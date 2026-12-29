#include "forma_control.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "profile.hpp"
#include "resolver.hpp"
#include "services.hpp"
#include "state.hpp"
#include "win.hpp"

#include <cstring>

namespace forma_control {

namespace {

// The console flag is the only one whose bit has a side effect that has to follow
// the value immediately; every other live flag is read where it is used.
constexpr const char* K_CONSOLE_FLAG = "debug_console";

const forma::forma_api::FlagInfo* find_flag(const char* name) {
    const forma::forma_api::FlagInfo* table = config::flag_table();
    const size_t count = config::flag_count();
    for (size_t i = 0; i < count; ++i) {
        if (table[i].name && std::strcmp(table[i].name, name) == 0) return &table[i];
    }
    return nullptr;
}

int api_flag_get(const char* name) {
    if (!name) return forma::forma_api::FLAG_UNKNOWN;
    const forma::forma_api::FlagInfo* flag = find_flag(name);
    if (!flag) return forma::forma_api::FLAG_UNKNOWN;
    return config::flag_get(flag->mask) ? 1 : 0;
}

int api_flag_set(const char* name, int value) {
    if (!name) return forma::forma_api::FLAG_UNKNOWN;
    const forma::forma_api::FlagInfo* flag = find_flag(name);
    if (!flag) return forma::forma_api::FLAG_UNKNOWN;

    const bool on = value != 0;
    config::flag_assign(flag->mask, on);
    if (std::strcmp(flag->name, K_CONSOLE_FLAG) == 0) {
        detlog::console_request(on ? 1 : 0);
    }
    return flag->effect == forma::forma_api::Effect::NextAttach ? forma::forma_api::FLAG_NEXT_ATTACH
                                                             : forma::forma_api::FLAG_LIVE;
}

uint32_t api_seed() {
    return state::seed();
}

int api_seed_set(const char* profile) {
    return config::seed_set(profile);
}

int api_console(int open) {
    return detlog::console_request(open);
}

int api_status(char* out, uint32_t cap) {
    if (!out) return -1;
    return detlog::status_text(out, static_cast<size_t>(cap));
}

const char* api_module_status() {
    return detlog::module_status();
}

forma::forma_api::Api build_api() {
    forma::forma_api::Api table{};
    table.version = forma::forma_api::VERSION;
    table.flag_count = static_cast<uint32_t>(config::flag_count());
    table.flags = config::flag_table();
    table.flag_get = api_flag_get;
    table.flag_set = api_flag_set;
    table.seed = api_seed;
    table.seed_set = api_seed_set;
    table.console = api_console;
    table.status = api_status;
    table.build = profile::CLIENT_BUILD;
    table.module_status = api_module_status;
    return table;
}

uint32_t api_discovered_mask() {
    return resolver::layout().discovered_mask;
}

const char* api_module_trust_state() {
    return detlog::module_status();
}

int api_selftest(char* out, uint32_t cap) {
    return services::selftest_report(out, cap);
}

int api_console_action(int action) {
    return detlog::console_request(action);
}

int api_hide_thread(uint32_t tid) {
    if (!tid || !config::stealth()) return 0;
    state::add_hidden_tid(tid);
    return state::is_hidden_tid(tid) ? 1 : 0;
}

forma::forma_api::ApiV2 build_api_v2() {
    forma::forma_api::ApiV2 table{};
    table.base = build_api();
    table.discovered_mask = api_discovered_mask;
    table.module_trust_state = api_module_trust_state;
    table.selftest = api_selftest;
    table.console_action = api_console_action;
    table.hide_thread = api_hide_thread;
    return table;
}

} // namespace

const forma::forma_api::Api* api() {
    static const forma::forma_api::Api kApi = build_api();
    return &kApi;
}

const forma::forma_api::ApiV2* api_v2() {
    static const forma::forma_api::ApiV2 kApiV2 = build_api_v2();
    return &kApiV2;
}

bool attach(void* module) {
    if (!module) return false;
    HMODULE handle = static_cast<HMODULE>(module);
    bool attached = false;
    auto fn = reinterpret_cast<forma::forma_api::AttachFn>(GetProcAddress(handle, forma::forma_api::ATTACH_EXPORT));
    if (fn) {
        fn(api());
        attached = true;
    }
    auto fn2 =
        reinterpret_cast<forma::forma_api::AttachV2Fn>(GetProcAddress(handle, forma::forma_api::ATTACH_EXPORT_V2));
    if (fn2) {
        fn2(api_v2());
        attached = true;
    }
    return attached;
}

} // namespace forma_control
