# Forma Emulator — Control ABI

Header: `include/forma_api.hpp` (namespace `forma::forma_api`).
Both sides are compiled apart; the struct layout and export names are stable.

## Exports

| Export | Direction | Signature |
| --- | --- | --- |
| `forma_emu_attach` | emulator → module | `void (*)(const Api*)` |
| `forma_emu_attach_v2` | emulator → module | `void (*)(const ApiV2*)` |
| `forma_selftest` | emulator DLL export | `int forma_selftest(char* out, uint32_t cap)` |
| `run` | emulator DLL export | client bootstrap compatibility |

The emulator calls `forma_emu_attach` first, then `forma_emu_attach_v2` when the module exports it. A v1-only module (such as the previous `Module.dll`) ignores v2 and keeps working.

## v1 — `Api`

```cpp
struct Api {
    uint32_t version;          // 1
    uint32_t flag_count;
    const FlagInfo* flags;

    int (*flag_get)(const char* name);        // 1/0, FLAG_UNKNOWN
    int (*flag_set)(const char* name, int);   // FlagResult
    uint32_t (*seed)(void);
    int (*seed_set)(const char* profile);     // -1 on empty/overlong
    int (*console)(int open);                 // 1 show, 0 hide, -1 query
    int (*status)(char* out, uint32_t cap);   // bytes written, -1 on overflow
    const char* build;
    const char* (*module_status)(void);
};
```

`FlagResult`: `FLAG_LIVE = 1`, `FLAG_NEXT_ATTACH = 0`, `FLAG_UNKNOWN = -1`, `FLAG_REJECTED = -2`.
`Effect`: `Live = 0`, `NextAttach = 1`.

## v2 — `ApiV2`

`ApiV2` keeps `Api` as its prefix and appends:

```cpp
struct ApiV2 {
    Api base;
    uint32_t (*discovered_mask)(void);          // resolver::src::* bits
    const char* (*module_trust_state)(void);
    int (*selftest)(char* out, uint32_t cap);   // fails count, text in out
    int (*console_action)(int action);
};
```

`VERSION = 1`, `VERSION_V2 = 2`, `ATTACH_EXPORT = "forma_emu_attach"`, `ATTACH_EXPORT_V2 = "forma_emu_attach_v2"`.

## Module line protocol

Served on `127.0.0.1:<port>` from the instance JSON (`%LOCALAPPDATA%\Forma\instances\pid_<pid>_<token>.json`). One request per line, one response per line.

| Request | Response |
| --- | --- |
| `PING` | `PONG` |
| `VERSION` | `forma-module 1.0` |
| `BUILD` | emulator build string |
| `STATUS` | flattened status snapshot (`|` for newlines) |
| `MODULE` | module status string |
| `SEED` | `0x%08X` |
| `SEED <profile>` | `seed_set` result |
| `FLAG <name>` | `flag_get` result |
| `FLAG <name> <value>` | `flag_set` result |
| `CONSOLE <0\|1\|2>` | `console` result |
| `SELFTEST` | `<text> (fails=N)` or `no v2 api` |
| `MASK` | `0x%08X` discovered mask |
| `QUIT` | `BYE` |
