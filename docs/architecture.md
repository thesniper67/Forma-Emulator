# Forma Emulator — Architecture

Target client: `0.751.0.7511602` (`version-c1f9d027352b4852`).
Artifacts: `build/RobloxPlayerBeta.dll` (emulator) and `build/FormaModule.dll` (native module host).

## Load path

```
RobloxPlayerBeta.exe
  └─ loads RobloxPlayerBeta.dll (Forma Emulator)
       ├─ DllMain → init::bootstrap (worker thread)
       │    ├─ config::load            forma.ini → HKCU\Software\FormaEmu → FORMA_* env
       │    ├─ detlog::init            in-memory ring + optional file sink
       │    ├─ image::validate         PE headers vs include/profile.hpp
       │    ├─ zstd::decompress        assets/payload.zst (RCDATA 101)
       │    ├─ image::restore          .text + unwind sections from payload
       │    ├─ resolver::discover      adaptive offsetless scan of live .text
       │    ├─ hooks::install          startup, TLS, scheduler, Luau guard
       │    ├─ hwid::apply             coherent hardware / GPU / monitor / time / user
       │    ├─ probes::install         process, driver, memory, module, filesystem filters
       │    ├─ services::start         status snapshot, console, selftest, violation fixer
       │    └─ module loader           LoadLibraryW(FormaModule.dll) → forma_emu_attach(_v2)
       └─ exports: run, forma_selftest
```

## Source map

| Area | Files |
| --- | --- |
| Entry / lifecycle | `src/dllmain.cpp`, `src/init.cpp` |
| Config | `src/config.cpp`, `include/config.hpp`, `forma.ini` |
| Image + payload | `src/image.cpp`, `src/zstd.cpp`, `src/profile.cpp`, `include/profile.hpp` |
| Adaptive resolver | `src/resolver.cpp`, `include/resolver.hpp` |
| Hooks | `src/hooks.cpp`, `src/probe_asm.asm` |
| Stealth probes | `src/probes.cpp`, `include/probes.hpp`, `src/state.cpp` |
| HWID / identity | `src/hwid.cpp`, `include/hwid.hpp` |
| Diagnostics | `src/detlog.cpp`, `include/detlog.hpp` |
| Services | `src/services.cpp`, `include/services.hpp` |
| Control ABI | `include/forma_api.hpp`, `src/forma_control.cpp` |
| Violation monitor | `src/violation.cpp`, `include/violation.hpp` |
| Module host | `module/forma_module.cpp` |
| Tests | `tests/test_main.cpp`, `tests/test_extra.cpp`, `tests/test_fuzz.cpp` |

## Stealth layers

- **Process**: `NtQuerySystemInformation(SystemProcessInformation)` filtered through `probes::filter_process_info`; hidden PIDs are removed from the linked list and `NumberOfProcesses` is decremented.
- **Driver**: `EnumDeviceDrivers` / `GetDeviceDriverBaseNameW/A` / `GetDeviceDriverFileNameW/A` wrappers drop entries in `state::hidden_drivers`.
- **Module / memory / filesystem**: hidden regions and hidden module names from `state::register_image`; `NtQueryVirtualMemory` and directory queries are filtered through the original trampolines.
- **Threads**: helper threads hidden from `NtQuerySystemInformation(SystemThreadInformation)`.
- **Registry**: `HKCU\Software\FormaEmu` read through the stealth path; `FORMA_*` env vars scrubbed after load.
- **HWID coherence**: `hwid::spoof_memory_status`, `physical_memory_kb`, `spoof_system_info`, `user_name`, `time_adjustment` keep RAM, CPU, user name and clock surfaces consistent with the spoofed seed.

## Diagnostics and self-test

- `detlog` keeps a memory-only crash ring (`record_crash`, `last_crash`); the status snapshot prints a `Crash    :` line when a record exists.
- `services::selftest_report` runs the hardened self-test (VirtualQuery bounds-checked) and is exported as `forma_selftest` from the emulator DLL.
- `config::reload_live` re-reads `forma.ini` every 2 s from the violation fixer thread and merges live bits via `merge_live_bits`.
- Console `T` key triggers the self-test report.

## Module host (`FormaModule.dll`)

`module/forma_module.cpp` builds a small native module that:

1. Receives the ABI through `forma_emu_attach` (v1) and `forma_emu_attach_v2` (v2).
2. Writes an instance file to `%LOCALAPPDATA%\Forma\instances\pid_<pid>_<token>.json` with `id`, `pid`, `port`, `token`, `version`, `build`.
3. Serves a line protocol on `127.0.0.1:<ephemeral>`: `PING`, `VERSION`, `BUILD`, `STATUS`, `MODULE`, `SEED`, `SEED <profile>`, `FLAG <name> [value]`, `CONSOLE <0|1|2>`, `SELFTEST`, `MASK`, `QUIT`.

It is a native control surface, not a Luau runtime. The Luau runtime lives in the separate Forma-Module repository.

## Testing

- `build/forma_tests.exe` — 38 unit/edge tests (config, crypto, zstd, resolver, probes, hwid, crash ring, selftest, hot-reload, ABI v2, module DLL load + TCP round-trip).
- `build/forma_fuzz.exe` — 4000 iterations per parser, 0 failures.
- `tools/validate.py` — 12 checks (profile, payload, exports, manifest, FormaModule.dll).
- `tools/release_smoke.py` — 10 checks (manifest hashes, DLL shape, module exports, ini sections).
