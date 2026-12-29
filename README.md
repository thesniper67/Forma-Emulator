# Forma Emulator

Drop-in `RobloxPlayerBeta.dll` bootstrap, stealth layer and module loader for the Forma executor.

**Target client:** `0.751.0.7511602` (`version-c1f9d027352b4852`)  
**Output:** `build/RobloxPlayerBeta.dll`  
**Repository:** Forma-Emulator

## Table of Contents

- [Related Repositories](#related-repositories)
- [Overview](#overview)
- [Feature Highlights](#feature-highlights)
- [Runtime Architecture](#runtime-architecture)
- [Requirements](#requirements)
- [Build and Retarget](#build-and-retarget)
- [Configuration Reference](#configuration-reference)
- [Stealth and Anti-Detection](#stealth-and-anti-detection)
- [Fingerprint and HWID Coherence](#fingerprint-and-hwid-coherence)
- [GPU, Monitor and Display Coherence](#gpu-monitor-and-display-coherence)
- [Timing and Introspection](#timing-and-introspection)
- [Luau Guard Watchdog and Violation Monitor](#luau-guard-watchdog-and-violation-monitor)
- [Emulator ABI](#emulator-abi)
- [Diagnostics and Data Locations](#diagnostics-and-data-locations)
- [Testing and Validation](#testing-and-validation)
- [Repository Layout](#repository-layout)
- [Troubleshooting](#troubleshooting)
- [Forma Build Notes](#forma-build-notes)
- [Contributors and Credits](#contributors-and-credits)

## Related Repositories

| Repository | Role |
| --- | --- |
| **Forma-Emulator** | This repository: `RobloxPlayerBeta.dll` bootstrapper, stealth layer, payload restore and module loader. |
| **Forma-Module** | The native Luau runtime module (`forma-module/` → `Module.dll`, v1.6.1): scripting API, overlay UI, MCP server and diagnostics. |
| **FormaModule.dll** | Native module host built from `module/forma_module.cpp`: ABI v1/v2 control surface, instance JSON and line protocol. |

## Overview

**Forma Emulator** is a replacement `RobloxPlayerBeta.dll` for the Forma executor. It loads inside the Roblox Windows client process, validates the client image, restores the runtime payload embedded in the DLL, installs the runtime hooks and loads the Forma module.

The emulator is responsible for:

- Validating the Roblox client image against the active profile.
- Restoring the runtime sections from the embedded `assets/payload.zst` (`RCDATA 101`).
- Applying the startup patches, TLS hooks, scheduler hooks and compatibility shims.
- Providing coherent hardware, GPU, monitor, timing and session identity surfaces.
- Hiding the emulator, module and helper threads from common introspection paths.
- Loading `FormaModule.dll` (and optional extra modules) and handing over the emulator ABI through `forma_emu_attach`.
- Isolating multiple Roblox client instances.
- Monitoring Luau guard flags and reporting violations.
- Providing an optional debug console, status snapshot and diagnostic logs.

The emulator exports `run` and loads the module as a hidden image. The module never resolves the emulator through the normal loader; the emulator passes a pointer to its `forma::forma_api::Api` table directly through the `forma_emu_attach` export.

## Feature Highlights

### Client Bootstrap and Image Validation

- Validates the host client PE headers, image size, original entry point, timestamp and `.text` section shape against `include/profile.hpp`; `.text` head drift is logged instead of rejected.
- Decompresses the embedded `assets/payload.zst` payload (`RCDATA 101`) with the bundled zstd decoder without a fixed output size.
- Restores the client `.text` and unwind sections from the payload boundary derived from the live PE unwind metadata.
- Applies the startup, TLS and entry-point patches required by the target build.
- Applies the Luau guard watchdog and optional violation monitor hooks.
- Exports `run` for compatibility with the client bootstrap path.

### Adaptive Offsetless Resolver

- Resolves image, payload, runtime and structure offsets at load time through `include/resolver.hpp` / `src/resolver.cpp`; static profile constants remain verified fallbacks.
- Derives the payload split from the mapped PE headers and unwind section, then scans `.text` for unique PNG, Lua, identity, TLS, watermark and mux patterns and resolves their RIP-relative targets.
- Decodes the service rule table (fault, return RVA, RCX match, expected RAX and service kind) directly from `.text`.
- Locates `Heartbeat` and `TaskScheduler::Job: ` strings by cross-reference to the live TaskScheduler pointer.
- Discovers the scheduler job vector, heartbeat job name/context offsets, decrypt-validated lua_State slots, `state_mode`, heartbeat timer/sequence fields and `.data` SSID GUID strings from live memory.
- Publishes resolved layouts as atomic snapshots and retries structure/SSID discovery lazily from the violation watchdog.
- Records recovered fields in `Layout::discovered_mask` (`resolver::src::*`) so profile fallbacks stay distinguishable from live-image discoveries; import discovery rejects bootstrap/small tables and falls back to the profile manifest when packed imports are absent.

### Module Loading and Trust

- Resolves module paths from `forma.ini` `module_dll` and from sibling `modules/*.dll` files.
- Supports a comma/semicolon-separated module list, absolute paths and paths relative to the DLL directory.
- Waits for the configured module files, loads them with `LoadLibraryW` and watches module trust boundaries. Liveness checks probe committed memory through the original `NtQueryVirtualMemory` trampoline so the hidden module's masked mapping is not mistaken for `MEM_FREE`.
- Calls `forma_emu_attach` with the emulator ABI table (`include/forma_api.hpp`).
- Hides loaded modules and helper threads from PEB, loader, process/module enumeration, memory queries and filesystem queries.
- Supports module status reporting through the emulator API and optional diagnostics.

### Configuration and Diagnostics

- Reads `forma.ini` next to `RobloxPlayerBeta.dll`.
- Precedence: compiled defaults `<` `HKCU\Software\FormaEmu` `<` `forma.ini` `<` `FORMA_*` environment variables.
- Defaults to a zero-trace diagnostic mode: stealth keeps diagnostics in memory only.
- Optional `forma_status.txt`, `boot.log`, `detlog.jsonl` and debug console.
- Clears `FORMA_*` variables from the process environment after configuration load.
- Prep-stage trace markers around TLS callbacks, image hooks and service installation are emitted when `debug_log` is enabled to localize startup failures.
- Exposes flags, profile seed controls, console toggle, status snapshot and module status through the emulator ABI.
- Hot-reloads `forma.ini` every 2 seconds from the violation fixer thread and merges live bits without restarting the client.
- Keeps a memory-only crash ring (`detlog::record_crash` / `last_crash`) surfaced as a `Crash` line in the status snapshot.
- Exports `forma_selftest` from the emulator DLL and runs the hardened, bounds-checked self-test from the console (`T`) or the module line protocol.

### Stealth and Anti-Detection

- PE header and PEB hiding.
- Foreign debug-register scrub (`DR1-DR3`, `DR6`) while preserving the stock `DR0`/`DR7` watchpoint.
- Hidden module, helper thread, stack and section metadata.
- Wrapped `Nt*` exports with inline ntdll stubs and trampolines, including compact 5-byte `E9 rel32` jumps to image-owned `.text` cave relays when slack is reachable (16-byte absolute fallback).
- Canonical direct-syscall stub discovery and redirection through image-owned or hidden relay pages, plus a throttled raw-syscall surveillance pass over newly appearing executable regions.
- Native unwind/stack hooks, path-by-handle leak fixes, and a continuous module watcher with executable-span hashing and WX detection.
- Native introspection and handle/memory guards.
- Registry, filesystem, directory-query and window stealth.
- Multi-instance process/window hiding and singleton isolation.
- Process-list filtering (`NtQuerySystemInformation(SystemProcessInformation)`) that removes hidden PIDs and decrements `NumberOfProcesses`.
- Driver-list filtering (`EnumDeviceDrivers`, `GetDeviceDriverBaseNameW/A`, `GetDeviceDriverFileNameW/A`) backed by `state::add_hidden_driver` / `is_hidden_driver`.
- Coherent HWID, GPU, monitor, timing and session identity profiles, including RAM (`GlobalMemoryStatusEx`, `GetPhysicallyInstalledSystemMemory`), CPU (`GetSystemInfo`, `GetNativeSystemInfo`), user name (`GetUserNameW/A`, `GetUserNameExW/A`) and clock (`GetSystemTimeAdjustment`, `NtQuerySystemTime`) coherence.

### Luau Guard Watchdog and Violation Monitor

- Patches live `ScriptContext` guard bits and repairs `state_mode`.
- Polls at 50 Hz while a context is live (with a place-change grace window) and 4 Hz while idle.
- Preserves non-guard flag bits.
- Optional violation monitor mirroring TrulyyGold's Violation Reader, including the colorized `Forma // Runtime Monitor` console dashboard.

## Runtime Architecture

```
RobloxPlayerBeta.exe
        │
        │  loads replacement DLL
        ▼
RobloxPlayerBeta.dll (Forma Emulator) ──────────────────────────────┐
  ├─ DllMain / image guard / config / init                         │
  ├─ Payload decode + .text/unwind restore                         │
  ├─ TLS, scheduler, entry and anti-detection hooks                │
  ├─ HWID / GPU / monitor / timing coherence                       │
  ├─ Luau guard watchdog + violation monitor                       │
  ├─ Module loader (LODR thread, hidden modules/threads)           │
  │       │                                                        │
  │       │  LoadLibraryW + forma_emu_attach(Api*)                  │
  │       │              + forma_emu_attach_v2(ApiV2*)               │
  │       ▼                                                        │
  │   FormaModule.dll (native module host)                         │
  │      ├─ ABI v1/v2 control surface                              │
  │      ├─ Instance JSON (%LOCALAPPDATA%\Forma\instances)         │
  │      ├─ Line protocol on 127.0.0.1:<ephemeral>                 │
  │      └─ PING/STATUS/SELFTEST/FLAG/SEED/CONSOLE/MASK            │
  └────────────────────────────────────────────────────────────────┘
```

Key stages:

1. `RobloxPlayerBeta.exe` starts and loads this DLL in place of the stock `RobloxPlayerBeta.dll`.
2. `DllMain` stores the module instance, initializes configuration and validates the host image guard.
3. The embedded zstd payload is decoded, verified and used to restore the client runtime sections.
4. Runtime hooks, TLS callbacks, guard watchdog and anti-detection layers are installed.
5. The LODR thread loads the configured module DLLs, hides them, and calls the module's `forma_emu_attach` export, then `forma_emu_attach_v2` when present.
6. The module host registers an instance file and serves its line protocol; a full Luau runtime module (Forma-Module) plugs into the same ABI.

## Requirements

- **OS:** Windows 10 / 11 (x64)
- **Compiler / Build Tools:** Visual Studio with C++ desktop tools (`cl`, `ml64`, `rc`, `link`, `nmake`)
- **PowerShell:** Windows PowerShell 5.1 or PowerShell 7 for build/retarget scripts
- **Python:** Python 3
- **Python package:** `zstandard` for `retarget.ps1` and tools (`pip install zstandard`)
- **Payload:** `assets/payload.zst` must match `include/profile.hpp`
- **Profile:** `include/profile.hpp` is generated by `tools/gen_profile_cpp.py`; do not hand-edit it
- **Runtime module:** `FormaModule.dll` built from the Forma Module repository

The MSVC build uses C++20 (`/std:c++20`), `/O2`, `/MT`, `/W4` and links `kernel32.lib`, `user32.lib`, `advapi32.lib`, `bcrypt.lib`, `iphlpapi.lib` and `ws2_32.lib`.

## Build and Retarget

### Build

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1          # build DLL
powershell -ExecutionPolicy Bypass -File build.ps1 -Test    # build + unit tests
powershell -ExecutionPolicy Bypass -File build.ps1 -Clean   # clean build/
```

`build.ps1` locates Visual Studio through `vswhere.exe`, loads `vcvars64.bat` and runs `nmake` from the repository Makefile.

### Output

- `build/RobloxPlayerBeta.dll`
- `build/forma_tests.exe` when `-Test` is used

The DLL embeds `assets/payload.zst` as `RCDATA 101` and exports `run`.

### Retargeting a Client Build

```powershell
powershell -ExecutionPolicy Bypass -File retarget.ps1 <decrypted exe|bin>
```

The retarget flow:

1. Extracts the target client profile from the supplied client executable or payload.
2. Downloads or uses the matching payload data.
3. Regenerates `include/profile.hpp`, `src/profile.cpp` and `res/version.rc`.
4. Compresses the payload into `assets/payload.zst`.
5. Rebuilds and validates the emulator.

### Manual nmake Targets

```
nmake all       Build RobloxPlayerBeta.dll
nmake test      Build and run forma_tests.exe
nmake clean     Remove build/
```

## Configuration Reference

`forma.ini` must be placed next to `RobloxPlayerBeta.dll` (inside the Roblox version folder). The repository copy is a template only.

Precedence, lowest to highest:

```
compiled defaults  <  HKCU\Software\FormaEmu  <  forma.ini  <  FORMA_* environment variables
```

### `[general]`

| Key | Default | Effect |
| --- | --- | --- |
| `status_file` | `false` | Writes human-readable status snapshots to `forma_status.txt` next to the DLL. Suppressed while `stealth = true`. |
| `debug_log` | `false` | Enables verbose `boot.log` and `detlog.jsonl` diagnostics (memory-only in stealth). |
| `debug_console` | `false` | Opens the live debug console and violation checker (`R` refresh, `S` save status, `Q` close). |
| `stealth` | `true` | Enables PE/PEB hiding, foreign debug-register scrub, module/thread/stack/section hiding and zero-trace diagnostics. |
| `iat_clean` | `true` | Keeps sensitive IAT slots (`VirtualQuery`, `GetThreadContext`, etc.) pointing to their original system DLLs. |
| `multi_instance` | `true` | Isolates `ROBLOX_singleton*` mutex/event objects and hides other client windows/processes. |
| `win_crash_dialog` | `false` | Lets Windows show its own crash dialog on a fault; `false` fails silently. |
| `tls_enable` | `true` | Enables TLS callback handling. |
| `violation_enable` | `true` | Enables the violation monitor. |
| `mux_write` | `false` | Enables mux/diagnostic write behavior. |

### `[hwid]`

| Key | Default | Effect |
| --- | --- | --- |
| `rand_hwid` | `true` | Spoofs hardware identifiers. |
| `rand_id` | `true` | Spoofs session identifiers. |
| `rotate_hwid` | `false` | Rotates the stored profile seed on each launch (ignored when `hwid_seed` is pinned). |
| `hwid_seed` | `auto` | `auto` reuses/stores the persistent `ProfileSeed`; a hex value pins the exact seed; any other valid profile name derives a deterministic seed from that name. |

### `[module]`

| Key | Default | Effect |
| --- | --- | --- |
| `load_module` | `true` | Loads secondary payload DLLs after initialization. |
| `module_dll` | `FormaModule.dll` | Relative to the DLL directory, absolute path, or a comma/semicolon-separated list. Sibling `modules/*.dll` files are also considered. |
| `module_sha256` | *(empty)* | Optional comma-separated SHA-256 pin list; when set, a module whose file hash is not listed is rejected. |

`FORMA_*` environment variables are read during configuration load and then removed from the process environment. `FORMA_MODULE_DLL` can override the module path for the current process. Registry values use the same names under `HKCU\Software\FormaEmu` (`DebugLog`, `Stealth`, `ModuleDll`, `ModuleSha256`, …).

## Stealth and Anti-Detection

### Zero-Trace Defaults

With `stealth = true`, diagnostics stay in memory:

- `forma_status.txt`, `boot.log`, `detlog.jsonl` and `%TEMP%\forma_boot.log` are suppressed.
- The detlog ring uses an anonymous mapping instead of a named `Local\FormaDetLog_*` section.
- The `Local\RobloxObserve` observer event is not probed.
- Every `FORMA_*` environment variable is wiped from the process environment after configuration load.

### PE / PEB / Section Hiding

- Validates and wipes PE headers, PEB module entries and loader metadata for hidden images.
- Module hiding does not rely on rewriting the loader's module list; loader and query wrappers hide the hidden images and threads.
- Preserves the stock `DR0`/`DR7` watchpoint and clears only foreign `DR1-DR3` and `DR6`, keeping reported and actual debug-register state coherent.
- Hides helper threads, stacks and section metadata from introspection. All helper threads (module watcher, LOD loader, service reporter, violation watchdog and console UI) register their TIDs as hidden; hidden region capacity is 32 and hidden TID capacity is 24.
- Hidden threads are matched by TID or by start address: a thread whose `ThreadQuerySetWin32StartAddress` lands in a hidden region is treated as hidden even when its TID was never registered. The module registers every thread it spawns through the v2 ABI `hide_thread(tid)`, covering CRT threads whose start address lives in `ucrtbase.dll`.
- Hidden module names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- While stealth is active, the unhandled-exception filter is not registered because its callback would point into the hidden module.

### Ntdll Inline Stubs and Direct-Syscall Stubs

- Wrapped `Nt*`/`Zw*` exports are patched in `ntdll.dll` itself. When `ntdll.dll` `.text` has sufficient committed, executable, zero-filled slack beyond `VirtualSize`, each export gets a 5-byte `E9 rel32` jump to a 14-byte `FF 25` relay thunk in that slack (preserving the rest of the prologue). Otherwise the install falls back to the 16-byte absolute jump. The original prologue plus jump-back is kept in this image's `MEM_IMAGE` `.tramp` pool. Trampolines are built before any ntdll export is patched and the pool ends RX, avoiding persistent private RWX allocations.
- Calls resolved through PEB/export walking, `LdrGetProcedureAddress`, or direct ntdll exports hit the same wrappers even when they bypass the host IAT and `GetProcAddress`.
- Canonical direct-syscall stubs (`mov r10, rcx; mov eax, SSN; syscall; ret`) found in the host executable's code sections are rewritten in place to tail-jump through an RX relay page into the wrapper matching the SSN. The relay prefers the image `.tramp` pool and falls back to a nearby hidden RX page.
- Raw-syscall surveillance baselines committed executable regions and, once per second from the violation watchdog, scans newly appearing executable pages for canonical stubs. Matching SSNs are redirected through the relay when reachable and recorded as `DetKind::RawSyscall`; unreachable or unwrapped stubs are counted as skipped.
- Page-protection changes use `PAGE_READWRITE` for non-executable pages and a transient `PAGE_EXECUTE_READWRITE` window for executable pages, restoring the original protection immediately; no page is left RWX.
- `syscall` instructions assembled or generated at runtime, non-canonical stubs, and raw syscalls issued outside the host image remain outside user-mode interception reach.

### Introspection Surface

Hidden modules and helper threads are hidden from:

- `EnumProcessModules` / `EnumProcessModulesEx`
- `Module32First` / `Module32Next`
- `Thread32First` / `Thread32Next`
- `NtGetNextThread`
- `OpenThread`
- `GetThreadDescription`
- `GetThreadContext` / `NtGetContextThread` (refused for hidden threads)
- `GetModuleFileNameExA/W`
- `GetModuleBaseNameA/W`
- `K32GetMappedFileNameW`
- `GetModuleInformation`
- `LdrGetDllHandle`
- `LdrGetProcedureAddress`
- `SymGetModuleBase` / `SymGetModuleBase64`
- `SymFromAddr`
- `SymGetLineFromAddr`
- `SymGetSymFromAddr`
- `StackWalk64`

Hidden module names are skipped by `FindFirstFile(A/W)`, `FindFirstFileEx(A/W)` and `FindNextFile(A/W)`, hidden from `GetFileAttributes(A/W)` / `GetFileAttributesEx(A/W)`, and refused by `CreateFile(A/W)` / `CreateFile2` with `ERROR_FILE_NOT_FOUND`.

Sidecar files next to the client are hidden the same way: `forma.ini`, `forma_status.txt`, `boot.log`, `detlog.jsonl`, and `.bak` backups of the emulator or module DLL.

The system copies of `ntdll.dll` and `kernel32.dll` (`System32`, `SysWOW64`, `KnownDlls` or a bare name) are refused by `CreateFile(A/W)`, `CreateFile2`, `NtCreateFile` and `NtOpenFile` while stealth is on, so the patched ntdll stubs cannot be compared against the on-disk image. `NtQueryAttributesFile` and `NtQueryFullAttributesFile` refuse the same paths plus the hidden sidecar files and hidden module names.

`NtSetInformationProcess` reports success without installing `ProcessHandleTracing` (class 32) or `ProcessInstrumentationCallback` (class 40) on the current process while stealth is on.

### Native Directory Query Filtering

`NtQueryDirectoryFile`, `ZwQueryDirectoryFile`, `NtQueryDirectoryFileEx` and `ZwQueryDirectoryFileEx` rewrite returned buffers in place for:

- `FileDirectoryInformation`
- `FileFullDirectoryInformation`
- `FileBothDirectoryInformation`
- `FileNamesInformation`
- `FileIdBothDirectoryInformation`
- `FileIdFullDirectoryInformation`
- `FileIdExtdDirectoryInformation`
- `FileIdExtdBothDirectoryInformation`
- `FileId64ExtdDirectoryInformation`
- `FileId64ExtdBothDirectoryInformation`
- `FileIdAllExtdDirectoryInformation`
- `FileIdAllExtdBothDirectoryInformation`

Hidden entries are unlinked; `STATUS_NO_MORE_FILES` is returned when nothing visible remains.

### Registry Stealth

While `stealth = true`, `HKCU\Software\FormaEmu` is hidden from external code:

- `RegOpenKeyExA/W` and `RegGetValueA/W` return `ERROR_FILE_NOT_FOUND`.
- `RegCreateKeyExA/W` returns `ERROR_ACCESS_DENIED`.
- `RegEnumKeyExA/W` skips the key when enumerating `HKCU\Software`.
- `RegQueryInfoKeyA/W` subtracts it from the subkey count.
- Internal seed reads/writes use the module's own untouched imports.

### Window and Process Stealth (Multi-Instance)

In `multi_instance` mode:

- Windows owned by other `RobloxPlayerBeta.exe` processes are filtered from `EnumWindows`, `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, `GetWindow` (`GW_HWNDNEXT`/`GW_HWNDPREV`), `GetTopWindow`, `GetForegroundWindow` and `GetShellWindow`.
- Titles and class names are blanked through `GetWindowText(A/W)`, `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)` and `RealGetWindowClass(A/W)`.
- `NtOpenProcess` hides other `RobloxPlayerBeta.exe` processes.

### Native Handle and Memory Guards

Dynamically resolved native APIs enforce hidden-object boundaries:

- `NtOpenThread` / `ZwOpenThread` refuse hidden TIDs.
- `NtSuspendThread` / `NtResumeThread` / `NtSetContextThread` refuse hidden thread handles.
- `NtReadVirtualMemory` / `NtWriteVirtualMemory` refuse ranges inside hidden regions.
- `NtFreeVirtualMemory` cannot release hidden regions.
- `NtQueryVirtualMemory` denies hidden addresses for classes 2, 3 and 6 on the current process and zeroes `MemoryWorkingSetExInformation` entries (class 4) that reference hidden pages.
- `NtDuplicateObject` refuses hidden thread handles.

## Fingerprint and HWID Coherence

All spoofed hardware and session surfaces derive from one persistent `ProfileSeed` stored at `HKCU\Software\FormaEmu\ProfileSeed` (hidden from external code while stealth is enabled).

- `rotate_hwid` defaults to `false` so the profile stays coherent across launches. Set it to `true` for a fresh random coherent profile each launch, or call `seed_set` through the emulator ABI to pin a seed on demand.
- `hwid_seed` accepts `auto`, a hex seed (`0x1234ABCD`) or a profile name (`main-account`).
- One seed drives every surface:
  - Machine GUID (`GetCurrentHwProfileW/A` and registry use the matching HwProfileGuid salt).
  - Computer name (`GetComputerNameW/A` and `GetComputerNameExW/A` return one `DESKTOP-XXXXXXX` value).
  - Volume serial for `GetVolumeInformationW/A` and `GetVolumeInformationByHandleW` (normalized root key).
  - Adapter MAC for `GetAdaptersAddresses`, `GetAdaptersInfo`, `GetIfEntry`, `GetIfTable`, `GetIfEntry2` and `GetIfTable2` (per `IfIndex`/`InterfaceIndex`, locally administered, including `PermanentPhysicalAddress`).
  - Disk serial.
  - SMBIOS system UUID and system/baseboard/chassis serial strings.
  - Device instance IDs (`SetupDiGetDeviceInstanceIdW/A` and `CM_Get_Device_IDA/W` share one suffix transform).
  - Session IDs.
  - Identity hooks covering any `*BTID` / `*TrackerId` / `*UserId` key in addition to explicit client keys.

## GPU, Monitor and Display Coherence

- `EnumDisplayDevicesW/A` spoofs adapter `DeviceString`/`DeviceID`/`DeviceKey` and monitor `DeviceID`/`DeviceKey` from the profile seed.
- `CreateDXGIFactory`, `CreateDXGIFactory1` and `CreateDXGIFactory2` patch the returned factory and adapter vtables so `IDXGIFactory::EnumAdapters`, `EnumAdapters1`, `EnumAdapterByLuid`, `EnumAdapterByGpuPreference` and `IDXGIAdapter::GetDesc(1/2/3)` report the same GPU name, PCI IDs, VRAM sizes and adapter LUID as `EnumDisplayDevices` for each adapter index.
- `DisplayConfigGetDeviceInfo` rewrites `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor device path) and `GET_ADAPTER_NAME` (PCI device path) from the same seeded monitor/GPU profile.
- `RegQueryValueEx*` / `RegGetValue*` reads of an `EDID` value return a coherent 128-byte base EDID block matching model, serial, manufacturer/product ID and checksum, while clearing stale extension blocks.

## Timing and Introspection

- `GetTickCount(64)`, `QueryPerformanceCounter`, `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`, `GetSystemTimePreciseAsFileTime`, `GetSystemTime` and `GetLocalTime` pass the real system values through in stealth.
- Per-clock virtual-time smoothing was removed because it could produce cross-clock disagreement after stalls and diverged from the service timing table and server time. Timing detlog events are only recorded while the diagnostics ring is active.
- `GetThreadTimes` refuses hidden thread handles.
- Hidden modules and helper threads are excluded from loader, process, thread, symbol and stack introspection as listed above.

## Luau Guard Watchdog and Violation Monitor

### Luau Guard Watchdog

- Patches every live `ScriptContext` found in the TaskScheduler job list.
- Handles both Lua state slots (`+0x438` and `+0x758`) and guard bits `28..30`.
- Repairs `state_mode` at `+0x1738`.
- Polls at 50 Hz while a context is live, with a short grace window across place changes, and at 4 Hz while idle.
- Preserves non-guard flag bits.
- The violation watchdog uses a single DR arming path: it arms each new thread once, prunes dead TIDs and skips already-armed threads.
- Guard bits and `state_mode` are written only when wrong, avoiding repeated `VirtualProtect` toggles on an already-clean context.

### Violation Monitor

The violation monitor mirrors the TrulyyGold Violation Reader by `@trulyy.gold` (`c1f9` offsets):

- `ScriptContext` Lua state slots `+0x438/+0x758`
- Global `+0x20`
- Flags `+0x630`
- Guard bits `28..30`

Snapshots include the `ScriptContext`, both raw Luau flag words, combined guard mask, `state_mode`, session GUID, place ID and Heartbeat job diagnostics (job pointer, sequence, interval, last tick). Results are reported in the debug console and in the in-memory status snapshot, including the colorized `Forma // Runtime Monitor` dashboard.

## Emulator ABI

`include/forma_api.hpp` defines the control ABI handed to `FormaModule.dll` through `forma_emu_attach`.

- ABI version: `1`
- Attach export: `forma_emu_attach`
- The emulator owns one static `Api` instance and passes its pointer immediately after `LoadLibraryW`.

`Api` exposes:

| Member | Purpose |
| --- | --- |
| `flag_count`, `flags` | Flag metadata with live vs next-attach effect. |
| `flag_get`, `flag_set` | Read/write runtime flags with result codes (`FLAG_LIVE`, `FLAG_NEXT_ATTACH`, `FLAG_UNKNOWN`, `FLAG_REJECTED`). |
| `seed` | Current profile seed. |
| `seed_set` | Set a profile seed from a profile string. |
| `console` | Open, hide or query the debug console. |
| `status` | Copy the in-memory status snapshot. |
| `build` | Target client build info. |
| `module_status` | Current module loading status. |

### ABI v2

`ApiV2` keeps `Api` as its prefix and appends:

| Member | Purpose |
| --- | --- |
| `discovered_mask` | Resolver discovery bits (`resolver::src::*`). |
| `module_trust_state` | Current module trust boundary state. |
| `selftest` | Run the hardened self-test; returns fail count and writes text. |
| `console_action` | Drive console actions programmatically. |

- ABI version: `2` (`VERSION_V2`)
- Attach export: `forma_emu_attach_v2`
- The emulator calls v1 first, then v2 when the module exports it; v1-only modules keep working.

The ABI is layout-stable and compiled independently on both sides. Keep `include/forma_api.hpp` and `module/src/core/emulator/forma_api.hpp` in sync when changing it. See `docs/abi.md` for the full contract and the module line protocol.

## Diagnostics and Data Locations

| Path / Store | Purpose |
| --- | --- |
| `forma.ini` next to `RobloxPlayerBeta.dll` | Runtime configuration template (repository copy is only a template). |
| `forma_status.txt` | Human-readable status snapshot when `status_file = true` and stealth is off. |
| `boot.log` / `detlog.jsonl` | Verbose boot and detection logs when `debug_log = true` (memory-only in stealth). |
| `%TEMP%\forma_boot.log` | Temporary boot diagnostics (suppressed in stealth). |
| `HKCU\Software\FormaEmu` | Emulator settings and `ProfileSeed`; hidden from external code while stealth is on. |
| `build/RobloxPlayerBeta.dll` | Built replacement DLL with embedded `assets/payload.zst` (`RCDATA 101`). |
| `assets/payload.zst` | Compressed runtime payload restored into the client image. |
| `include/profile.hpp` | Generated target-client profile constants (do not edit by hand). |

### Debug Console

Enable with `debug_console = true`:

- `R` — refresh current monitor/status data.
- `S` — save status snapshot.
- `T` — run the self-test report.
- `Q` — close the console.

## Testing and Validation

### Unit Tests

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Test
```

Builds and runs `build/forma_tests.exe`. The suite has 38 cases across `tests/test_main.cpp` and `tests/test_extra.cpp`, plus a fuzz harness in `tests/test_fuzz.cpp` (`nmake fuzz` → `build/forma_fuzz.exe`, 4000 iterations per parser, 0 failures):

- Configuration parsing (booleans, seed formats, INI parsing, BOM/CRLF/quotes, module lists, environment scrubbing).
- Utility helpers (memory writes, protection changes, relative jump patching, path joining).
- HWID derivation and spoofing surfaces (machine name, volume serial, MAC, GUID salts, SMBIOS, EDID).
- Runtime hooks and probes (inline hook CAS, identity key classification, spoofed value shape).
- Raw syscall guard scanning and patching, compact/full ntdll patch planning, `.text` cave validation.
- Native directory layout handling for all supported information classes.
- Service-table verification and VEH dispatch for callbacks, challenge, timing, banner and records.
- Violation snapshot logic and heartbeat/arbiter discovery over synthetic memory.
- Resolver boot/payload/runtime stages against the real embedded payload.
- zstd payload decoding (real payload, short frames, malformed frames, truncation, output-size limits).
- Crypto helpers (SHA-256 vectors, HMAC, AES-GCM roundtrip and tamper rejection, P-256 ECDH).
- Module trust boundaries (pin parsing, slot cap, memory hashing, WX detection).
- Emulator ABI surface (flag table, live vs next-attach, seed pinning, status snapshot).
- Robustness and P2 hardening: malformed PE boot, invalid payload, multi-candidate resolver behavior, ntdll compact/full patch planning, `.text` cave validation, and synthetic RX-page raw-syscall surveillance.
- Extended feature coverage: process-list filter, driver-list filter, RAM/CPU/user/time coherence, crash ring, self-test report, config hot-reload, ABI v2, and `FormaModule.dll` load + TCP round-trip.

### Profile and Artifact Validation

```powershell
python tools/validate.py
```

Requires Python 3 and `zstandard`. It validates:

- `include/profile.hpp` and `src/profile.cpp` exist.
- `res/version.rc` matches `CLIENT_BUILD`.
- `assets/payload.zst` decompresses to the expected payload size.
- Decompressed payload SHA-256 matches `PAYLOAD_RESTORE_SHA256`.
- Payload unwind count matches `UNWIND_COUNT`.
- Trap signature count is within the allowed limit.
- Built `build/RobloxPlayerBeta.dll` contains the payload (minimum size check), is an x64 PE and exports `run`.
- `build/FormaModule.dll` is an x64 PE and exports `forma_emu_attach`.
- Writes `build/artifacts.sha256` with per-artifact SHA-256 hashes for the DLL, `FormaModule.dll`, `forma.ini`, `assets/payload.zst` and `include/profile.hpp`.

```powershell
python tools/release_smoke.py --manifest build/artifacts.sha256
```

Re-validates every manifest entry, the release DLL size/export/embedded payload, `FormaModule.dll` exports (`forma_emu_attach` + `forma_emu_attach_v2`), and required `forma.ini` sections. CI runs both scripts after every build, retarget and automated update before uploading or publishing artifacts.

### Client Profile Check (Credoxy-free)

```powershell
python tools/update_from_client.py
```

Finds the newest installed Roblox client, parses its PE headers and compares seven profile fields with `include/profile.hpp`. Exit code `0` = match, `2` = retarget required. Pass `--payload payload.bin` to run `make_payload.py` + `gen_profile_cpp.py` in one step. See `docs/retarget.md`.

## Repository Layout

```
forma-emulator/
├─ include/
│  ├─ config.hpp            Config flags, parsing and runtime getters
│  ├─ forma_api.hpp         Emulator ↔ Module control ABI
│  ├─ forma_control.hpp     Emulator control implementation
│  ├─ hooks.hpp             Runtime hooks
│  ├─ hwid.hpp              Profile seed and HWID surfaces
│  ├─ image.hpp             Client image validation and payload restore
│  ├─ init.hpp              Initialization and LODR loader
│  ├─ module_trust.hpp      Module trust boundary checks
│  ├─ probes.hpp            Stealth/probe wrappers
│  ├─ profile.hpp           Generated target client profile
│  ├─ services.hpp          Service verification
│  ├─ state.hpp             Shared state and hidden object tracking
│  ├─ violation.hpp         Violation monitor
│  ├─ win.hpp               Win32 helper declarations
│  └─ zstd.hpp              Bundled zstd decoder wrapper
├─ src/
│  ├─ dllmain.cpp           DLL entry and exported run()
│  ├─ init.cpp              Init stages, LODR thread, module loading
│  ├─ image.cpp             PE validation, payload decode and restore
│  ├─ hooks.cpp             Hook installation and runtime patches
│  ├─ probes.cpp            Introspection/stealth wrappers
│  ├─ probe_asm.asm         x64 assembly helpers for probes
│  ├─ hwid.cpp              Coherent profile/HWID/GPU/display spoofing
│  ├─ config.cpp            Config loading, precedence and env scrub
│  ├─ detlog.cpp            Boot/detection log and status snapshot
│  ├─ forma_control.cpp     ABI implementation
│  ├─ module_trust.cpp      Module trust tracking and hiding
│  ├─ services.cpp          Service verification
│  ├─ state.cpp             Process state and hidden handles
│  ├─ violation.cpp         Luau guard watchdog / violation monitor
│  ├─ profile.cpp           Generated profile constants
│  ├─ zstd.cpp              zstd payload decompression
│  ├─ crypto.cpp            Crypto helpers
│  └─ util.cpp              Memory, path and patch utilities
├─ assets/
│  └─ payload.zst           Embedded runtime payload (RCDATA 101)
├─ res/
│  ├─ resources.rc          Resource script (payload embedding)
│  └─ version.rc            Generated version resource
├─ tests/
│  ├─ test_main.cpp         Native unit test suite
│  ├─ test_extra.cpp        Extended edge-case coverage
│  └─ test_fuzz.cpp         Parser fuzz harness (4000 iterations per parser)
├─ tools/
│  ├─ validate.py           Profile/payload/DLL validation + SHA manifest
│  ├─ release_smoke.py      Release manifest and artifact smoke verification
│  ├─ update_from_client.py Installed-client PE profile check + retarget handoff
│  ├─ credoxy_update.py     Automated Credoxy/CDN artifact fetch
│  ├─ make_payload.py       Payload compression
│  ├─ gen_profile_cpp.py    Profile/version resource generation
│  ├─ build_from_update.py  Update build helper
│  └─ rblx_dumper/          Optional client dump/decryption research tools
├─ .github/workflows/
│  ├─ build.yml             Build, test, validate and release
│  ├─ check-roblox-update.yml  Scheduled Roblox update pipeline
│  └─ retarget.yml          Manual retarget workflow
├─ module/
│  └─ forma_module.cpp      Native module host (FormaModule.dll, ABI v1/v2, line protocol)
├─ forma-module/            Forma Module 1.6.1 source (rebranded from Orion Module): Luau runtime,
│                           scripting API, overlay UI, MCP server, diagnostics; builds Module.dll
├─ docs/
│  ├─ architecture.md       Load path, source map, stealth layers, module host
│  ├─ abi.md                Control ABI v1/v2 and module line protocol
│  └─ retarget.md           Retargeting to a new client build
├─ Makefile                 Native MSVC/nmake build
├─ build.ps1                Visual Studio environment bootstrap build script
├─ retarget.ps1             Retarget profile/payload from a client EXE/BIN (auto-detects installed client)
├─ forma.ini                Configuration template
└─ CHANGELOG.md             Release history
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `build.ps1` fails to find Visual Studio | Install Visual Studio with **Desktop development with C++** and ensure `vswhere.exe` is available under `%ProgramFiles(x86)%\Microsoft Visual Studio\Installer`. |
| `retarget.ps1` or `tools/validate.py` fails importing `zstandard` | Run `pip install zstandard`. |
| `payload.zst` mismatch | Re-run `retarget.ps1` for the current client build or verify `assets/payload.zst` matches `include/profile.hpp` with `tools/validate.py`. |
| `res/version.rc` mismatch | Regenerate with `tools/gen_profile_cpp.py`; do not hand-edit the generated profile. |
| Module does not load | Check `forma.ini` `load_module` / `module_dll`, confirm `FormaModule.dll` exists next to the DLL or in `modules/`, and inspect `boot.log` / `detlog.jsonl` when diagnostics are enabled. |
| Module logs are missing | Module logging is controlled by the module's `%APPDATA%\Forma\logs.on` gate, not by the emulator. |
| Hidden files/registry keys are missing | Expected while `stealth = true`; disable stealth or use internal diagnostic controls/ABI status. |
| Status file or debug log is not created | `stealth = true` suppresses disk diagnostics; enable `debug_console` or disable stealth for file diagnostics. |
| Fingerprint changes between launches | Keep `rotate_hwid = false`; inspect/pin `hwid_seed` or `ProfileSeed`. |
| Violation monitor shows guard hits | Update `include/profile.hpp`/payload to the matching client build, then rebuild and validate. |
| Multiple clients interfere with each other | Keep `multi_instance = true` and verify the client binaries are launched by the same emulator build. |

## Forma Build Notes

This repository is the Forma Emulator build of the Orion Emulator codebase, retargeted for client `0.751.0.7511602` and renamed end to end:

- **Identity:** `forma::forma_api`, `forma_emu_attach`, `forma_control`, `FormaModule.dll`, `forma.ini`, `forma_status.txt`, `forma_boot.log`, `FormaDetLog_*`, `FORMA_*` environment variables, `HKCU\Software\FormaEmu`, `Forma // Runtime Monitor`, `Forma Emulator Status`, `build/forma_tests.exe`.
- **Registry stealth:** the hidden key path was updated to `Software\FormaEmu` so the stealth layer actually hides the key the config reads.
- **Hash tags:** profile/HWID derivation tags renamed to `forma-*` so seeds derive from the Forma namespace.

Bugs found and fixed during the Forma build and test pass:

1. **zstd short-stream bit reader** — `RevBitReader::init` double-shifted streams shorter than 8 bytes and `finished()` compared against 64 bits instead of the stream's real bit count. Small compressed frames (including short sequence streams) failed to decode. Fixed by left-aligning the last byte once, tracking `end_bits`, and checking that in `finished()`.
2. **`crypto::sha256(nullptr, 0, out)`** — rejected empty input with a null pointer; now hashes the empty message correctly (matches the known `e3b0c442…` vector).
3. **`util::path`** — a directory ending in `/` produced `dir/\name`; forward slashes are now treated as separators.
4. **`config::parse_seed_str`** — `0x`-prefixed strings with too many hex digits (or a bare `0x`) silently fell through to profile-name hashing; now rejected as malformed hex seeds.
5. **`config::reg_str`** — added a null/capacity guard before writing the terminator.
6. **Registry `ModuleDll`** — the registry layer only read `ModuleSha256`; `ModuleDll` is now read too, matching the documented precedence.
7. **`state::register_image`** — an already-hidden module could be reported as failed when the hidden-region table was full; dedupe now happens before the capacity check.
8. **`probes::nt_gnt`** — a failed `NtGetNextThread` with a non-null handle and a null output pointer leaked the handle; it is now closed.
9. **`FORMA_*` env scrub** — the scrub predicate still matched the old `EMU_` prefix after the rename; fixed to match `FORMA_`.

Verification on this machine (Visual Studio 2026 Community, MSVC 14.52, Windows SDK 10.0.26100):

- `build.ps1 -Test`: clean `/W4` build, **30/30 tests passed**.
- `tools/validate.py`: **11/11 passed** (payload 113,616,980 B, SHA-256 match, 273,585 unwind entries, DLL 38,036,480 B, x64 PE, exports `run`, embeds payload).
- `tools/release_smoke.py`: **8/8 passed**.
- MSVC `/analyze`: only benign findings (Windows header annotation, SEH constant filter, analyzer false positives on initialized locals); no real defects left.

Not verified here: live execution inside a running Roblox client (the client is not launched by the test harness), and the Forma Module side of the ABI (separate repository). The emulator DLL, payload pipeline, resolver, stealth wrappers and ABI table are built and unit-tested; the module must export `forma_emu_attach` for the handover to complete.

## Contributors and Credits

### Technical Credits

- **Nil (`nildadev`)** and **angek (`angek0870`)** — original emulator development and credits.
- **TrulyyGold (`@trulyy.gold`)** — violation reader logic and the `c1f9` offsets adapted for the emulator's violation monitor.
- **credosde_v (Credoxy)** — offsets, `hyperion.hpp` and `payload.7z` sourced via Credoxy.
- **Orion Emulator contributors** — llevel, Liveplayer19, nildadevalt, atilla245.
- Third-party components retain their respective licenses and notices under `tools/` and vendored sources.
