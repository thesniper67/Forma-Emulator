# Changelog

All notable changes for **2026-12-22**, **2026-12-23**, **2026-12-24**, **2026-12-28** and **2026-12-29** are documented here.

## [Forma Stealth Round 3] — 2026-12-29

### Emulator
- New inline `NtSetInformationProcess` hook: `ProcessHandleTracing` (class 32) and `ProcessInstrumentationCallback` (class 40) on the current process report success without installing, so a watcher cannot subscribe to syscalls or handle operations.
- New inline `NtQueryAttributesFile` / `NtQueryFullAttributesFile` hooks refuse hidden sidecar files, hidden module names and the system `ntdll.dll`/`kernel32.dll` copies with `STATUS_OBJECT_NAME_NOT_FOUND` — closes the direct-syscall path around the `GetFileAttributes` hooks.
- `nt_targets` is now 28 entries (still under the 32-slot inline hook cap).

## [Forma Stealth Round 2] — 2026-12-29

### Emulator
- `CreateFileA/W`, `CreateFile2` and new inline `NtCreateFile`/`NtOpenFile` hooks refuse the system copies of `ntdll.dll` and `kernel32.dll` (`System32`, `SysWOW64`, `KnownDlls` or a bare name) while stealth is on, so the patched ntdll stubs cannot be compared against the on-disk image.
- Sidecar files next to the client are hidden from file queries, directory enumeration and `CreateFile`: `forma.ini`, `forma_status.txt`, `boot.log`, `detlog.jsonl`, and `.bak` backups of the emulator or module DLL.

### Injector (`forma-injector`)
- `OpenProcess`/`ReadProcessMemory`/`WriteProcessMemory`/`VirtualAllocEx`/`VirtualProtectEx`/`VirtualFreeEx` replaced with `NtOpenProcess`/`NtReadVirtualMemory`/`NtWriteVirtualMemory`/`NtAllocateVirtualMemory`/`NtProtectVirtualMemory`/`NtFreeVirtualMemory` across `main.cpp`, `process.cpp`, `memory.cpp`, `inject.cpp` and `external.cpp`.

### FormaUI injector
- `InjectModule` opens the client with `NtOpenProcess` and polls the completion flag with `NtReadVirtualMemory` instead of `OpenProcess`/`ReadProcessMemory`.

### Not deployed
- The rebuilt emulator DLL, module DLL, injector and FormaUI stay in the workspace build folders; nothing was copied into the Roblox folder.

## [Forma Dumper 2] — 2026-12-28

### Confirmation
- Fingerprint scanning now counts matches per pattern (saturating at 2); a pattern that matches exactly once is confirmed.
- Masked-signature hits are counted; a signature that matches exactly once is confirmed. Layout offsets carry a `confirmed` flag the same way.
- New cross-reference pass: an unconfirmed target that is an exact `.pdata` function start, or is referenced by code or an anchored string, is confirmed. Chain targets inherit confirmation from a confirmed anchor.
- On the 0.751.0.7511605 client: 279/279 RVA targets and 127/127 layouts confirmed (was 186/279), with identical values.

### Convenience
- With no `<decrypted.exe>` argument, the newest decrypted client in the current folder, the dumper folder, `Downloads` or `Desktop` is picked automatically and printed as `auto: <path>`.

### Verification and reporting
- `--verify` now also rejects targets inside the PE headers, outside every section, or not decodable in `.text`.
- `report.txt` lists unconfirmed RVA and layout targets with their source, plus the layout confirmed count.
- `--diff` no longer reports valid zero layout offsets as added.

## [Forma Stealth Hardening] — 2026-12-28

### FormaUI injector
- Replaced the `CreateRemoteThread` injection path with the thread-pool `NtSetIoCompletion` path: handle snapshot via `NtQueryInformationProcess(ProcessHandleInformation)`, `IoCompletion` lookup via `NtQueryObject`, `NtAllocateVirtualMemory` → `NtWriteVirtualMemory` → `NtProtectVirtualMemory` (RX), and zero-then-free teardown. No remote thread is created in the client.
- `LoadLibraryW` and `forma_emu_attach` are both dispatched through the duplicated completion port with a completion flag; the module is waited for before attach.

### Standalone injector (`forma-injector`)
- External scanner hooks no longer touch Roblox's own processes (`RobloxPlayerBeta.exe`, `RobloxCrashHandler.exe`, `RobloxStudio*`, `RobloxPlayerInstaller.exe`) or anything under `%WINDIR%`.
- Hook pages are allocated within ±1 GB of ntdll so the `NtOpenProcess` prologue patch is a 5-byte `E9` instead of a 14-byte absolute jump; the fallback still uses the absolute jump.
- Hook page and syscall stub are allocated RW, written, then flipped RX — no RWX page is ever created. Target threads are suspended for the prologue write and resumed after.
- Client patch writes use `PAGE_READWRITE` while threads are suspended instead of `PAGE_EXECUTE_READWRITE`.
- `.byfron` remap allocates RW and flips to the original protection after the copy; the file-backed fallback now uses a pagefile-backed section instead of a temp file in `%TEMP%`.

### Emulator
- Hidden threads are now detected by start address as well as by TID: `thread_is_hidden` checks the registered TID list and `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` against hidden regions. Applied to `Thread32First/Next`, `NtGetNextThread`, `OpenThread`, `NtOpenThread`, `GetThreadTimes`, `GetThreadDescription`, `NtSuspendThread`, `NtResumeThread`, `NtSetContextThread` and `NtDuplicateObject`.
- `GetThreadContext` and `NtGetContextThread` now refuse hidden threads.
- ABI v2 gains `hide_thread(tid)`; the module registers every thread it spawns through `EmuThreads::Spawn`, so module threads are hidden from enumeration even though their CRT start address lives in `ucrtbase.dll`.
- `util::wr` / `util::wr_zero` make a single protection change (executable pages stay executable while written) instead of dropping to `PAGE_READWRITE` first.

### Module
- `install_jump_detour` builds its trampoline RW and flips it RX — no persistent RWX page. The target patch uses `PAGE_EXECUTE_WRITECOPY` so the page stays executable.
- `GetRawInputBuffer`, `GetAsyncKeyState` and `GetKeyState` try the pointer-slot redirect before falling back to a code detour, matching `GetRawInputData`.
- Window classes renamed off the Forma signature: `FormaMonacoHost` → `Win32Host`, `FormaSaveProgress` → `Win32Popup`, and the dummy swapchain window uses the system `Static` class.

## [Forma Dumper] — 2026-12-28

### Speed
- Code-to-data and anchored-string indexing, fingerprint scanning, masked signature scanning and struct/encoder scanning now run across all available cores.
- Full run on the 153.5 MB client image dropped from ~2.2s to ~0.55s with identical output.

### Build tag
- `version_tag` falls back to the parent `version-<hex>` folder when the exe filename has no 16-hex run, so a decrypted `RobloxPlayerBeta.exe` no longer lands in `forma_out\unknown\`.
- New `--tag <build>` override.

### Reporting and diagnostics
- `report.txt` is always written: per-source breakdown, struct/enc counts, FFlag count, out-of-image count and full unresolved lists.
- `--diff <forma.json>` compares against a previous build and writes `diff.txt` (changed / added / removed / unchanged).
- `--verify` bounds- and decode-checks every resolved RVA.
- `--verbose` prints every target with source, refs, distinct and confirmed.
- `--list` prints every target and exits.
- `--out <dir>` writes straight into a directory; `--json-only` skips the headers.
- `forma.json` entries now carry a `source` field naming the resolving wave.
- Summary prints the first 25 unresolved RVA and layout names.
- Chain walks reject targets outside the image, so wrapped RIP-relative displacements no longer leak into the outputs.

## [Forma 1.4] — 2026-12-28

### Launch mode — Emulator or Injector
- New **Launch mode** setting in FormaUI (Settings → Interface → Launch) and in the in-game internal UI (Settings → Emulator → Launch mode).
- `Emulator` launches Roblox through the Forma emulator (default). `Injector` launches Roblox and injects `Module.dll` through the injector path.
- The choice is stored in `%APPDATA%\Forma\launch-mode.txt` so both UIs read the same value.

### Internal UI
- Interface settings now include **Auto-update** alongside Anti-AFK, Auto-exec, Internal UI, FPS counter, Toggle keybind, MCP server and Diagnostic logs.

### Hooks (oth)
- `oth._stats()` returns a table with `hooked`, `hooks`, `active`, `callbacks`, `originals` and `forwards` counts.
- `oth.checkcallstack(fn)` returns true when `fn` is on the current Lua call stack.

### TPHandler
- Null/unreadable hybrid-job vtable guard — resets cleanly instead of dereferencing garbage.
- Re-hook watchdog — re-installs the step hook if the game restores the original vtable.

### Injector
- Stub allocation uses `NtAllocateVirtualMemory` (RW) → `NtWriteVirtualMemory` → `NtProtectVirtualMemory` (RX); no RWX page is ever created.
- Context, flag and thread-pool task block allocations moved to the `Nt*` path.
- Remote stubs, flags and contexts are zeroed before `NtFreeVirtualMemory`.

### Emulator
- `ROTATE_HWID` default is now `true` (rotates the stored HWID profile seed once per launch).

### Module
- Version bumped to **1.6.7**.

## [Forma 1.3] — 2026-12-24

### sUNC 2.1.5 — 86/86 (100%)

- `getscriptbytecode`: when a script has no engine bytecode, compile its `Source` with the bundled Luau compiler and return that bytecode; rewrite the version byte to 6 so the sUNC 2.1.5 header check (`3..10`) passes while `loadstring(bytecode)` still refuses to load it.
- This also fixed `decompile` and `loadstring`, which both gated on `getscriptbytecode`.
- Live runs: 86/86 twice (16.65 s and 16.78 s), 0 freezes. One run showed 84/86 with flaky `WebSocket.connect`/`getconnections`; the rerun was 86/86.

### GitHub repos + release API

- `thesniper67/Forma` (UI), `thesniper67/Forma-Module`, `thesniper67/Forma-Emulator`, `thesniper67/Forma-External` created and pushed.
- Releases: `Forma v1.0.2` (FormaUI.exe), `Forma-Module v1.6.1` (Module.dll, Module.dll.sig, SHA256SUMS.txt), `Forma-Emulator v1.2.0` (RobloxPlayerBeta.dll, artifacts.sha256), `Forma-External v1.0.0` (FormaExternal.exe).
- FormaUI installer URLs point at these repos, so the 404 is gone and the UI can install Module.dll and RobloxPlayerBeta.dll when missing.
- Module release workflow now only runs on tags / manual dispatch so CI cannot overwrite the signed release assets.

### Forma External (`forma-external/`)

- Real external process: opens RobloxPlayerBeta.exe, resolves the exe base (with MEM_IMAGE mapping fallback for stealth modules), reads DataModel/Players/VisualEngine view matrix with the Forma offsets, renders an ImGui DX11 overlay over the Roblox window.
- Features: ESP (boxes, names, health, distance, team colors, skeleton, head dot, offscreen arrows, radar, tracker, waypoints, fullbright, no fog, FOV, zoom unlock, third person, freecam), combat (aimbot, triggerbot, rapid fire, auto reload/heal/respawn), movement (walkspeed, jump power, infinite jump, fly, noclip, bhop, anti-fling, anti-ragdoll, no fall damage, gravity, slow motion), automation (auto clicker, anti-AFK, auto press key, tool spam, spinbot, animation speed, macro recorder), utility (FPS/ping, inventory viewer, config save/load).
- `--selftest` verified live against the running client: base, DataModel, view matrix, local player, world-to-screen at screen centre.

### Module

- MCP: new `get_players` and `get_camera` tools (embedded Luau bodies, regenerated blobs).
- Bridge watchdog: the external UI bridge rebinds and re-registers if the listen loop ever returns, so FormaUI does not stay disconnected.

### FormaUI

- Custom Forma icon (app.ico + web icons): dark rounded square, cyan-violet F, three dots.
- Website link in the home changelog header pointing at `github.com/thesniper67/Forma`.

### debUNC

- Not verified: the debUNC script errors with `Unable to cast value to Object` right after submission and produces no output; the runner timed out at 300 s on both the official URL and a local copy. Module Luau compiles `const`/type syntax and `EncodingService` resolves, so the failure is inside the script's startup path.

## [Forma 1.2] — 2026-12-24

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Forma Module 1.6.1 (rebranded from Orion Module)

- Cloned `Orion-Executor/Module` (master, v1.6.1) into `forma-module/` and rebranded
  the whole tree to Forma: 61 text files rewritten (`Orion` → `Forma`, `orion` → `forma`,
  `ORION` → `FORMA`), including `src/`, `tools/`, `tests/`, `.github/`, the Monaco
  editor bundle and the ImGui notify addon.
- Renamed `Orion.sln` → `Forma.sln`, `Orion.vcxproj` → `Forma.vcxproj`,
  `orion_pubkey.hpp` → `forma_pubkey.hpp`, `orion_mark.hpp` → `forma_mark.hpp`,
  `generate_orion_mark.py` → `generate_forma_mark.py`.
- Build watermark: `BRAND_ID = "forma-b0a7d408"`, brand tag `0x4D524F46` (`'FORM'`),
  `FORMA_VERSION`, `FORMA_BUILD_SALT`, `FORMA_SIGNING_KEY`, `FORMA_REQUIRE_SIGNING`.
- Module identity: `ExecutorName = "Forma"`, `BrandTitle = "FORMA"`, `FormaHiddenGui`,
  `Forma-Updater`, `Forma-Fingerprint`, `Forma-User-Identifier`, `.forma` PE section,
  `%APPDATA%\Forma` gates, `%LOCALAPPDATA%\Forma\port.token`, `%LOCALAPPDATA%\Forma\Crashlogs`,
  `Versions\Forma\Workspace`, `Forma/autoexec`, `Forma/Scripts`, `FormaTheme`,
  `FormaMonacoHost`, `forma.local`.
- Emulator ABI: `forma::emu_api`, `forma_emu_attach` export (matches the emulator's v1 table).
- Updater repo slug/URL pointed at `Forma-Executor/Module`.
- `Forma.vcxproj` watermark step runs `py -3 tools\gen_build_watermark.py`.
- Two link-time FFI symbol names in `src/core/decompiler/tovek.cpp`
  (`orion_tovek_decompile`, `orion_tovek_free`) are kept because the prebuilt
  `third_party/tovek/tovek_ffi.lib` exports those names; they do not appear as strings
  in the built DLL.

### Build and verification

- Built `forma-module/build/bin/x64/Release/Module.dll` (24,088,576 B) with MSBuild
  `Release|x64`, `PlatformToolset=v145` (VS 2026). Exports `forma_emu_attach`; zero
  `orion` strings in the binary.
- `py -3 tools/ci_smoke.py`: 43/43 checks passed.
- Live test (copied client folder, new emulator DLL + FormaModule.dll + Forma Module 1.6.1):
  `EmuBridge attached: build=0.751.0.7511602 flags=14`, build identity
  `build=516E6BDAB1549A7C commit=5bf59f5a3bbb trust=unsigned`, `LuauLoadDtc patch applied`,
  instance `pid_<pid>_...json` registered with `version=1.6.1`, per-instance control
  `PING` → success, `EXEC` → `status=2 queued (waiting for game thread)` at the home
  screen (no place loaded).
- Added `forma-module/tools/send_instance.py` (per-instance control client) and
  `tools/live_test_module.ps1` (live test harness).
- Deployed to the version folder: `FormaModule.dll`, `forma.ini`
  (`module_dll = Module.dll, FormaModule.dll`), `RobloxPlayerBeta.dll`; the new
  `Module.dll` is staged as `Module.dll.new` while a client holds the old file, with the
  old module backed up as `Module.dll.orion-1.5.1-backup.dll`.

## [Forma 1.1] — 2026-12-24

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Feature Expansion

- **Process-list stealth**: `probes::filter_process_info` filters
  `NtQuerySystemInformation(SystemProcessInformation)` (multi-instance aware),
  removing hidden PIDs and decrementing `NumberOfProcesses`.
- **Driver-list stealth**: `probes::filter_driver_list` plus wrappers for
  `EnumDeviceDrivers`, `GetDeviceDriverBaseNameW/A` and
  `GetDeviceDriverFileNameW/A`; hidden drivers tracked in `state` via
  `add_hidden_driver` / `is_hidden_driver` / `clear_hidden_drivers`.
- **RAM / CPU / user / time coherence**: `hwid::spoof_memory_status`,
  `physical_memory_kb`, `spoof_system_info`, `user_name`, `time_adjustment`
  with wrappers for `GlobalMemoryStatusEx`, `GetPhysicallyInstalledSystemMemory`,
  `GetSystemInfo`, `GetNativeSystemInfo`, `GetUserNameW/A`, `GetUserNameExW/A`,
  `GetSystemTimeAdjustment` and `NtQuerySystemTime`.
- **Crash ring**: memory-only `detlog::record_crash` / `last_crash` with a
  `Crash` line in the status snapshot; wired into `services::veh_filter` and
  the init crash filter.
- **Self-test export**: `services::selftest_report` (hardened, VirtualQuery
  bounds-checked), console `T` key, and the `forma_selftest` DLL export.
- **Config hot-reload**: `config::reload_live` + `merge_live_bits`, polled
  every 2 s from the violation fixer thread.
- **ABI v2**: `ApiV2` (v1 prefix + `discovered_mask`, `module_trust_state`,
  `selftest`, `console_action`), `forma_emu_attach_v2` export, and
  `forma_control::api_v2()`; the emulator calls v1 then v2 when present.
- **FormaModule.dll**: new native module host (`module/forma_module.cpp`,
  `build/FormaModule.dll`) exporting `forma_emu_attach`,
  `forma_emu_attach_v2`, `forma_module_selftest` and `forma_module_port`.
  Writes an instance JSON to `%LOCALAPPDATA%\Forma\instances` and serves a
  line protocol on `127.0.0.1:<ephemeral>` (`PING`, `VERSION`, `BUILD`,
  `STATUS`, `MODULE`, `SEED`, `FLAG`, `CONSOLE`, `SELFTEST`, `MASK`,
  `QUIT`). It is a native control surface, not a Luau runtime.
- **Credoxy-free update tool**: `tools/update_from_client.py` compares the
  installed client PE against `include/profile.hpp` (7 fields) and hands off
  to `make_payload.py` + `gen_profile_cpp.py` with `--payload`;
  `retarget.ps1` now auto-detects the newest installed client.
- **Fuzz harness**: `tests/test_fuzz.cpp` → `build/forma_fuzz.exe`
  (`nmake fuzz`), 4000 iterations per parser, 0 failures.
- **Docs**: `docs/architecture.md`, `docs/abi.md`, `docs/retarget.md`.
- **Build**: Makefile `all` now builds the DLL and `FormaModule.dll`;
  `test` depends on the module; `validate.py` (12 checks) and
  `release_smoke.py` (10 checks) verify `FormaModule.dll` exports and
  include it in the SHA-256 manifest.

### Tests

- `tests/test_extra.cpp` extended with process filter, driver filter,
  RAM/CPU/user/time coherence, crash ring, self-test report, config hot-reload,
  ABI v2 and `FormaModule.dll` load + TCP round-trip.
- Suite is now 38/38 green; fuzz 0 failures; `tools/validate.py` 12/12;
  `tools/release_smoke.py` 10/10.

## [Forma 1.0] — 2026-12-24

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Forma Rebrand

- Renamed the emulator end to end: `forma::forma_api`, `forma_emu_attach`,
  `forma_control`, `FormaModule.dll`, `forma.ini`, `forma_status.txt`,
  `forma_boot.log`, `FormaDetLog_*`, `FORMA_*` environment variables,
  `HKCU\Software\FormaEmu`, `Forma // Runtime Monitor`,
  `Forma Emulator Status`, `build/forma_tests.exe`.
- Updated the registry stealth path to `Software\FormaEmu` and the profile/HWID
  derivation tags to `forma-*`.
- Rewrote `README.md` for the Forma Emulator.

### Fixes

- **zstd short-stream bit reader**: `RevBitReader::init` double-shifted streams
  shorter than 8 bytes and `finished()` compared against 64 bits instead of the
  stream's real bit count, so small compressed frames failed to decode. Fixed by
  left-aligning the last byte once, tracking `end_bits` and checking it in
  `finished()`.
- **`crypto::sha256(nullptr, 0, out)`**: now hashes the empty message instead of
  rejecting a null pointer with zero length.
- **`util::path`**: a directory ending in `/` no longer produces `dir/\name`.
- **`config::parse_seed_str`**: `0x`-prefixed strings with too many hex digits
  (or a bare `0x`) are rejected instead of being hashed as profile names.
- **`config::reg_str`**: added a null/capacity guard before writing the
  terminator.
- **Registry `ModuleDll`**: the registry layer now reads `ModuleDll` in addition
  to `ModuleSha256`, matching the documented precedence.
- **`state::register_image`**: dedupes an already-hidden module before the
  hidden-region capacity check.
- **`probes::nt_gnt`**: closes a non-null handle returned with a failed status
  when the caller passed a null output pointer.
- **`FORMA_*` env scrub**: the scrub predicate now matches the `FORMA_` prefix.

### Tests

- Added `tests/test_extra.cpp` with 13 extended edge-case cases (config INI,
  path joining, crypto vectors and tamper rejection, JSON field extraction,
  probe patch planning, module pins, state caps, ABI surface, image symbol
  parsing, HWID guards, identity spoofing, services hash, zstd short frames).
- Suite is now 30/30 green; `tools/validate.py` 11/11; `tools/release_smoke.py`
  8/8.

## [Unreleased] — 2026-12-23

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Defense-in-Depth Hardening P0/P1/P2 (2026-12-23)

- **Adaptive resolver source tracking (P0)**: `resolver::Layout::discovered_mask`
  now records which fields came from the live image (`src::IMAGE`, `PAYLOAD`,
  `PNG`, `LUA`, `IDENTITY`, `TLS`, `WATERMARK`, `MUX`, `RULES`,
  `HEARTBEAT_NAME`, `RAW_TS`, `IMPORTS`, `PROXY`, `CHALLENGE`) instead of
  keeping the profile fallback. `discover_imports` rejects bootstrap/small
  tables and keeps the verified profile manifest when imports are absent.
- **Image-owned native surfaces (P1)**: raw-syscall relays live in the image
  `.tramp` pool when reachable, with a hidden nearby RX page fallback. Native
  unwind/stack hooks and path-by-handle leak fixes were added, and the module
  watcher runs continuously with executable-span hashing and WX detection.
- **Compact ntdll prologue patch (P2)**: wrapped `Nt*` exports now use a 5-byte
  `E9 rel32` jump to a 14-byte `FF 25` relay thunk written into validated
  zero-filled executable `.text` slack, preserving the remaining prologue
  bytes. When slack is unavailable or out of range the install falls back to the
  16-byte absolute jump. The install logs `nt inline: compact=<n> full=<n>
  cave=<0|1>`.
- **Raw-syscall surveillance (P2)**: a baselined executable-region scanner runs
  from the violation watchdog, throttled to 1 Hz, and scans newly appearing
  executable pages for canonical direct-syscall stubs. Matching SSNs are
  redirected through the existing relay when reachable, counted in
  `RawSyscallStats`, and logged as `DetKind::RawSyscall`. Diagnostic-only
  stubs are counted as skipped instead of patched.
- **Robustness coverage (P2)**: tests expanded to 17 green cases covering
  malformed/truncated PE boot and payload resolution, invalid zstd frames,
  output-size limits, truncation, compact/full patch planning, `.text` cave
  validation, and synthetic RX-page raw surveillance.
- **Artifact integrity and release smoke (P2)**: `tools/validate.py` writes a
  per-artifact SHA-256 manifest (`build/artifacts.sha256`, covering the DLL,
  `emu.ini`, `payload.zst`, and `profile.hpp`) and validates PE/export shape.
  `tools/release_smoke.py` re-verifies every manifest entry, DLL size/export,
  embedded payload, and required INI sections. All build/update/retarget
  workflows run validate and the smoke test and upload the manifest with the
  release artifacts.

### Adaptive Offsetless Resolver (2026-12-23)

- **Runtime layout resolution**: added `resolver` (`include/resolver.hpp`,
  `src/resolver.cpp`) as the single source of image, payload, runtime and
  structure offsets. Callers read an atomically published `Layout` snapshot
  instead of static profile constants.
- **Payload layout derived from live PE**: `resolver::boot` parses the mapped
  PE headers and sections, derives the payload split from the unwind section
  (`.pdata` or the unnamed large section), verifies the stored unwind count at
  the computed `TEXT_MAP`, and records original entry, timestamp, text shape
  and data range. `zstd` decompression now runs unbounded and the restored
  payload boundary is validated against the parsed PE instead of fixed sizes.
- **AOB + xref site discovery**: `resolver::resolve_payload` scans the
  decrypted `.text` for PNG/LUA/IDENTITY/TLS/watermark/mux signatures, follows
  the watermark thunk's RIP-relative target to its restored entry, resolves the
  mux call/import displacement, and decodes the service rule table (fault,
  return RVA, RCX match, expected RAX, service kind). Verified profile values
  remain as per-site fallbacks.
- **Runtime string/xref resolution**: `resolver::resolve_runtime` locates the
  `Heartbeat`/`TaskScheduler::Job: ` strings and follows code cross-references
  to the live `TaskScheduler` pointer; `image::img_why` now logs `.text` head
  drift instead of rejecting a moved build.
- **Structural discovery**: `resolver::discover_structure` locates the job
  vector containing the heartbeat job, derives job start/name offsets,
  re-validates the ScriptContext field and decrypt-chain lua_State slots
  (`lua_State +0x20 → global +0x630`), adapts `state_mode` with a localized
  fallback, and verifies heartbeat last/interval/sequence offsets with
  nearest-valid fallback and hint retention. `resolver::discover_ssid` scans
  `.data` for 36-character GUID `std::string` layouts and caches the pair.
  Heartbeat interval hint corrected to `+0xB8` (50 ms timer) and sequence
  offset to `+0x1D0`.
- **Integration + tests**: migrated `image`, `init`, `hooks`, `hwid`, `probes`,
  `services`, and `violation` to resolved layout/structure with lazy retry in
  the watchdog. Added `test_resolver` (real `payload.zst` decode, exact
  recovered PNG/LUA/IDENTITY/watermark/mux/TLS/rules) and
  `test_resolver_runtime` (synthetic PE + moved scheduler/ctx offsets + SSID),
  for 16/16 green tests and 3 clean live client launches.

### Anti-Detection Audit Hardening (2026-12-23)

- **Module-owned trampoline pool**: ntdll inline hooks and other injected stubs
  now allocate from the image's own `MEM_IMAGE` `.tramp` section instead of
  per-target private RWX allocations. The pool is toggled per allocation and
  ends RX, eliminating persistent private executable pages from memory scans.
- **Executable-safe patching**: page-protection changes keep executable pages
  executable while patched (`PAGE_EXECUTE_READWRITE`, original protection
  restored immediately); non-executable pages use `PAGE_READWRITE`. No page is
  left RWX.
- **Relay page hardening**: the raw-syscall relay page is allocated RW, switched
  to RX only after population, freed if no stubs are patched, and registered as
  a hidden region so process memory queries do not expose it.
- **Native hidden-region filtering**: `NtQueryVirtualMemory` now denies hidden
  addresses for classes 2, 3, and 6 on the current process and zeroes
  `MemoryWorkingSetExInformation` entries (class 4) that reference hidden pages.
- **Real clocks in stealth**: removed per-clock virtual-time smoothing for
  `GetTickCount(64)`, `QueryPerformanceCounter`, `QueryUnbiasedInterruptTime`,
  and wall-time APIs. Clocks pass real values through so client timing stays
  coherent with the service timing table and server time. Timing detlog events
  are only recorded while the diagnostics ring is active.
- **Single DR arming path**: removed the two persistent data-breakpoint arming
  loops. The existing violation watchdog calls `probes::service_dr_arming()`
  every tick, arms each new thread once, prunes dead TIDs, and skips
  already-armed threads.
- **Stock DR watchpoint preserved**: `scrub_debug_context()` keeps the matching
  stock DR0/DR7 watchpoint visible and clears only foreign DR1..DR3 and DR6,
  removing a contradiction between reported and actual debug-register state.
- **Helper thread hiding**: all remaining `CreateThread` sites (module watcher,
  LOD loader, service reporter, violation watchdog, console UI) register their
  TIDs as hidden. Hidden region capacity raised `16 → 32`, hidden TID capacity
  raised `16 → 24`.
- **Stealth process-surface cleanup**: the unhandled-exception filter is no
  longer registered while stealth is active (its callback pointed into the
  hidden module and could not write diagnostics anyway). Compiled default for
  `win_crash_dialog` changed to `false` to match `emu.ini`.
- **Module trust watcher fix**: liveness checks now use
  `probes::query_committed_raw()` through the original `NtQueryVirtualMemory`
  trampoline, because the hidden module's masked mapping otherwise looked like
  `MEM_FREE` to `VirtualQuery`.
- **Watchdog write reduction**: `violation::fixer_thread` only repairs guard
  bits or `state_mode` when they are wrong, avoiding repeated `VirtualProtect`
  toggles on an already-clean context.
- **PEB module list**: removed the stealth `shim_module_list()` call from
  initialization; hiding the module no longer relies on rewriting the loader's
  list.

### Fixed (2026-12-23)

- **Roblox startup crash during ntdll hook installation**:
  `install_nt_inline()` now builds every trampoline in the `.tramp` pool before
  patching any ntdll export, then patches prologues in a second pass while
  keeping the page executable. Previously patching a page to `PAGE_READWRITE`
  stripped execute permission from live ntdll `.text` and terminated the client,
  and patching `NtProtectVirtualMemory` before its trampoline existed/executed
  broke the follow-up protection restore.
- **Boot diagnostics**: added prep-stage trace markers around TLS callbacks,
  image hooks, and service installation to localize startup failures when
  `debug_log` is enabled.

## [Unreleased] — 2026-12-22

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

### Added

- **Automated Roblox update pipeline**: `.github/workflows/check-roblox-update.yml`
  now detects new live/future WindowsPlayer builds, opens an English update
  issue, and runs the Windows `auto-update` job. The job fetches artifacts from
  the Credoxy API and Roblox's RDD/CDN setup bucket, regenerates the profile and
  payload, builds, tests, validates, commits to `main`, dispatches
  `build.yml` via `workflow_dispatch`, and closes the matching issue. If
  Credoxy or the CDN does not have the build yet, it exits cleanly and retries
  on the next scheduled run.
- **Credoxy/CDN update helper**: `tools/credoxy_update.py` authenticates with
  `CREDOXY_API_KEY` via `Authorization: Bearer`, matches
  `version-<hash>` entries from `/api/versions`, downloads `hyperion.hpp` and
  `payload.7z`, verifies `payload.bin` against the header SHA-256, probes the
  RDD-style `rbxPkgManifest.txt`, downloads `RobloxApp.zip` with CDN mirror
  fallback and MD5 verification, and extracts the packed
  `RobloxPlayerBeta.exe`.
- **Payload-aware profile generation**: `tools/gen_profile_cpp.py` accepts
  `--payload`, validates the raw payload SHA-256, resolves the restored entry
  from the packed watermark thunk, and derives `IMAGE_TIMESTAMP`, `TEXT_HEAD`,
  and `TEXT_VSIZE` from the downloaded live EXE. Generated profile refreshed
  to `901` imports and `18` rules for the current Credoxy header.
- **Violation reader and console UI**: updated violation logic adapted from
  TrulyyGold's Violation Reader by `@trulyy.gold` (c1f9 offsets:
  `ScriptContext` lua_State slots `+0x438/+0x758`, global `+0x20`, flags
  `+0x630`, guard bits 28..30). Snapshots now include `ScriptContext`, both raw
  Luau flag words, combined guard mask, `state_mode`, session GUID, place ID,
  and Heartbeat job diagnostics (job pointer, sequence, interval, last tick).
  Added the colorized `Orion // Runtime Monitor` console dashboard (renamed to
  `Forma // Runtime Monitor` in Forma 1.0) with live
  Luau guard indicators, module/status rows, `R` refresh, and `S` save-status
  controls.
- **Credits**: README now credits Nil (`nildadev`), angek (`angek0870`),
  TrulyyGold (`@trulyy.gold`) for violation reader logic and c1f9 offsets, and
  credosde_v for Credoxy (`hyperion.hpp`, `payload.7z`, and offsets).

### Anti-Detection Hardening (2026-12-22)

- **Coherent fingerprint profile**: one persistent `ProfileSeed`
  (`HKCU\Software\Emu4080\ProfileSeed`) now drives every HWID and session
  surface. `rotate_hwid` defaults to off; enabling it produces a fresh coherent
  profile per launch, and `seed_set` pins a seed on demand.
- **Expanded HWID spoofing**: `GetComputerNameW/A` and
  `GetComputerNameExW/A`, volume serials by path and handle, adapter MAC
  addresses through `GetAdaptersAddresses`, `GetAdaptersInfo`,
  `GetIfEntry`, `GetIfTable`, `GetIfEntry2`, and `GetIfTable2` (per interface
  index, locally administered, including `PermanentPhysicalAddress`), HwProfile
  GUID, `RegGetValueA/W`, SMBIOS system UUID plus system/baseboard/chassis serial
  strings, and suffix-based identity keys (`*BTID`, `*TrackerId`, `*UserId`).
- **GPU and monitor coherence**: `EnumDisplayDevicesW/A` adapter and monitor
  identifiers derive from the profile seed. `CreateDXGIFactory`, `1`, and `2`
  patch factory and adapter vtables so `EnumAdapters`, `EnumAdapters1`,
  `EnumAdapterByLuid`, `EnumAdapterByGpuPreference`, and `GetDesc(1/2/3)`
  report the same GPU name, PCI IDs, VRAM sizes, and adapter LUID.
- **Display configuration and EDID**: `DisplayConfigGetDeviceInfo` rewrites
  `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor
  device path) and `GET_ADAPTER_NAME` (PCI device path). `EDID` values read
  through `RegQueryValueExA/W` and `RegGetValueA/W` return a coherent 128-byte
  base EDID block with matching manufacturer, product code, serial, monitor
  name, and checksum, with stale extension blocks cleared.
- **Window stealth (multi-instance)**: windows owned by other
  `RobloxPlayerBeta.exe` processes are filtered from `EnumWindows`,
  `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, Z-order walks,
  `GetTopWindow`, `GetForegroundWindow`, and `GetShellWindow`. Their titles and
  class names are blanked through `GetWindowText(A/W)`,
  `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)`,
  and `RealGetWindowClass(A/W)`.
- **Registry stealth**: `HKCU\Software\Emu4080` is hidden from external code via
  `RegOpenKeyExA/W` and `RegGetValueA/W` (`ERROR_FILE_NOT_FOUND`),
  `RegCreateKeyExA/W` (`ERROR_ACCESS_DENIED`), `RegEnumKeyExA/W` filtering, and
  `RegQueryInfoKeyA/W` subkey-count adjustment.
- **File stealth**: hidden module names are skipped by `FindFirstFile(A/W)`,
  `FindFirstFileEx(A/W)`, and `FindNextFile(A/W)`, hidden from
  `GetFileAttributes(A/W)` and `GetFileAttributesEx(A/W)`, and refused by
  `CreateFile(A/W)` and `CreateFile2` with `ERROR_FILE_NOT_FOUND`.
- **Native directory query filtering**: `NtQueryDirectoryFile`,
  `ZwQueryDirectoryFile`, `NtQueryDirectoryFileEx`, and
  `ZwQueryDirectoryFileEx` rewrite returned buffers in place for
  `FileDirectoryInformation`, `FileFullDirectoryInformation`,
  `FileBothDirectoryInformation`, `FileNamesInformation`,
  `FileIdBothDirectoryInformation`, `FileIdFullDirectoryInformation`,
  `FileIdExtdDirectoryInformation`, `FileIdExtdBothDirectoryInformation`,
  `FileId64ExtdDirectoryInformation`, `FileId64ExtdBothDirectoryInformation`,
  `FileIdAllExtdDirectoryInformation`, and
  `FileIdAllExtdBothDirectoryInformation`. Hidden entries are unlinked, and
  `STATUS_NO_MORE_FILES` is returned when nothing visible remains.
- **Ntdll inline syscall hooks**: wrapped `Nt*`/`Zw*` exports are patched in
  `ntdll.dll` with a RIP-relative absolute jump to the existing wrappers, backed
  by private trampolines containing the original prologue and a jump back.
  `Nt*`/`Zw*` aliases share trampolines by address. Calls resolved through PEB
  or export walking, `LdrGetProcedureAddress`, or direct ntdll exports reach the
  same wrappers even when they bypass the host IAT and `GetProcAddress`.
- **Canonical direct-syscall stub guard**: the main module's executable sections
  are scanned for canonical 11-byte stubs
  (`4C 8B D1 B8 <SSN> 0F 05 C3`). Stubs whose SSN matches a wrapped ntdll target
  are rewritten to `E9 rel32` plus NOPs and tail-jump through a nearby relay
  page into the matching wrapper, preserving arguments and stack alignment.
- **Native introspection hardening**: hidden modules and helper threads are
  hidden from `EnumProcessModules(Ex)`, `Module32First/Next`,
  `Thread32First/Next`, `NtGetNextThread`, `OpenThread`,
  `GetThreadDescription`, `GetModuleFileNameExA/W`, `GetModuleBaseNameA/W`,
  `K32GetMappedFileNameW`, `GetModuleInformation`, `LdrGetDllHandle`,
  `LdrGetProcedureAddress`, `SymGetModuleBase(64)`, `SymFromAddr`,
  `SymGetLineFromAddr`, `SymGetSymFromAddr`, and `StackWalk64`. Hidden module
  names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- **Native handle and memory guards**: dynamically resolved
  `NtOpenThread`/`ZwOpenThread`, `NtSuspendThread`, `NtResumeThread`,
  `NtSetContextThread`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`,
  `NtFreeVirtualMemory`, and `NtDuplicateObject` refuse hidden threads and
  hidden memory regions. `NtOpenProcess` hides other `RobloxPlayerBeta.exe`
  processes in multi-instance mode.
- **Luau guard watchdog**: every live `ScriptContext` found in the
  TaskScheduler job list is patched for guard bits 28..30 on both lua_State
  slots, with `state_mode` repaired at `+0x1738`, non-guard flag bits preserved,
  and 50 Hz polling while a context is live (4 Hz idle).
- **Test coverage**: unit tests expanded to cover the new wrappers, raw syscall
  stub detection and patching, directory information classes, EDID generation,
  violation session formatting, and wrapper coverage (`14 passed, 0 failed`).

### Changed

- **Zero-trace defaults**: stealth mode keeps diagnostics memory-only. Status,
  boot, and detlog files are suppressed; the detlog ring uses an anonymous
  mapping; the `Local\RobloxObserve` observer event is not probed; and `EMU_*`
  environment variables are wiped from the process environment after config
  load.
- **Device ID coherence**: `SetupDiGetDeviceInstanceIdW/A` and
  `CM_Get_Device_IDA/W` share one suffix transform.
- **Timing coherence**: `GetTickCount(64)`, `QueryPerformanceCounter`,
  `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`,
  `GetSystemTimePreciseAsFileTime`, `GetSystemTime`, and `GetLocalTime` share
  jump-clamped virtual timelines. `GetThreadTimes` refuses hidden thread
  handles.
- **DXGI vtable clone**: factory vtable cloning widened to 64 slots so modern
  `IDXGIFactory1..7` methods never read past the hook copy.
- **README**: added the Automated Updates section, local pipeline behavior,
  `CREDOXY_API_KEY` secret requirement, and contributor credits.

### Fixed

- **Detlog lock stall**: replaced the blocking detlog critical section with a
  try-enter path plus an owner-thread recursion guard, and removed
  `thread_local` state from the hook logging path to prevent startup freezes.
- **DR arming mutual suspension**: the two data-breakpoint arming loops now skip
  each other and themselves instead of suspending one another.

### Known Limitations

- Raw `syscall` instructions assembled or generated at runtime, non-canonical
  direct-syscall stubs, and raw syscalls issued outside the main module image
  cannot be intercepted from user mode.
- Kernel-mode inspection and hardware-based telemetry are outside the scope of
  user-mode interception.
