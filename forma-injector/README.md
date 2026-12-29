<p align="center">
  <img src="assets/logo-mark.png" width="160" alt="Forma logo">
</p>

<h1 align="center">Forma Injector</h1>

<p align="center">
  Command-line injector for the Forma executor: patches the Roblox Windows client and loads <code>FormaModule.dll</code> through the Windows thread pool.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20x64-0078D4">
  <img alt="C++" src="https://img.shields.io/badge/C%2B%2B-20-00599C">
  <img alt="Toolset" src="https://img.shields.io/badge/MSVC-v145-68217A">
  <img alt="Version" src="https://img.shields.io/badge/version-2.0.0-brightgreen">
</p>

> **Injector version:** `2.0.0`
> **Target client:** `0.751.0.7511605` (`version-52ce6b53b208434f`)

---

## Overview

**Forma Injector** attaches to a running stock Roblox Windows x64 client (`RobloxPlayerBeta.exe`), applies the client patch set, remaps the `.byfron` section, and loads `FormaModule.dll` without creating a new visible thread.

After `FormaModule.dll` is mapped, the injector calls its exported `forma_emu_attach(nullptr)` entry point so the module starts its runtime thread even when no Forma emulator is present. The module's emulator bridge stays optional; it connects automatically when the client is launched through the Forma emulator instead.

---

## Features

- **Automatic process discovery** for `RobloxPlayerBeta.exe`, preferring the instance with a visible game window and then the newest one. Explicit PID still works.
- **Client patch pipeline** with 90 patch locations across 13 groups, applied in randomized order while the target's threads are suspended. Every patch is read back and verified.
- **`.byfron` section remap** so the on-disk client image and in-memory image no longer match. The original page protection is preserved and a pagefile-backed section is used as a fallback (no temp file on disk).
- **External scanner hooks** prepared before touching the game process. The `NtOpenProcess` hook reads the syscall number from the local ntdll stub, resolves the remote ntdll export, and denies opens that target the game PID. Roblox processes and anything under `%WINDIR%` are skipped; the hook page is allocated near ntdll for a 5-byte `E9` patch, built RW then flipped RX, and the target's threads are suspended for the prologue write.
- **Thread-pool injection** using `NtQueryInformationProcess` handle snapshotting, `IoCompletion` lookup and `NtSetIoCompletion`, avoiding a classic `CreateRemoteThread` call.
- **Native memory path** — process open, reads, writes, allocations, protection changes and frees all go through `NtOpenProcess`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory` and `NtFreeVirtualMemory` instead of the kernel32 wrappers.
- **Deterministic loader and attach stubs** that signal completion through a remote flag, so the injector waits for the real result instead of guessing.
- **Dedicated task allocation** for the thread-pool task block so game/module heap reuse cannot corrupt the callback.
- **Clean teardown** of remote allocations on every success and failure path.
- **RAII thread suspension** so target threads are always resumed, even when a step fails.
- **Clean console output** with the FORMA gradient header, green/yellow/red status rows, UTF-8 output and ANSI colors when a console is attached.
- **Non-interactive friendly**: pauses for a key when run in a console, exits immediately when stdout is redirected.
- **Optional module path** so different `FormaModule.dll` builds can be tested without replacing the default next to `Forma.exe`.

---

## How It Works

1. **Resolve the target** — finds `RobloxPlayerBeta.exe` by name (or uses the PID passed as an argument).
2. **Open the process** — requests the access needed for memory reads, thread suspension and injection.
3. **Locate `RobloxPlayerBeta.dll`** — resolves the game module base inside the target process.
4. **Prepare external scanner hooks** — installs the external-check hooks before modifying the client.
5. **Suspend threads** — pauses the target while patches are written.
6. **Remap `.byfron`** — replaces the section's memory copy so file integrity checks no longer see the original bytes.
7. **Apply patches** — writes all patch groups in randomized order, verifies each write, and reports `<applied>/<total>` in the console.
8. **Resume threads** — lets the client continue running with the patched code.
9. **Inject the loader stub** — allocates the stub, context and completion flag in the target and queues the stub through a duplicated `IoCompletion` handle with `NtSetIoCompletion`.
10. **Load `FormaModule.dll`** — the stub calls `LoadLibraryA` on the resolved module path, signals completion, and the injector waits for the module to appear in the process.
11. **Start the module** — if `FormaModule.dll` exports `forma_emu_attach`, the injector queues a stub that calls `forma_emu_attach(nullptr)` through the same thread-pool mechanism and waits for it to finish.
12. **Report status** — prints the patch count and module name, then waits for a key when interactive.

---

## Requirements

- Windows 10 or Windows 11, x64.
- A running Roblox Windows client matching the supported version (`0.751.0.7511605` / `version-52ce6b53b208434f`).
- Administrator privileges (the injector opens the Roblox process with broad access).
- `FormaModule.dll` placed next to `Forma.exe` (or passed as the second argument).
- To build: Visual Studio 2026 (18) or newer with the **Desktop development with C++** workload and the MSVC v145 toolset.

---

## Usage

1. Put `Forma.exe` and `FormaModule.dll` in the same folder.
2. Start Roblox and join (or open) the game.
3. Run `Forma.exe` as administrator:

```powershell
.\Forma.exe
```

4. Wait for the status rows:

```text
  FORMA
  ────────────────────────────

  ✓  Process   RobloxPlayerBeta.exe (12345)
  ✓  External  12 hooked
  ✓  Remap     .byfron
  ✓  Patches   90/90
  ✓  Module    FormaModule.dll

  Press any key to exit
```

> **Note:** The injector looks for the module next to `Forma.exe` first, then in the current working directory. Pass a full path to override.

---

## Command Line

```text
Forma.exe [options] [pid] [module_dll]
```

| Argument | Description |
| --- | --- |
| `pid` | Optional. Target `RobloxPlayerBeta.exe` PID. If omitted, the injector picks the windowed/newest matching process. |
| `module_dll` | Optional. Module DLL file name or path. Default: `FormaModule.dll`. |
| `--pid <pid>` | Same as the positional PID, explicit form. |
| `--module <dll>` | Same as the positional module path, explicit form. |
| `--timeout <ms>` | Injection timeout in milliseconds. Default: `15000`. |
| `--no-patches` | Skip the client patch set and `.byfron` remap. |
| `--no-external` | Skip the external scanner hooks. |
| `-q`, `--quiet` | Suppress the header and status rows. |
| `-V`, `--version` | Print the injector version. |
| `-h`, `--help` | Show help. |

Examples:

```powershell
# Auto-detect Roblox and inject .\FormaModule.dll
.\Forma.exe

# Target a specific process
.\Forma.exe 12345

# Use a different module build
.\Forma.exe 12345 .\FormaModule-test.dll

# Inject without touching patches or external hooks
.\Forma.exe --no-patches --no-external
```

---

## Patch Set

All patches live in [`src/patches.h`](src/patches.h). The current set contains **90 patch locations** in **13 groups**:

| Group | Purpose | Locations |
| --- | --- | --- |
| `cfg` | Control Flow Guard | 1 |
| `remap_patch` | Remap check | 1 |
| `external_check` | `NtCreateThreadEx` external checks | 2 |
| `dll_intercept` | `LoadLibrary` intercept | 1 |
| `dll_sig_check` | DLL signature check | 1 |
| `nt_section_block` | `NtSection` block | 1 |
| `whitelist_check` | Whitelist check | 1 |
| `console_check` | Console check | 1 |
| `yara_caller` | YARA caller | 1 |
| `process_scan` | Process scan | 1 |
| `trampolines_check` | Trampoline integrity check | 1 |
| `nop_6bytes` | Integrity checks | 12 |
| `jmp_short_eb` | Static checks | 66 |
| **Total** |  | **90** |

Patch RVAs target the supported Roblox client version. Running the injector against a different Roblox build will report fewer than `90/90` patches; update the RVAs in `patches.h` for the new client version instead of forcing an inject.

Patch credits: **leaf** (see the comment at the top of `src/patches.h`).

---

## Build

### Visual Studio

1. Open `Forma.slnx` (or `src/Forma.vcxproj`).
2. Select `Release | x64`.
3. Build the project.

### MSBuild CLI

```powershell
msbuild src\Forma.vcxproj /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v145 /m /nologo /v:minimal
```

Or:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
```

Build output:

```text
build\Release\Forma.exe
```

---

## Repository Layout

```text
forma-injector/
├── Forma.slnx                 Visual Studio solution
├── build.ps1                  MSBuild wrapper
├── assets/
│   └── logo-mark.png          README logo
└── src/
    ├── Forma.vcxproj          Project file (target name: Forma)
    ├── main.cpp               Console UI, CLI and injection orchestration
    ├── inject.cpp/.h          Loader/attach stubs, context and forma_emu_attach call
    ├── thread_pool.cpp/.h     IoCompletion lookup and NtSetIoCompletion dispatch
    ├── process.cpp/.h         Process, module and remote export resolution
    ├── memory.cpp/.h          PE parsing, patch writing and .byfron remap
    ├── shellcode.cpp/.h       Function copying, rebasing and thread suspension
    ├── external.cpp/.h        External scanner hooks
    ├── ntdll.h                Native NT types and prototypes
    └── patches.h              90-location patch table
```

---

## Troubleshooting

| Problem | Likely cause / solution |
| --- | --- |
| `Roblox is not running` | Start Roblox first, or pass the correct PID. Make sure the process name is `RobloxPlayerBeta.exe`. |
| `Could not open Roblox process` | Run `Forma.exe` as administrator. |
| `RobloxPlayerBeta.dll not found` | Roblox has not finished loading the game/module, or the process is not the actual game process (for example the `--launch-to-tray` launcher). Wait until the game window is loaded and retry. |
| `Could not inject FormaModule.dll` | `FormaModule.dll` is missing next to `Forma.exe`, the path is wrong, or the process is not compatible. Place `FormaModule.dll` beside `Forma.exe` or pass the full path. |
| `Patches  <90/90` | The Roblox client version does not match the patch set in `src/patches.h`. Use the supported client or update the RVAs. |
| Injection succeeds but no menu/scripts work | `FormaModule.dll` version and client version must match. Check the module logs and the Forma Module release notes. |

---

## Credits

- **leaf** — Roblox client patch offsets used in `src/patches.h`.
- Original Orion Injector contributors and community.
- Forma contributors.
