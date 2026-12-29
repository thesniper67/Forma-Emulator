# Forma Violation Reader

Terminal tool that reads the Luau VM violation flags out of a live
`RobloxPlayerBeta.exe` process. It scans readable `MEM_PRIVATE` regions for
`lua_State` candidates, validates them against the `global_State` layout, and
prints the three security bits stored in `global_State.registryfree`
(`flags >> 28`):

| bit | mask | meaning |
| --- | --- | --- |
| 28 | `0x10000000` | VM operand violation |
| 29 | `0x20000000` | GC object violation |
| 30 | `0x40000000` | bytecode signature violation |
| 31 | `0x80000000` | unknown / reserved |

`0x7` (all three bits set) is the clean state. Any cleared bit means the VM
recorded a violation for that category.

## Build

```
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
```

Output: `build/ViolationReader.exe` (finds `VsDevCmd.bat` through `vswhere`,
compiles with `cl /std:c++17 /O2 /EHsc /W4`).

## Usage

```
ViolationReader.exe [--pid N] [--once] [--json] [--all] [--interval MS] [--no-color]
```

- `--pid N` — target Roblox PID (default: first running `RobloxPlayerBeta.exe`).
- `--once` — print one detailed report (per-state flags, addresses, bit names) and exit.
- `--json` — machine-readable output.
- `--all` — list every VM state in `--once` output (not just suspicious ones).
- `--interval MS` — watch refresh interval in milliseconds (default 1000).
- `--no-color` — disable ANSI colors.

Default mode is a watch loop that prints one line per refresh:

```
[07:12:44] violations: 0x7 (clean)  states: 6
```

## How it works

- Enumerates committed readable `MEM_PRIVATE` regions in 8 MB chunks with up to
  8 worker threads and `memchr` for byte `0x09` (`LUA_TTHREAD`).
- A candidate `lua_State` must satisfy: `tt == 9`, `[L+0x20]` is a valid
  `global_State`, `[G+0x1E8]` points back to the main thread, `[M+0x20] == G`,
  and the `global_State` sanity checks pass (`GCthreshold` / `totalbytes`
  below `0x80000000`, `totalbytes >= 0x1000`, `gcstate <= 8`).
- Reads `[G+0x630]` (`registryfree`) and extracts `(flags >> 28) & 7`.

Offsets come from `forma-module/third_party/luau/VM/src/lstate.h`
(`lua_State.global = 0x20`, `global_State.mainthread = 0x1E8`,
`global_State.registryfree = 0x630`). Update them if the Luau layout changes.

## Example

```
> build\ViolationReader.exe --once
target pid 46296 (RobloxPlayerBeta.exe)
states: 6  clean: 6  violated: 0
  state 0x...  main=0x...  flags=0x7  clean
    bit 28 vm-operand      set
    bit 29 gc-object       set
    bit 30 bytecode-sig    set
```
