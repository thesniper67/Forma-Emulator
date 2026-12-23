# Forma Emulator — Retargeting to a New Client Build

The emulator validates the host client against `include/profile.hpp` and restores the runtime from `assets/payload.zst`. Both are derived from the installed client and a decrypted payload; no external service is required.

## 1. Check the installed client

```powershell
py tools/update_from_client.py
```

It finds the newest `%LOCALAPPDATA%\Roblox\Versions\version-*` with `RobloxPlayerBeta.exe`, parses the PE headers and compares seven fields with `include/profile.hpp`:

- `IMAGE_TIMESTAMP`
- `IMAGE_SIZE`
- `ORIGINAL_ENTRY`
- `TEXT_RVA`
- `TEXT_VSIZE`
- `UNWIND_COUNT`
- `TEXT_HEAD` (first 16 bytes)

Exit code `0` = profile matches, `2` = client differs (retarget required), `1` = client not found. Use `--client-dir <path>` for a specific version folder and `--json` for machine-readable output.

## 2. Retarget

With a decrypted `payload.bin`:

```powershell
py tools/update_from_client.py --payload payload.bin
```

This runs `tools/make_payload.py` (compresses to `assets/payload.zst`) and `tools/gen_profile_cpp.py` (regenerates `include/profile.hpp` from the installed `RobloxPlayerBeta.exe`).

Or use the PowerShell wrapper, which auto-detects the installed client when no path is given:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File retarget.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File retarget.ps1 -Exe payload.bin
```

## 3. Rebuild and verify

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -Test
py tools/validate.py
py tools/release_smoke.py --manifest build/artifacts.sha256
```

`build.ps1 -Test` builds `build/RobloxPlayerBeta.dll`, `build/FormaModule.dll`, `build/forma_tests.exe` and runs the 38-test suite. `nmake all fuzz` (from a vcvars64 shell) also builds `build/forma_fuzz.exe`.

## 4. Deploy

Copy to the version folder (`%LOCALAPPDATA%\Roblox\Versions\version-<hash>`):

- `build/RobloxPlayerBeta.dll` → `RobloxPlayerBeta.dll` (back up the stock file first)
- `build/FormaModule.dll` → `FormaModule.dll`
- `forma.ini` → `forma.ini` with `module_dll = FormaModule.dll`

Production `forma.ini` keeps `stealth = true` and `debug_log = false`.

## Notes

- `retarget.ps1` accepts a dump folder, a decrypted `RobloxPlayerBeta.exe`, or a `payload.bin`.
- The adaptive resolver (`src/resolver.cpp`) discovers runtime offsets from the live image; the profile constants are verified fallbacks, so a `.text` head drift is logged rather than rejected.
- `tools/update_from_client.py` is the Credoxy-free replacement for the old profile-update flow.
