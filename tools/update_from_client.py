#!/usr/bin/env python3
"""Inspect the installed Roblox client and compare it with include/profile.hpp.

This is the Credoxy-free half of the update pipeline: it reads the local
RobloxPlayerBeta.exe, extracts the profile fields the emulator validates
(image size, entry point, timestamp, .text shape, unwind count, .text head)
and reports whether the current profile still matches. When a decrypted
payload.bin is supplied it hands off to make_payload.py + gen_profile_cpp.py
so the whole retarget can run from the installed client and a local payload.

Usage:
    python tools/update_from_client.py                 # compare newest installed client
    python tools/update_from_client.py --client-dir <version-...>
    python tools/update_from_client.py --json
    python tools/update_from_client.py --payload payload.bin
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def newest_client_dir() -> Path | None:
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return None
    versions = Path(local) / "Roblox" / "Versions"
    if not versions.is_dir():
        return None
    candidates = [p for p in versions.iterdir() if p.is_dir() and (p / "RobloxPlayerBeta.exe").is_file()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: (p / "RobloxPlayerBeta.exe").stat().st_mtime)


def parse_pe(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("not a PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    timestamp = struct.unpack_from("<I", data, e_lfanew + 8)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise ValueError("not a PE32+ (x64) image")
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    sec_tbl = opt + opt_size

    sections = []
    for i in range(nsec):
        o = sec_tbl + i * 40
        name = data[o:o + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
        vsize, va, raw_size, raw = struct.unpack_from("<IIII", data, o + 8)
        sections.append({"name": name, "vsize": vsize, "va": va, "raw_size": raw_size, "raw": raw})

    text = next((s for s in sections if s["name"] == ".text"), None)
    if text is None:
        raise ValueError(".text section missing")
    pdata = next((s for s in sections if s["name"] == ".pdata"), None)
    unnamed = next((s for s in sections if s["name"] == "" and s["vsize"] > 0x10000), None)
    unwind = unnamed or pdata
    unwind_count = (unwind["vsize"] // 12) if unwind else 0
    head = data[text["raw"]:text["raw"] + 32] if text["raw"] + 32 <= len(data) else b""

    return {
        "path": str(path),
        "machine": machine,
        "timestamp": timestamp,
        "entry": entry,
        "size_of_image": size_of_image,
        "text_rva": text["va"],
        "text_vsize": text["vsize"],
        "text_raw": text["raw"],
        "text_head": head.hex(),
        "unwind_rva": unwind["va"] if unwind else 0,
        "unwind_count": unwind_count,
    }


def parse_profile() -> dict[str, int | str]:
    hpp = (ROOT / "include" / "profile.hpp").read_text(encoding="utf-8")
    vals: dict[str, int | str] = {}
    for k, v in re.findall(r'inline constexpr const char\* (\w+) = "([^"]*)";', hpp):
        vals[k] = v
    for k, v in re.findall(r"inline constexpr uint32_t (\w+) = (0x[0-9A-Fa-f]+|\d+);", hpp):
        vals[k] = int(v, 0)
    m = re.search(r"TEXT_HEAD\[32\] = \{([^}]*)\}", hpp)
    if m:
        vals["TEXT_HEAD"] = bytes(int(x, 0) for x in re.findall(r"0x[0-9A-Fa-f]+|\d+", m.group(1))).hex()
    return vals


def compare(client: dict, prof: dict) -> list[tuple[str, object, object, bool]]:
    rows = [
        ("IMAGE_TIMESTAMP", f"0x{client['timestamp']:08X}", f"0x{int(prof.get('IMAGE_TIMESTAMP', 0)):08X}",
         client["timestamp"] == prof.get("IMAGE_TIMESTAMP")),
        ("IMAGE_SIZE", f"0x{client['size_of_image']:08X}", f"0x{int(prof.get('IMAGE_SIZE', 0)):08X}",
         client["size_of_image"] == prof.get("IMAGE_SIZE")),
        ("ORIGINAL_ENTRY", f"0x{client['entry']:08X}", f"0x{int(prof.get('ORIGINAL_ENTRY', 0)):08X}",
         client["entry"] == prof.get("ORIGINAL_ENTRY")),
        ("TEXT_RVA", f"0x{client['text_rva']:X}", f"0x{int(prof.get('TEXT_RVA', 0)):X}",
         client["text_rva"] == prof.get("TEXT_RVA")),
        ("TEXT_VSIZE", f"0x{client['text_vsize']:X}", f"0x{int(prof.get('TEXT_VSIZE', 0)):X}",
         client["text_vsize"] == prof.get("TEXT_VSIZE")),
        ("UNWIND_COUNT", str(client["unwind_count"]), str(prof.get("UNWIND_COUNT", 0)),
         client["unwind_count"] == prof.get("UNWIND_COUNT")),
        ("TEXT_HEAD", client["text_head"][:32], str(prof.get("TEXT_HEAD", ""))[:32],
         client["text_head"][:32] == str(prof.get("TEXT_HEAD", ""))[:32]),
    ]
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="Compare the installed Roblox client with include/profile.hpp")
    ap.add_argument("--client-dir", default="", help="Roblox version folder (default: newest installed)")
    ap.add_argument("--payload", default="", help="decrypted payload.bin to retarget with")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    client_dir = Path(args.client_dir) if args.client_dir else newest_client_dir()
    if client_dir is None or not (client_dir / "RobloxPlayerBeta.exe").is_file():
        print("error: no installed Roblox client found (pass --client-dir)")
        return 1

    client = parse_pe(client_dir / "RobloxPlayerBeta.exe")
    prof = parse_profile()
    rows = compare(client, prof)
    matches = all(r[3] for r in rows)

    if args.json:
        print(json.dumps({
            "client_dir": str(client_dir),
            "client": client,
            "matches_profile": matches,
            "fields": [{"name": n, "client": c, "profile": p, "match": ok} for n, c, p, ok in rows],
        }, indent=2))
    else:
        print(f"client : {client_dir}")
        print(f"build  : {prof.get('CLIENT_BUILD', '?')} ({prof.get('CLIENT_VERSION', '?')})")
        for name, c, p, ok in rows:
            print(f"{'ok  ' if ok else 'DIFF'}   {name:<16} client={c}  profile={p}")
        print("result :", "profile matches the installed client" if matches else "client differs — retarget required")

    if args.payload:
        payload = Path(args.payload)
        if not payload.is_file():
            print(f"error: payload not found: {payload}")
            return 1
        print("==> make_payload.py")
        rc = subprocess.call([sys.executable, str(ROOT / "tools" / "make_payload.py"), str(payload)])
        if rc != 0:
            return rc
        print("==> gen_profile_cpp.py")
        rc = subprocess.call([sys.executable, str(ROOT / "tools" / "gen_profile_cpp.py"),
                              str(client_dir / "RobloxPlayerBeta.exe")])
        if rc != 0:
            return rc
        print("ok     payload + profile regenerated; run build.ps1 -Test and tools/validate.py")
        return 0

    return 0 if matches else 2


if __name__ == "__main__":
    raise SystemExit(main())
