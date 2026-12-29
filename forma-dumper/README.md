# Forma Dumper

Offline offset resolver for the Forma executor. Reads a decrypted Roblox Windows
client image, resolves RVA targets, layout offsets, struct fields, field
encoders and FFlags, and writes ready-to-include headers.

Based on the Nikky (papernikky) offset guides and codexvsberserkerxylo's
offsets work. All credit for the original research goes to them.

## Build

```powershell
cargo build --release
```

Output: `target\release\forma_dumper.exe`

## Usage

```text
forma_dumper.exe [options] <decrypted.exe> [outDir]
```

| Option | Description |
| --- | --- |
| `-h`, `--help` | Show help. |
| `-V`, `--version` | Show version. |
| `-q`, `--quiet` | Suppress progress bars. |
| `--strict` | Exit 1 if any target stays unresolved or fails verification. |
| `--out <dir>` | Write outputs straight into `<dir>` (no build subfolder). |
| `--tag <build>` | Override the build tag (default: 16-hex run from the exe name, then the `version-<hex>` parent folder). |
| `--diff <forma.json>` | Compare against a previous build's `forma.json` and write `diff.txt`. |
| `--json-only` | Write `forma.json` and `report.txt` only. |
| `--verify` | Sanity-check resolved RVAs against the image (bounds + decodability). |
| `-v`, `--verbose` | Print every target with its source and status. |
| `--list` | List every target and exit. |

With no `outDir`, output goes to `<exe folder>\forma_out\<build>\`. A positional
`outDir` gets the build tag appended; `--out` is used verbatim.

With no `<decrypted.exe>`, the newest decrypted client image found in the
current folder, the dumper folder, `Downloads` or `Desktop` is used and printed
as `auto: <path>`.

## Output

| File | Contents |
| --- | --- |
| `forma.json` | One entry per RVA target: `qual`, `rva`, `refs`, `distinct`, `confirmed`, `source`, plus layout offsets with `kind: "offset"`. |
| `offsets.hpp` | `namespace Forma` with every known offset. Unresolved entries are `0x0` and marked `// unresolved`. |
| `structs.hpp` | Struct layouts with resolved field offsets and encoder macros. |
| `fflags.hpp` | FFlag registry pointer and per-flag addresses. |
| `report.txt` | Per-source resolution breakdown, struct/enc counts, FFlag count and the full unresolved, unconfirmed and layout lists. |
| `diff.txt` | Only with `--diff`: changed, added and removed offsets against the previous build. |

## Pipeline

1. Load the image and parse PE sections (raw or memory layout).
2. Build the function table from `.pdata`.
3. Index code-to-data RIP-relative references.
4. Index anchored string references.
5. Prime string anchors with a multi-pattern scan.
6. Scan byte fingerprints.
7. Scan masked signatures, struct witnesses and field encoders.
8. Resolve targets across string, table, pattern, RTTI, signature and chain waves.
9. Write outputs.

Stages 3, 4, 6 and 7 run their scans across all available cores.

## Notes

- `confirmed` is set when a target resolves to exactly one candidate from a
  unique string anchor, an exact sorted-table match, a unique fingerprint or
  masked-signature match, an exact `.pdata` function start, a code/string
  cross-reference, or a chain whose anchor is confirmed. Layout offsets are
  confirmed the same way (unique pattern or unique signature match).
- `source` records which wave resolved the target: `string`, `table`,
  `pattern`, `rtti`, `sig`, `chain`, `layout-pat` or `layout-sig`.
- The sorted function table is matched against the expected `TSTART`/`TCOUNT`
  first; if the build moved it, the discovered table is used and entries are
  left unconfirmed.
- Chain walks reject targets outside the image, so a bad RIP-relative
  displacement cannot leak a wrapped address into the outputs.
- `--verify` rejects targets outside the image, inside the PE headers, outside
  every section, or not decodable in `.text`.
- The resolver is bounds-checked against the image and will not panic on
  truncated or packed inputs.
