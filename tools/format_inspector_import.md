# Advanced > Import: reproducible GUI comparison

These Windows-only checks inspect the newly built BinaryFacet GUI, not a reconstruction of its widgets. The reference is the pinned DiE 4.1.0 GUI executable SHA-256 `dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef`. Neither GUI is used as the other's runtime.

## Run from the Rust project root

Use fresh alphanumeric labels. The examples below use an instrumented debug build. Replaying a saved run omits `--exe`. Where the local Qt evidence is not already present, use `--record-qt qtA` in the same Import invocation and `--qt-label qtA` to reuse it. The sibling-panel script uses `--record-qt --qt-label qtB`.

```powershell
python -I -B tools/pe_import_fixture.py --dumpbin
python -I -B tools/format_inspector_import.py --label smokeA --case imp32 --case imp64 --case filter --exe target/debug/binaryfacet-gui.exe
python -I -B tools/format_inspector_import.py --label matrixA --group primary --group extra --group stress --exe target/debug/binaryfacet-gui.exe
python -I -B tools/format_inspector_import.py --label interactionA --group input --group workflow --group menus --exe target/debug/binaryfacet-gui.exe
python -I -B tools/format_inspector_import_companions.py --group primary --label peersA --exe target/debug/binaryfacet-gui.exe
python -I -B tools/format_inspector_import.py --label releaseA --production --case imp32 --case imp64 --exe BinaryFacet.exe
```

- The independent model checker uses the actual Rust import model. Its optional `--dumpbin` check requires English MSVC tools. The synthetic PE inputs have no executable sections, code or entry point. They are arguments to the inspectors, never launched.
- The GUI harness launches temporary copies on a nonactivated test desktop and directs narrowly scoped gestures to the test process. No network lookup, data extraction, editing, copy command or save operation is selected. It loads the file as a GUI argument, switches the genuine **Advanced** checkbox, then clicks **Import** at the position measured on the pinned 942×500 main client. No accelerated dialog route, menu shortcut or preselected startup configuration is used.
- Both apps must see the same synthetic bytes at the same path. The comparator checks the SHA-256 of both the generated fixture and binaries, the paired path, enabled windows, owner continuity, titles after the application rename, dimensions and DPI. For the instrumented build it accepts only a fresh, recorded, dimension-matched GPU image. It does not use a previous image when an action fails to generate a frame. Qt images are the actual captured clients. Window positions on the isolated desktop are not compared.
- Full-client comparisons count different RGB pixels and the mean absolute channel difference in the 0–255 range. No masking, resizing or threshold converts a mismatch to a pass. Additional rectangular measurements localize the differences at the original 1348×485 client size. The `--production` mode reports only the observable HWND state: it cannot establish the shipped client's RGB values.
- Reports and raw captured images are local test artifacts under `tools/results/gui`. A run with measured differences returns 1, an incomplete or invalid run 2, and an exact match on the measured dimensions 0. Heavy concurrent builds can cause the inactive client to miss synthetic clicks. Keep failed observations, repeat with a fresh label, and report only evidence actually captured.

## Coverage and boundaries

The primary nine fixtures cover both widths, absent directories (no child expected), mixed DLLs, named functions, ordinals, zero OriginalFirstThunk fallback and a truncated hint/name record. Three extra fixtures cover a DLL with no functions, nonzero metadata and reversed order. Two stress fixtures cover 14 libraries × 18 symbols per width, selection, wheel movement and resize.

The interaction cases include switching DLLs, Info, Back, narrow/wide layouts, header sorting in each direction, keyboard navigation, descriptor details, and the fixed Name filters `beta` and `size`. The latter test checks that choosing the only visible DLL also changes the bottom table without a click. Context-menu tests open the submenu but stop before invoking a copy action. The companion module checks Hex, Memory map and Extractor via the same Advanced toolbar. Use its optional detail and popup groups for additional states.

The reference uses separate Qt menu clients, including window-shadow surfaces. An embedded egui menu or an uncaptured popup is not treated as an identical native window. A full table of matching model values is not proof of pixel identity, untested formats, file editing, or the behavior of every malformed input.

## Checked snapshot, 2026-12-13

Instrumented QA digest `6c06e1cfec3fa34592a9779e0296db04b3a42846c5fd56ba008a69a891f98fac`, against the Qt digest above, on generated fixtures only. The earlier unmodified QA baseline used `978ecff7bec4c6014c43f9da27b2e1cdd4b3a5a107f47fbeab171833a517c246`. The real application launcher was also exercised for the earlier deployed baseline in stack-only mode; the following RGB numbers refer to the instrumented build, not a byte-identical shipping binary.

| State | Full client RGB pixels different | Mean absolute channel difference / 255 |
| --- | ---: | ---: |
| PE32 initial (earlier → checked) | 40.3625% → 0.4725% | 12.22086 → 0.03015 |
| PE64 initial (earlier → checked) | 40.4144% → 0.4725% | 12.31291 → 0.03015 |
| PE32, library Name filter `beta` | 0.4798% | 0.04116 |
| PE32, function Name filter `size` | 0.4754% | 0.03883 |
| Binary Hex, initial / selected | 4.6477% / 4.6469% | 0.12369 / 0.12367 |
| Binary Memory map, initial / large | 1.9771% / 1.4050% | 0.10526 / 0.04737 |
| Binary Memory map, wide / narrow | 1.2279% / 2.6481% | 0.03993 / 0.18470 |
| Binary Extractor, initial | 2.5305% | 0.08965 |

Both initial PE clients differed at 3,089 of 653,780 pixels overall. The two measured row-body regions differed by 3 (library) and 2 (function) pixels on each initial view; both were RGB-identical after the two measured filters. All seven sibling toolbar observations produced fresh, comparable clients and matched window stacks and enabled states. No full-client RGB equality is claimed. The separate model checker matched 8,585 values across 14 inputs (46 libraries, 551 functions), including 13 well-formed MSVC cross-checks.

Local reports: `import-impbefore.json`, `import-impfinalib-imp32.json`, `import-impfinali-filter-imp64.json`, and `importcompanions-peerfinali.json`. One PE32 attempt in `import-impfinali-filter-imp32-imp64.json` did not generate the child on the busy isolated desktop. It is intentionally retained as incomplete. The PE32 result above is a fresh launch at (572,201), the same button interior, not a reused capture. The retained PE64/filter records were also validated alone. These observations measure specific gestures; they are not a claim that the entire application has parity.
