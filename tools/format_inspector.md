# Format inspector comparison

The advanced format windows are Rust views, not wrappers around Qt. All
fixtures below are generated inert data and inspected as files only.
The optional visual test harness validates a pinned build of the original
program, stages it on a private noninteractive desktop and sends clicks
only to its own test windows. Nothing opens on the user's desktop.

## Observations from the original 4.1.0 GUI

The format button is distinct from File info. At 96 DPI, the original
buttons opened the following initial pages and client sizes.

| Family | First page | Client | Tree pane width |
|---|---|---:|---:|
| PE32, PE64 | IMAGE_FILE_HEADER | 1348 x 485 | 248 |
| MSDOS | DOS_HEADER | 1258 x 429 | 207 |
| ELF | Elf_Ehdr | 1177 x 443 | 207 |
| MACH | mach_header_64 on the 64-bit object | 1217 x 426 | 207 |
| DEX | Header | 1268 x 440 | 207 |
| Binary, ZIP | Hex | 815 x 486 | 224 |

The PE tree contains IMAGE_NT_HEADERS → IMAGE_FILE_HEADER and
IMAGE_OPTIONAL_HEADER → IMAGE_DIRECTORY_ENTRIES. The NT page displays
only the four-byte signature; its child pages are separate structures.
The directory view has one address/size record per entry. Sections shows
the raw section headers and a preview of the selected section's file
contents. Its Info child instead uses relative/virtual address and
file-offset/size columns, flags and section descriptions.

ELF section and program pages are independent. Named string tables and
notes are child pages; a PT_NOTE range can be referenced by a section
and a program without conflating the two tree nodes. Raw ELF section and
program header records retain their file order, including section index
zero. Mach-O has a Commands branch, with Segments and applicable Sections
and Libraries derived from its load commands. The DEX fixture has Header and
Map items. The DOS interpretation of a PE file deliberately does not inherit
PE-specific sections, optional headers or directories.

## Navigation and verification

Header fields display offsets relative to their own structure. The lower
Hex tab displays file offsets; Strings indexes only the corresponding
range, keeping a region-relative offset and a mapped address when known.
Following a string or byte opens the full-file Hex view at the absolute
offset. Section and program tables support filter/sort, table export,
and selection. A file-backed memory-map row maps offsets to virtual and
relative virtual addresses; zero-filled virtual gaps are never treated
as on-disk bytes. Rows do not mutate source content. New-file exports
use no-overwrite writes, and multi-range dumps use neutral, generated
ZIP entry names rather than untrusted section names or paths.

```powershell
cargo test --locked --offline --all-features -j2 --bin binaryfacet-gui -- structure_checks inspector_region_is_bounded native_child_widget_layout read_only_structure_bounds search_index_full_table
cargo build --locked --offline --all-features -j2 --bin binaryfacet-gui
python -I tools/gui_capture.py reference pe32 --run-label fmt --wait 3 --step adv:0:838:78:1 --step open:0:25:200:1 --step date:0:347:135:1 --step sect:0:53:377:1 --step sectstr:0:333:245:1
python -I tools/gui_capture.py rust pe32 --advanced --exe target/debug/binaryfacet-gui.exe --require-native --run-label fmtfinal --ready-timeout 90 --wait 0.6 --await-child open --step open:0:25:200:2 --step date:0:347:135:1 --step strings:0:332:214:1 --step sect:0:53:377:1.5 --step sectstr:0:333:245:1 --step dirs:0:172:362:1 --step dos:0:77:286:1 --step memory:0:49:211:1.2
```

Testing uses `tools/results/gui` (ignored, not runtime input). For Qt
compare the captured dialog bitmap, e.g. `open-0.png`; for Rust use
`native-client-dialog-*.png` framebuffer images and the `frame_steps`
mapping in `capture.json`. A stale previous frame or a flat PrintWindow
capture is not a successful comparison.

## Verification snapshot, 2026-12-13

The focused test command above passed **7/7**, covering COFF, directory
slots, PE32 and PE64 sections, DOS interpretation, ELF32/ELF64 in both
byte orders, thin Mach-O and DEX metadata, restricted strings and filters.
The 96-DPI debug GUI probes below were separate from the unit tests:

* `rust-pe32-fmtfinal-advanced`, SHA-256 prefix `597f709044a36176`:
  seven fresh 1348 x 485 dialog frames on the generated PE32 data.
  Verified COFF, timestamp selection, Sections, section Strings,
  directory entries (including empty slots), DOS header and memory map.
  The section preview showed the fixture text at file offset 0x200,
  region offset 0 and virtual address 0x401000. The separate header
  Strings click did not yield a fresh frame on this run; it did on
  `rust-pe32-fmtcheck2-advanced` before the empty-slot fix.
* `workflows-fastfmt.json`, SHA-256 prefix `10dc673bc78412e1`:
  six matching window stacks across ELF, Mach-O and DEX, including ELF
  programs and both Notes pages. The fixture note type was 0x1357.
  Window dimensions and selected values are not pixel equality.
* The original's PE TimeDateStamp click highlighted four bytes starting
  at 0x84 in the lower preview of this fixture. The Rust inspector
  highlights the actual field at 0x88. Compared views still differ in
  focus colors, glyph rendering, column widths, clipping, and scrollbars.

## Binary shell regression (2026-12-13)

The geometry is measured in logical pixels at 96 DPI. The 224 px left
tree starts at (11,39); the adjacent four-pixel splitter leaves the
right pane starting at (239,39), with an 11 px margin at the other two
edges. This remains true at both 815 × 486 and 1363 × 653. Dragging
the splitter changes the width; window resizing does not scale it as a
fraction. Directly opening Strings is not the same history entry as
opening Hex and selecting Strings. Reload restores the **initial** route
and clears history and collapse state, keeping the same native owner and
size. Closing and reopening starts with the default size.

Shell tests cover the 15 English routes, arrow/Home/End navigation,
tree expansion, back and forward history including truncation, changed
splitter widths and reload through the real worker. The byte Signatures
page is not the script editor or the Info → Detect It Easy scan.
Search, visualization, extraction, memory mapping and other Binary
pages are dispatched independently of the executable header inspector.
The read-only restriction and no network submission by default still
apply. A selectable route does not establish parity of every tool in it.

```powershell
cargo test --locked --offline --all-features -j2 --bin binaryfacet-gui -- binary_shell_tests native_child_widget_layout structure_checks --nocapture
```

Generate the following private test captures after building the debug
GUI with the instructions above. Each run label must refer to a fresh
capture directory. The oracle is the pinned Qt build and the input is
the 1,024-byte ramp, never loaded as an executable. The comparator
requires matching fixture hashes and real client frames at the indicated
steps. It returns nonzero on missing frames or mismatched geometry,
title, selected row, foreground state, or toolbar arrow availability.
The RGB metrics cover the toolbar, tree and splitter only. Use
`gui_compare.py` for full-client images; a passing state comparison does
not mean a pixel-perfect match.

```powershell
python -I tools/gui_capture.py reference binary --run-label shell42 --ready-timeout 90 --wait 0.9 --step adv:0:838:78:0.6 --step open:0:25:200:0.6 --guard strings:Binary:815x486 --step strings:0:62:183:0.8 --step wide:0:resize:1363x653:0.7 --step back:0:78:22:0.5 --step forward:0:105:22:0.5 --step hash:0:45:168:0.6 --step up:0:key:up:0.6 --step jump:0:key:end:0.6 --step home:0:key:home:0.6 --step collapse:0:key:left:0.5 --step expand:0:key:right:0.5 --step hex:0:44:137:0.5 --step collapse2:0:22:46:0.5 --step expand2:0:22:46:0.5 --step reload:0:36:20:0.7 --step close:0:key:esc:0.7 --step reopen:0:25:200:0.6
python -I tools/gui_capture.py rust binary --advanced --exe .\target\debug\binaryfacet-gui.exe --require-native --run-label shell43 --ready-timeout 90 --wait 0.7 --step open:0:25:200:0.6 --guard strings:Binary:815x486 --await-child open --await-child strings --await-child wide --child-timeout 20 --step strings:0:62:183:0.8 --step wide:0:resize:1363x653:0.7 --step back:0:78:22:1.0 --step forward:0:105:22:1.0 --step hash:0:45:168:0.9 --step up:0:key:up:0.6 --step jump:0:key:end:0.6 --step home:0:key:home:0.6 --step collapse:0:key:left:0.5 --step expand:0:key:right:0.5 --step hex:0:44:137:0.5 --step collapse2:0:22:46:0.5 --step expand2:0:22:46:0.5 --step reload:0:36:20:0.7 --step close:0:key:esc:1.2 --step reopen:0:25:200:1.3
python -I tools/format_inspector_shell.py reference-binary-shell42 rust-binary-shell43-advanced open strings wide back forward hash

python -I tools/gui_capture.py reference binary --run-label shellreload --ready-timeout 90 --wait 0.8 --step adv:0:838:78:0.6 --step target:0:637:136:0.7 --guard wide:Binary:815x486 --step wide:0:resize:1363x653:0.6 --step hash:0:50:167:0.6 --step reload:0:34:20:1.6 --step strings:0:53:182:0.8 --step reloadstr:0:37:20:1.6 --step hex:0:53:137:0.6 --step reloadhex:0:35:20:1.6 --step collapse:0:20:47:0.6 --step rel2:0:32:18:1.6
python -I tools/gui_capture.py rust binary --advanced --exe .\target\debug\binaryfacet-gui.exe --require-native --run-label shellreload --ready-timeout 90 --wait 0.6 --step target:0:637:136:0.6 --guard wide:Binary:815x486 --await-child target --await-child wide --child-timeout 30 --step wide:0:resize:1363x653:0.6 --step hash:0:50:167:0.6 --step reload:0:34:20:1.6 --step strings:0:53:182:0.8 --step reloadstr:0:37:20:1.6 --step hex:0:53:137:0.6 --step reloadhex:0:35:20:1.6 --step collapse:0:20:47:0.6 --step rel2:0:32:18:1.6
python -I tools/format_inspector_shell.py reference-binary-shellreload rust-binary-shellreload-advanced target wide hash reload reloadstr hex reloadhex collapse rel2
```

Observed during development: `5be5d394282ce18a` retained the same
native window and 1363 × 653 size through four reloads of a directly
opened Strings window, including from Hash, Hex and a collapsed tree.
All nine fresh paired states in that workflow agreed with the pinned
selection and Back/Forward state; clicking the already-selected Strings
row did not yield a separate framebuffer and was not counted.

In the independent Hex → Strings → resize → Back → Forward → Hash
workflow (`886c06886357d3de`), all six paired selection/history states
agreed. On the enlarged Strings frame the tree differed on 28 of 135,072
pixels (RGB mean absolute error 0.00191 on a 0–255 scale), the splitter
on 0 of 2,412 pixels, and the toolbar on 141 of 53,157 pixels (0.04728).
This is a measurement of one English, 96-DPI debug build, not a general
claim about all themes, releases, or fonts. Disasm keyboard handoff
and signature-range follow were adjusted after those captures.

## Scope boundaries

* This is deliberately a read-only inspector. The original's write-enabled
  header editing and binary transformation commands are not implemented.
  The DOS stub view is a literal byte listing rather than a full 16-bit
  instruction-mode editor. Some optional directory pages expose bounded raw
  bytes and strings rather than every specialized Qt subwidget.
* Structural tables limit record counts to 8,192. An unavailable or
  malformed range cannot be opened as an arbitrary file offset. Recognized
  thin Mach-O layouts are separate from universal/fat images; legacy
  NE/LE/LX extended tables and all specialized DEX structures are not
  covered by the comparisons above.
* An inspector row action is not the same as a global scan. Search,
  visualization, extraction, library-specific commands and the standalone
  disassembler have separate implementations and coverage.
