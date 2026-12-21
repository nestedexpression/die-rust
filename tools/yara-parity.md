# YARA compatibility check

BinaryFacet uses **YARA-X 1.24.0** in Rust. The product does not invoke
classic libyara, a C/C++ bridge, Qt, Python or an original application binary
for its YARA work. The test-only C bridge independently calls the exact classic
libyara sources pinned by the upstream GUI. It does not import the Rust
implementation or execute the files being scanned.

## Public and local-only builds

Ordinary Cargo builds (including `--all-features`) use the original 16-rule
format identification profile in `resources/yara-default/`. They include
neither third-party database nor compiled image. The CLI and GUI can still
load a locally supplied file/folder or folder respectively, without fetching
anything. Verify a trusted public CLI via
`python -I -B tools/yara_public_smoke.py PATH_TO_CLI`.
See [public rule exclusions](../docs/RULES.md) for precise exclusions.

The two original folders, cache timings, historical comparisons and
bundled profile defaults below refer only to the **private full build**.
It requires the trusted matching folders and local build-time switch
`STRATA_LOCAL_YARA=1`. Rebuild its verified snapshots after changes to
the adapter via `python -I -B tools/yara_bake.py`. Do not distribute that
build by mistake. The ordinary public build is unaffected by those images.

## Release window and strict scan are different contracts

The stock Windows 4.1.0 release and the user-supplied newer database are
separate, byte-preserving profiles. `yara_rules_4.1.0/` contains the ZIP's
eight YARA files and `info.ini`. `yara_rules/` contains the eight supplied
rules, plus documentation and licensing.

The Rust GUI uses the supplied profile for new installations and profiles
with no configured path. **Options > Scan > YARA** selects either bundled
profile; **...** chooses a folder. A configured path is honored even when it
has compiler errors or cannot be read. Changing it while the YARA engine is
active rescans after OK. Restore Defaults chooses the supplied set; Cancel
does not alter the active scan. The CLI's `--yara-dialog` switch retains the
original beta profile unless an explicit `--yara-rules` path is provided.

The original GUI does **not** stop after a malformed root in a directory.
The release-mode directory loop presents the errors, accepts subsequent files
and retains already completed rules from the bad file. In a separate live
check of the original GUI, opening YARA on a data-only PE32 presented these
three errors on `DiE_EnhancedHeuristics_by_DosX.yar` in callback order
(the last one opens on top and is dismissed first):

1. `[182] unreferenced string "$np"`
2. `[367] unterminated regular expression`
3. `[367] syntax error, unexpected end of file, expecting '}'`

Dismissing them showed five results under `packer_compiler_signatures`:
`IsPE32`, `IsDLL`, `IsConsole`, `ImportTableIsBad`, `HasModified_DOS_Message`.
The supplied database instead showed seven results: two additional enhanced
heuristics came first, with no error dialogs. The independent release-mode
reference reproduces both outcomes.

To repeat the local GUI regression test, run
`cargo test --offline --all-features --bin binaryfacet-gui -- yara`.
For a private-desktop probe, `tools/gui_capture.py rust pe32` without any
YARA override exercises the true application default. `--legacy-yara`
validates all nine files against the pinned archive before selecting legacy
in the scratch config. `--supplied-yara` verifies and selects the independent
upstream checkout. The `--fixture-yara valid` and `--fixture-yara partial`
probes instead create disposable custom folders matching a known literal at
0x200. The latter includes a malformed neighbor. Both check that the GUI
persists the selected folder to its scratch settings on exit. None of these
switches alter user settings.

The Rust `scan_dialog` call reports diagnostics and matches together.
For the exact stock source digest only, it retains completed declarations
up to the classic parser's stop. No rule condition is repaired. Incomplete
declarations for which the classic parser reserved a slot but did not emit
a match instruction are counted for progress, not evaluated. This accounts
for the difference between **2,426 slots** and **2,424 evaluated rules**.
Matches retained from a failed root still have its namespace but no associated
source-file path, matching the original GUI's successful-file map.
Directly selecting only the erroneous file yields the diagnostics but no scan.

The [dialog callback catalog](yara-classic-diagnostics.json) holds only
per-source compiler messages. It is generated offline from the pinned
classic compiler, looked up by SHA-256 of each complete rule file before any
normalization, and independently regenerated and checked by the window test.
It has no input data, prior scan hits or verdicts. For modified rules the
dialog uses the live native compiler's diagnostics. Evaluating rules and
finding all byte positions is always performed by Rust. Custom malformed
rules need not recover identically to the older compiler.

[Release-window comparison](yara-window-baseline.json): the regular corpus
plus four additional data-only PE fixtures, including an alternate section
name and appended text. Each comparison checks all ordered error and warning
messages, rule slots and the full match records, not just totals.
The same test checks all complete declarations in order, even those which
did not match any fixture: identifiers, namespaces, source mappings, global
and private flags, tags, typed metadata and public pattern names. Across
the two profiles this is 2,424 + 10,045 declarations and 8,740 + 17,179
visible pattern names. Shared rules are counted separately for each profile.
The two stock slots without a completed condition are accounted for separately.
This checks compiler-visible structure, not every possible condition outcome.

| Untouched source profile | Inputs | Slots | Errors | Warnings | Matches | Locations | Differing scans |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4.1.0 Windows ZIP | 60 | 2,426 | 3 | 16 | 76 | 32 | 0 |
| Supplied source | 60 | 10,045 | 0 | 117 | 96 | 32 | 0 |

## Strict engine comparison

[Recorded comparison](yara-baseline.json) on Windows, with 56 inert inputs
per compilable suite. Counts below include repeated hits across files.

| Profile | Compiled rules | Scans | Match records | Pattern locations | Differing scans |
| --- | ---: | ---: | ---: | ---: | ---: |
| Supplied source, unmodified | 10,045 | 56 | 62 | 32 | 0 |
| Original Windows 4.1.0 ZIP | Strict validation rejects | 0 | n/a | n/a | n/a |
| Temporary 4.1.0 test repair | 2,443 | 56 | 62 | 32 | 0 |
| Independent probes | 21 | 56 | 89 | 773 | 0 |

The 168 successful paired scans are **not a proof of universal equivalence**.
The comparison covers each compiled rule count and every returned match,
in order: namespace, relative source mapping, identifier, ordered tags,
typed ordered metadata (including duplicate keys), visible pattern names,
file offsets, lengths and truncation flags. It is intentionally stricter
than the original GUI in comparing tags and metadata exposed by the engine.
The baseline stores source and input hashes, ordered hit identifiers, and a
digest of every complete per-file match list on both sides. A mismatch fails
the live comparison; it cannot be accepted by recording a new baseline.

Inputs include simple text and documents, the supplied project's two
illustrations, archives with static text, a zero-op WebAssembly module,
data-only PE/ELF/Mach-O headers, ASCII/UTF-16 word boundaries and repeated
strings. The custom probes also exercise identical rule names in distinct
namespaces, multiple filename suffixes, references between roots sharing a
base name, hidden private rules/strings, a console log condition, declaration
order, exact offsets and more than 256 occurrences of one string.

## Source and release differences

The local-only full build uses the **user-supplied**
[database revision](https://github.com/horsicq/Detect-It-Easy/tree/fee4b3d2be53fae7703ec64831b9102362f840fe/yara_rules).
All eight `.yar` files must be byte-identical to it. Its `peid.yar` is absent
from the older release; that release has `DosX_Heuristic.yar` instead.
The seven shared filenames have different SHA-256 values.

The Windows ZIP's `DiE_EnhancedHeuristics_by_DosX.yar` declares an unused
`$np` and uses `/` where classic YARA division is `\`. The unmodified
ZIP is an **expected validation failure** for the strict test. That path
stops at the first invalid source, as required by the classic compiler's
debug assertions. The independent release-window experiment above instead
reproduces XYara's precise Release-mode directory loop on verified inputs.
Do not interpret the strict rejection as an empty result in the GUI.

The separate `release-repaired` experiment works only on a hash-checked
temporary copy of that file. It removes the unused declaration block and
changes the two division operators, as in the supplied newer database.
No installed, supplied or archived source is modified. The repaired case is
not counted as the unmodified Windows release.

## Reference implementation

* [DiE engine revision](https://github.com/horsicq/DIE-engine/tree/f2cc3cfcc83b9e676a2c6891ddab74a1cce91a13)
  and its [XYara submodule](https://github.com/horsicq/XYara/tree/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d).
* [XYara loading and scanning](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/xyara.cpp#L151-L254):
  top-level `*.yar` selection, name order, first-dot basename, a single compiler,
  matching and nonmatching callbacks with no fast mode and no reference timeout.
* [Match callback](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/xyara.cpp#L371-L431):
  rules and visible string matches, including byte offsets and lengths.
* [Version header](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/3rdparty/yara/src/include/yara/libyara.h)
  confirms libyara **4.5.2**. The build uses its vendored
  [CMake configuration](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/3rdparty/yara/CMakeLists.txt).
* [Classic scan.c](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/3rdparty/yara/src/scan.c):
  `_yr_scan_verify_re_match` passes plain flags to the forward-only wide
  callback. This explained the observed difference on a UTF-16 hex token.
  The Rust adapter handles the fixed repeated alphanumeric classes involved
  without special-casing rule names, filenames, input hashes or match records.

## Reproduce from the Rust project directory

Use Python 3.10+, CMake and a Windows C compiler, plus the normal Rust build
requirements. The comparison never fetches or installs tools. Supply:

| Input | SHA-256 |
| --- | --- |
| `tools/reference/die_win64_4.1.0.zip` | `e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186` |
| [`tools/yara-ref/xyara.zip`](https://codeload.github.com/horsicq/XYara/zip/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d) | `83be82e30ffba08e5c8034ac2eeb9263378aa907e8a1fe6194c663db99415dfd` |

The supplied `Detect-It-Easy-master` folder must be a sibling of this Rust
project. The staging script verifies both archives and refuses to replace
unexpected content. Use a clean, trusted test workspace.

```powershell
# Private parity workspace and disposable PowerShell session only
$env:STRATA_LOCAL_YARA = '1'
cargo build --locked --offline --all-features --bin binaryfacet
cargo test --locked --offline --all-features --lib yara::tests -- --nocapture
python -I tools/yara_prepare.py
python -I tools/yara_window.py
python -I tools/yara_parity.py
python -I tools/yara_custom.py
python -I tools/yara_bake.py --check
```

The window driver runs the Rust library regression directly. Its
`--record` option saves a new baseline only after comparing every fixture.
`--collect-only --write-catalog` regenerates compiler metadata, not scan
results, from both pinned profiles. The release-specific continuation is
confined to the test bridge's `--window` mode, not the native Rust program.

For the separate strict driver, to test another build of this application pass
`--exe .\binaryfacet-cli.exe`. To isolate one profile, use
`--suite master`, `--suite release-original`, `--suite release-repaired`
or `--suite probes`. See `tools/yara-ref/result-all.json` for the latest
full results. On failure, the driver writes each differing pair to the
ignored test workspace. The exit code is 0 for parity on selected inputs,
1 for observed match differences, 2 for incomplete tests or invalid setup.
`--record` refreshes the tracked baseline only after every profile passes.

## Additional custom rules and snapshot checks

The custom driver tests the legacy `entrypoint` keyword in expressions,
including undefined checks, byte reads, arithmetic, offsets and ranges. It
also tests duplicate metadata, shared namespaces, private and global rules,
and references between sources. These are inert fixtures; the two engines
scan identical bytes and the driver compares complete structured matches.
Its `--record` option only writes a new baseline after a clean comparison.

[Custom comparison](yara-custom-baseline.json): the earlier anchor-only
adapter produced nine native compiler errors on these rules. With the new
expression-based adapter all 16 declarations compiled. Across 63 data files
there were 254 matches and 1,467 locations, all identical. Together there
are 351 paired scans (120 dialog + 168 strict + 63 custom), not 351 distinct
files. The raw release's strict rejection is tested separately and contributes
no scan pairs.

See [verified profiles and timing](yara-performance.md) for regeneration,
runtime fallback conditions, and initial vs. repeated scan measurements.

## Known scope boundaries

In strict mode compiler warnings are recorded, not required to match textually or numerically.
For the master data, classic reports 117 warnings and YARA-X retains 358.
Supported modules and non-bundled syntax can differ. The Rust loader restricts
include paths, rejects excessive inputs, requests a 60-second timeout and
bounds reported evidence. The window comparison checks compiler messages, not
progress-event timing, generated UUIDs, widget rendering or GUI interaction.
The independent live GUI check described above is separate. Neither test
performs process-memory scans or executes an inspected input.
See [public rule options](../docs/RULES.md).
