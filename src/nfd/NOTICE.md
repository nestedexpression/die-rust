# Nauz File Detector source and scope

The Rust scanner embeds data from the same native NFD dependencies pinned by
[DiE-engine](https://github.com/horsicq/DIE-engine/tree/f2cc3cfcc83b9e676a2c6891ddab74a1cce91a13)
for 4.1.0. See the [native source map](../../tools/native-map.tsv) and the [MIT notice](LICENSE-NFD.txt).
The dependency chain is:

- nfd_widget bc49f5cb58a28bfdb200e5cf77d889485e4c8342 (integration)
- SpecAbstract c83572ade1b656ee6b7f22d1906028ef2f7cc303 (NFD source/data)
- XScanEngine 3555050c8943abcea606958218b269add9042d49 (labels and languages)
- Formats 1dd7191d2d982315c966bef47941a2cf9c196ea3 (binary primitives, Apple SDK tables)
- XDEX faa30c5bc7f53bc0f7f88dd2193e1f180843f275 (DEX map matching and version metadata)

## Regenerating the data

From the Rust project, use the three original source archives from
https://codeload.github.com/horsicq/REPOSITORY/zip/COMMIT and run:

```text
python src/nfd/export.py path/to/SpecAbstract-c83572ade1b656ee6b7f22d1906028ef2f7cc303.zip path/to/XScanEngine-3555050c8943abcea606958218b269add9042d49.zip
python src/nfd/export_apple.py path/to/Formats-1dd7191d2d982315c966bef47941a2cf9c196ea3.zip
```

Each importer verifies SHA-256 and commit, then reads source as text. It never
builds or runs the C++ sources. The runtime doesn't require these archives,
a network connection, the original executable, or the DiE script engine.

The runtime reads immutable table views from catalog.inc, with thread-safe
lazy parsing for signature patterns. catalog.json is the human-inspectable
export used by tests to check every generated record. apple.inc contains 261
first-match SDK lookup keys for the four supported Apple platform families.

## Scope of the port

The catalog contains 34 typed arrays (1,730 records), 15 additional DOS
banners, 897 display names, 102 language mappings and 241 Visual Studio lookup
keys. These are counts of data, not a feature-completeness measure. Retired
tables such as g_TEXT_Exp_records are retained for audit rather than enabled
as new rules. The Rust scanner handles static signatures, imports, Rich data,
resources, CLR/DEX strings, DEX map order, ZIP member metadata, Android
package signing-block IDs, Apple SDK versions, OS and compiler records,
and text, document and archive classification. NFD sorting, cancellation,
all-types JAR/APK suppression and selected deep, heuristic and verbose
branches use the shared scan settings. This does not duplicate all
upstream version heuristics, conditional suppression, ordering, specialized
container parsing, recursive extraction, or deep and heuristic options.
