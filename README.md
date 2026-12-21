<p align="center">
  <img src="assets/banner.svg" width="1040" alt="BinaryFacet — Windows-first static binary inspection in Rust">
</p>

<p align="center">
  <a href="#see-it-in-action">Demos</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#credits">Credits</a>
</p>

**BinaryFacet** is a Windows-first Rust desktop and command-line tool for identifying files and inspecting what's inside them. It reimplements workflows from [Detect It Easy (DiE)](https://github.com/horsicq/Detect-It-Easy), but it isn't an official DiE release. Files are read as data, never launched.

## See it in action

<p align="center">
  <img src="assets/inspect.gif" width="900" alt="BinaryFacet filters the imported functions of BetaCase.DLL to find BetaSize">
</p>

**Inspect a PE import table.** Select a library to see what the file imports, then follow the structure to its bytes.

<p align="center">
  <img src="assets/analyze.gif" width="900" alt="BinaryFacet maps PE sections, then shows regional entropy and file hashes">
</p>

**Explore mapped regions.** Use the file map, entropy and byte views to locate patterns in a sample. Both demos use generated data-only fixtures.

## Quick start

1. Starting with this source folder? [Build the Windows executables first](#build-from-source). If you already have the portable build, unzip it and keep `db` and `resources` alongside the executables.
2. Open **BinaryFacet.exe** and drop in a file. Choose **Advanced** to reach the format-specific inspector.
3. For scripts, use **binaryfacet-cli.exe**. No Internet connection is required for these scans.

```powershell
.\binaryfacet-cli.exe --help
.\binaryfacet-cli.exe --json -- .\sample.bin
.\binaryfacet-cli.exe --native-json --no-signatures --yara-rules .\my-rules -- .\sample.bin
```

| What you want to inspect | Where to start |
| --- | --- |
| Format, compiler, or packer signatures | Main scan and curated DiE database |
| PE headers/imports or format structure | Advanced inspector |
| Offsets, bytes, strings, or instruction decoding | Memory Map, Hex, Strings, or Disasm |
| Packed or high-entropy regions | Entropy, Visualization, and Hash |
| Known patterns in your own YARA files | **Options → Scan → YARA** |

## Benchmark

**Faster across the measured CLI suite, not across every desktop workflow.** This is a paired comparison against the Detect It Easy 4.1.0 Windows beta on one Ryzen 5 5600X Windows x64 machine. All 24 signature rounds and 96 file-analysis pairs matched exit status, stdout, and stderr. The separate version check compares product-specific output.

<p align="center">
  <img src="assets/benchmark.svg" width="1040" alt="Performance ratio plot. Eight selected comparisons include a slower 16 MiB desktop launch to Hex. The exact medians are listed in the following table.">
</p>

Ratios over **1×** favor BinaryFacet. The headline table shows the measured benchmark build unless noted.

| Workload | DiE | BinaryFacet | DiE / BinaryFacet |
| --- | ---: | ---: | ---: |
| CLI version only (initial build) | 18.9 ms | 13.2 ms | 1.43× |
| PE32 signature scan | 462.2 ms | 267.4 ms | 1.73× |
| ELF64 signature scan | 378.3 ms | 33.5 ms | 11.29× |
| PNG signature scan | 376.8 ms | 25.0 ms | 15.10× |
| Six generic binaries | 1206.2 ms | 695.2 ms | 1.73× |
| 32 MiB file info | 20.2 ms | 12.4 ms | 1.63× |
| 32 MiB entropy | 81.3 ms | 27.5 ms | 2.96× |
| 32 MiB, seven hashes | 887.9 ms | 114.5 ms | 7.76× |
| Desktop launch → Hex, 1 KiB Binary | 546.9 ms | 489.8 ms | 1.12× |
| Desktop launch → Hex, 16 MiB Binary | 550.4 ms | 634.6 ms | 0.87× |

**What changed:** 32 MiB file info dropped from **45.3 to 12.4 ms**, and peak working set dropped from **70.3 to 5.8 MiB**. The six-file generic batch went from **967 to 695 ms**. The 16 MiB desktop launch-to-Hex path improved from **937 to 635 ms**, but DiE still reached that view sooner. Large hash scans and generic batches can still use more memory than DiE.

**YARA is a separate engine test:** warmed scans were faster on the shared starter rules; first compilation was slower (**6.69 ms** for YARA-X vs **0.59 ms** for classic YARA). That result does not measure opening the YARA GUI.

[Method, raw samples, executable hashes and reproduction commands](docs/BENCHMARKS.md). CLI elapsed times include launching the process. GUI latency and YARA matcher timings are separate measurements, not combined into a headline score.

## Build from source

On Windows x64, install the Rust stable toolchain (tested with Rust 1.100.0), Visual Studio Build Tools with **Desktop development with C++**, and the Windows SDK. Run **Build BinaryFacet.cmd** from the source checkout or run:

```powershell
cargo build --release --locked --features gui --bin binaryfacet-gui
cargo build --release --locked --bin binaryfacet --bin binaryfacet-update
cargo test --locked --all-features --lib --bins -- --test-threads=1
```

`Build BinaryFacet.cmd` copies the optimized outputs to the source root as `BinaryFacet.exe`, `binaryfacet-cli.exe`, and `binaryfacet-update.exe`. If you run Cargo directly, the outputs are `binaryfacet-gui.exe`, `binaryfacet.exe`, and `binaryfacet-update.exe` in `target/release/`. The first Cargo build may download dependencies. `BINARYFACET_DATA` can point at a separate local data directory. Database updates are explicit. BinaryFacet’s source release is 0.1.0; the compatibility CLI’s `--version` reports the DiE target, 4.1.0.

## Scope and compatibility

BinaryFacet ships a curated DiE signature database and 16 starter YARA format rules, with support for your own rules. The original, mixed-license rule packs are not redistributed. Load only trusted DiE JavaScript extensions; resource limits are not a security sandbox.

The inspected file stays read-only. Signature-script debugging isn't native process debugging. Some original Qt workflows and visuals differ. See [Compatibility](docs/COMPATIBILITY.md) and [Rules](docs/RULES.md).

## Credits

Thanks to hors and [DiE](https://github.com/horsicq/Detect-It-Easy) / [DIE-engine](https://github.com/horsicq/DIE-engine) contributors. BinaryFacet's original code is [MIT-licensed](LICENSE); upstream rules and assets retain their [own notices](THIRD-PARTY-NOTICES.md).
