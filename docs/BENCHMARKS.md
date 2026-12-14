# Windows performance: BinaryFacet and Detect It Easy

This report separates **console work**, **desktop responsiveness**, **YARA engine calls**, and **memory and package size**. All results are from one Windows x64 machine. A ratio for one command is not an application-wide speedup.

## Optimized CLI: what changed

The optimized CLI matched DiE's exit code and both output streams in **24/24 signature-suite rounds** and **96/96 analysis pairs**. It finished sooner than DiE in every one of those comparisons. That did not always mean lower memory use or an improvement over the initial BinaryFacet build.

Below, **initial / new** divides BinaryFacet's earlier elapsed median by its newer median. **DiE / new** uses the DiE median from the same run as the new build. Ratios above 1 favor the newer build. The last two columns show how BinaryFacet's median peak working set and private commit changed, in MiB. Output equality is checked **within each run**. Each suite uses a fresh temporary directory; metadata or file paths can differ across runs even for the same input bytes.

### Signatures: three builds in rotation

[Three-way timing and output checks](bench-data/signatures-optimized.json)

One untimed check, then three rounds per case, rotating the order of DiE, initial BinaryFacet and optimized BinaryFacet. All 72 timed processes used identical inputs and options within each case. This reruns the initial binary, so its numbers differ from the five-pair baseline below. `nested` adds a 205,658-byte ZIP containing PNG, ZIP, PE32 and JPEG data, scanned with `-Aj`. `info_pe32` remains a metadata control.

| Case | Initial BF ms | New BF ms | Initial / new | Paired DiE ms | DiE / new | New quicker vs DiE | BF peak WS MiB | BF peak commit MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `info_pe32` | 12.98 | 12.34 | 1.05× | 20.11 | 1.63× | 3/3 | 5.74 → 5.72 | 1.30 → 1.30 |
| `text` | 390.69 | 305.17 | 1.28× | 518.04 | 1.70× | 3/3 | 69.94 → 50.58 | 63.73 → 43.50 |
| `pe32` | 261.05 | 267.39 | 0.98× | 462.16 | 1.73× | 3/3 | 26.83 → 26.90 | 18.14 → 18.28 |
| `elf64` | 34.10 | 33.51 | 1.02× | 378.34 | 11.29× | 3/3 | 13.46 → 13.53 | 5.38 → 5.35 |
| `png` | 25.66 | 24.95 | 1.03× | 376.79 | 15.10× | 3/3 | 11.79 → 11.82 | 4.05 → 4.03 |
| `nested` | 291.48 | 296.13 | 0.98× | 475.74 | 1.61× | 3/3 | 27.73 → 27.77 | 19.01 → 19.09 |
| `batch6` | 451.27 | 354.57 | 1.27× | 619.88 | 1.75× | 3/3 | 85.09 → 63.56 | 78.63 → 56.14 |
| `binary6` | 967.29 | 695.25 | 1.39× | 1206.24 | 1.73× | 3/3 | 181.99 → 116.79 | 181.97 → 113.05 |

Six of eight median times fell. PE32 rose 2.4% and the nested archive rose 1.6%, both small differences for three rounds. In `binary6`, peak working set fell by about 65 MiB between BinaryFacet builds, but still exceeded DiE's **44.09 MiB**. The optimized build used **2,031 ms of CPU vs 1,188 ms** for DiE in that case, despite taking less elapsed time.

### Metadata, entropy and hashes: two paired sessions

[Optimized build and its DiE control](bench-data/analysis-optimized.json) · [Initial build and its DiE control](bench-data/analysis-baseline.json)

Each build ran separately against DiE with the same input hashes, command options and eight alternating pairs per case. **Initial / new** therefore compares different sessions, not paired old/new launches. Eleven of twelve BinaryFacet medians fell. PE32 metadata was 0.67 ms slower in the later session.

| Case | Initial BF ms | New BF ms | Initial / new | Paired DiE ms | DiE / new | New quicker vs DiE | BF peak WS MiB | BF peak commit MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `pe32_info` | 13.68 | 14.35 | 0.95× | 24.10 | 1.68× | 8/8 | 5.74 → 5.72 | 1.31 → 1.30 |
| `pe64_info` | 14.16 | 13.98 | 1.01× | 22.69 | 1.62× | 8/8 | 5.73 → 5.71 | 1.30 → 1.30 |
| `elf64_info` | 13.95 | 13.16 | 1.06× | 21.25 | 1.61× | 8/8 | 5.70 → 5.69 | 1.31 → 1.30 |
| `pattern32_info` | 45.31 | 12.39 | 3.66× | 20.17 | 1.63× | 8/8 | 70.34 → 5.81 | 98.53 → 1.42 |
| `pattern1_entropy` | 15.30 | 14.33 | 1.07× | 26.82 | 1.87× | 8/8 | 8.29 → 5.64 | 5.34 → 1.54 |
| `pattern32_entropy` | 53.88 | 27.49 | 1.96× | 81.33 | 2.96× | 8/8 | 70.29 → 5.64 | 98.54 → 1.53 |
| `zero32_entropy` | 51.81 | 25.35 | 2.04× | 77.19 | 3.04× | 8/8 | 70.27 → 5.63 | 98.52 → 1.53 |
| `varied32_entropy` | 54.81 | 25.64 | 2.14× | 77.05 | 3.00× | 8/8 | 70.29 → 5.65 | 98.55 → 1.54 |
| `pattern1_hash` | 21.26 | 19.27 | 1.10× | 46.89 | 2.43× | 8/8 | 8.36 → 6.34 | 5.35 → 2.30 |
| `pattern32_hash` | 145.16 | 114.46 | 1.27× | 887.86 | 7.76× | 8/8 | 70.36 → 37.44 | 98.52 → 33.45 |
| `pattern1_sha256` | 20.89 | 13.59 | 1.54× | 27.30 | 2.01× | 8/8 | 8.36 → 6.27 | 5.33 → 2.32 |
| `pattern32_sha256` | 127.84 | 39.79 | 3.21× | 210.13 | 5.28× | 8/8 | 70.35 → 37.27 | 98.52 → 33.37 |

On the 32 MiB pattern, the information request used **5.81 MiB** of peak working set, down from **70.34 MiB**. All seven hashes took **114.46 ms** versus **887.86 ms** for DiE. The latter still used less peak working set (**11.92 MiB** vs **37.44 MiB**) and less peak private commit (**2.57 MiB** vs **33.45 MiB**). The version-only and package measurements below cover the initial build, not this optimized CLI.

## Optimized desktop: from launch to usable controls

[Paired desktop sample](bench-data/gui-optimized.json)

These are independent sessions against DiE with identical inputs and settings, not alternating old/new BinaryFacet launches. Each row is measured **from process launch**, not from the previous row. Four pairs per input followed one warm-up pair. No file was opened for the empty case.

| Input | Milestone | Initial BF ms | New BF ms | Initial / new | Paired DiE ms | DiE / new | New quicker vs DiE |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Binary, 1 KiB | Main visible | 233.50 | 229.04 | 1.02× | 365.63 | 1.60× | 4/4 |
| Binary, 1 KiB | Main responsive | 260.57 | 256.28 | 1.02× | 376.12 | 1.47× | 4/4 |
| Binary, 1 KiB | Hex responsive | 806.83 | 489.83 | 1.65× | 546.91 | 1.12× | 3/4 |
| Binary, 1 KiB | Inspector responsive | 838.75 | 515.54 | 1.63× | 572.16 | 1.11× | 4/4 |
| Binary, 16 MiB | Main visible | 235.21 | 245.34 | 0.96× | 371.36 | 1.51× | 4/4 |
| Binary, 16 MiB | Main responsive | 260.91 | 357.00 | 0.73× | 383.41 | 1.07× | 4/4 |
| Binary, 16 MiB | Hex responsive | 936.58 | 634.59 | 1.48× | 550.40 | 0.87× | 0/4 |
| Binary, 16 MiB | Inspector responsive | 983.14 | 664.27 | 1.48× | 581.40 | 0.88× | 0/4 |
| No file | Main visible | 242.53 | 219.59 | 1.10× | 366.77 | 1.67× | 4/4 |
| No file | Main responsive | 270.52 | 285.07 | 0.95× | 370.62 | 1.30× | 4/4 |
| PE32, 1 KiB | Main visible | 242.00 | 235.01 | 1.03× | 367.74 | 1.56× | 4/4 |
| PE32, 1 KiB | Main responsive | 270.38 | 265.05 | 1.02× | 385.47 | 1.45× | 4/4 |
| PE32, 1 KiB | Hex responsive | 762.76 | 540.26 | 1.41× | 561.27 | 1.04× | 3/4 |
| PE32, 1 KiB | Inspector responsive | 795.72 | 571.91 | 1.39× | 585.58 | 1.02× | 3/4 |

The new window responded first in all 16 main-window pairs, but reaching Hex first was a different test: **6 of 12** pairs favored BinaryFacet. Its Hex and nested Inspector medians improved over the initial build on all three files. On 16 MiB, the main response was later than in the initial build and both tools still opened later than DiE in every pair. At the Hex milestone on that file, median cumulative CPU was **1,367 ms for BinaryFacet vs 680 ms for DiE**.

The first responding window does not mean the scan is complete. A 50 ms retry interval limits the precision of small differences such as the 21 ms PE32 Hex gap. See the initial desktop section for window checks and pilot exclusions.

## Initial build at a glance

The initial BinaryFacet release build had lower median elapsed time on the six signature workloads and 11 of 12 analysis workloads below. It also exposed two important costs:

- On the 32 MiB pattern, computing all seven hashes took **145.16 ms vs 918.02 ms** for DiE, but asking only for file information took **45.31 ms vs 23.27 ms**. The information request used a median peak working set of **70.34 vs 11.91 MiB**.
- The desktop main window responded earlier, but **Advanced → Hex** responded later in all 12 loaded-file pairs. A responsive main window did not establish that the inspection tools were ready.

The initial paired CLI runs compared the actual exit status, stdout and stderr. All **35 signature-suite pairs** (including five metadata-only controls) and **96 analysis pairs** matched the reference on those outputs. The two suites both include a PE32 information control; the 131 pairs are **not** 131 distinct inputs. The version command, GUI and YARA checks use different criteria and are not included in that count.

### Reading the tables

- **BF** = BinaryFacet. Times are medians in milliseconds unless marked otherwise. **DiE / BF** divides the two elapsed medians. Above 1 means BinaryFacet was quicker; below 1 means DiE was quicker. **BF quicker** counts individual pairs where BinaryFacet had lower elapsed time.
- Paired resource columns list **DiE / BinaryFacet**. Peak WS is the process's peak resident working set, including shared pages. Peak commit is Windows' high-water mark for private committed memory. They are different measures; neither is the unpacked size or the amount read from disk.
- CPU is cumulative kernel plus user time. Threads may run in parallel, so CPU time may exceed elapsed time. The observed Windows CPU counter often advances in 15.625 ms steps. A zero is below useful resolution, not zero work. One MiB is 1,048,576 bytes.
- Launch order alternated or rotated within a suite. There was no page-cache flush, forced process priority or discarded timed outlier. The sample counts are small; raw observations, input hashes and output digests are linked below. See [process counters, timing boundaries and reproducibility limits](bench-methodology.md).

## Initial build: CLI signature scanning

[Measured pairs and fixture hashes](bench-data/signatures-baseline.json) · [Runner](../tools/signature_paired_bench.py)

Both CLIs were given the **same curated database** via `-D`, not their different default rule sets. Each case had an untimed check, then five paired launches. Every timed invocation was a new process. Timings include startup, file input, matching, JSON output and exit. `info_pe32` is an information-only control (`-ij`); the other rows use `-j`.

| Case | DiE ms | BF ms | DiE / BF | BF quicker | CPU ms | Peak WS MiB | Peak commit MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `info_pe32` | 22.58 | 13.94 | 1.62× | 5/5 | 15.6 / 0.0 | 11.64 / 5.74 | 2.48 / 1.30 |
| `text` | 575.42 | 466.86 | 1.23× | 4/5 | 546.9 / 500.0 | 43.25 / 69.85 | 32.53 / 63.77 |
| `pe32` | 488.11 | 291.33 | 1.68× | 5/5 | 468.8 / 375.0 | 43.10 / 26.75 | 32.61 / 18.11 |
| `elf64` | 389.25 | 36.09 | 10.78× | 5/5 | 375.0 / 31.3 | 26.76 / 13.50 | 16.32 / 5.39 |
| `png` | 393.43 | 26.45 | 14.87× | 5/5 | 390.6 / 15.6 | 26.86 / 11.86 | 16.07 / 4.08 |
| `batch6` | 657.28 | 517.65 | 1.27× | 5/5 | 640.6 / 906.3 | 43.59 / 86.88 | 32.63 / 80.30 |
| `binary6` | 1313.84 | 1196.10 | 1.10× | 5/5 | 1296.9 / 3453.1 | 44.11 / 185.75 | 33.52 / 184.36 |

- The small fixtures were 212-byte text, a 1 KiB data-only PE32, a 64-byte ELF64 and a 26,129-byte PNG. A short elapsed time on a tiny file does not establish sustained throughput.
- `batch6` sends text, PE32, ELF64, PNG, JPEG and ZIP to one process. `binary6` sends text, RTF, UTF-16 text, XML, JSON and GIF to one process. They are not six separate launches.
- For `binary6` the initial build reduced median elapsed time by about 9%, while peak WS rose from 44.11 to 185.75 MiB and CPU time rose from about 1.30 to 3.45 seconds. This is a latency/resource tradeoff, not a general efficiency win.

## Initial build: metadata, entropy and hashes

[Measured pairs and fixture hashes](bench-data/analysis-baseline.json) · [Runner](../tools/analysis_paired_bench.py)

One untimed warm-up and eight alternating pairs per case. The controls validate file length, entropy bounds and covered length, and digest count plus SHA-256 against Python's `hashlib` as applicable. `_info` uses `-ij`, `_entropy` uses `-ej`, `_hash` uses `-jS Hash` (all seven digests), and `_sha256` uses `-jS Hash#SHA256`. These are end-to-end CLI commands, not isolated implementations of individual hash functions.

| Case | DiE ms | BF ms | DiE / BF | BF quicker | CPU ms | Peak WS MiB | Peak commit MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `pe32_info` | 21.52 | 13.68 | 1.57× | 8/8 | 23.4 / 0.0 | 11.66 / 5.74 | 2.49 / 1.31 |
| `pe64_info` | 24.52 | 14.16 | 1.73× | 8/8 | 15.6 / 0.0 | 11.64 / 5.73 | 2.48 / 1.30 |
| `elf64_info` | 22.06 | 13.95 | 1.58× | 8/8 | 15.6 / 0.0 | 11.57 / 5.70 | 2.48 / 1.31 |
| `pattern32_info` | 23.27 | 45.31 | 0.51× | 0/8 | 15.6 / 31.3 | 11.91 / 70.34 | 2.57 / 98.53 |
| `pattern1_entropy` | 24.03 | 15.30 | 1.57× | 8/8 | 15.6 / 15.6 | 11.98 / 8.29 | 2.57 / 5.34 |
| `pattern32_entropy` | 82.59 | 53.88 | 1.53× | 8/8 | 78.1 / 46.9 | 11.96 / 70.29 | 2.56 / 98.54 |
| `zero32_entropy` | 82.26 | 51.81 | 1.59× | 8/8 | 85.9 / 46.9 | 11.95 / 70.27 | 2.56 / 98.52 |
| `varied32_entropy` | 88.86 | 54.81 | 1.62× | 8/8 | 93.8 / 46.9 | 11.96 / 70.29 | 2.57 / 98.55 |
| `pattern1_hash` | 49.91 | 21.26 | 2.35× | 8/8 | 39.1 / 15.6 | 11.92 / 8.36 | 2.56 / 5.35 |
| `pattern32_hash` | 918.02 | 145.16 | 6.32× | 8/8 | 906.3 / 250.0 | 11.93 / 70.36 | 2.56 / 98.52 |
| `pattern1_sha256` | 27.67 | 20.89 | 1.32× | 8/8 | 15.6 / 15.6 | 11.92 / 8.36 | 2.56 / 5.33 |
| `pattern32_sha256` | 215.42 | 127.84 | 1.69× | 8/8 | 203.1 / 234.4 | 11.92 / 70.35 | 2.56 / 98.52 |

`pattern1` and `pattern32` repeat byte values 0 through 255 to 1 MiB and 32 MiB. `zero32` is all zeros. `varied32` is deterministic SHAKE-256 output, not a sampled user file. The generated PE files contain only data; the ELF is a relocatable header with no machine code.

## Initial build: desktop responsiveness

[Empty window](bench-data/gui-empty-baseline.json) · [Loaded files](bench-data/gui-loaded-baseline.json) · [Runner](../tools/gui_paired_latency.py)

Each case had one warm-up pair and four measured pairs using fresh processes and profiles. The harness used an isolated Windows desktop at 96 DPI, with Advanced mode and scan-on-open enabled, the same database, and the same generated input. **All of these times start at process launch.** They are not sequential durations to add together.

| Input | Milestone | DiE ms | BF ms | DiE / BF | BF quicker | CPU ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| No file | Main visible | 406.80 | 242.53 | 1.68× | 4/4 | — |
| No file | Main responsive | 411.64 | 270.52 | 1.52× | 4/4 | 367.2 / 335.9 |
| Binary, 1 KiB | Main visible | 384.80 | 233.50 | 1.65× | 4/4 | — |
| Binary, 1 KiB | Main responsive | 393.66 | 260.57 | 1.51× | 4/4 | 382.8 / 445.3 |
| Binary, 1 KiB | Hex responsive | 573.45 | 806.83 | 0.71× | 0/4 | 640.6 / 1242.2 |
| Binary, 1 KiB | Inspector responsive | 595.86 | 838.75 | 0.71× | 0/4 | 734.4 / 1265.6 |
| Binary, 16 MiB | Main visible | 423.89 | 235.21 | 1.80× | 4/4 | — |
| Binary, 16 MiB | Main responsive | 435.36 | 260.91 | 1.67× | 4/4 | 414.1 / 492.2 |
| Binary, 16 MiB | Hex responsive | 576.88 | 936.58 | 0.62× | 0/4 | 601.6 / 1695.3 |
| Binary, 16 MiB | Inspector responsive | 648.89 | 983.14 | 0.66× | 0/4 | 796.9 / 1726.6 |
| PE32, 1 KiB | Main visible | 415.29 | 242.00 | 1.72× | 4/4 | — |
| PE32, 1 KiB | Main responsive | 433.90 | 270.38 | 1.60× | 4/4 | 382.8 / 523.4 |
| PE32, 1 KiB | Hex responsive | 637.96 | 762.76 | 0.84× | 0/4 | 765.6 / 1257.8 |
| PE32, 1 KiB | Inspector responsive | 664.87 | 795.72 | 0.84× | 0/4 | 828.1 / 1281.3 |

- **Main visible:** the first visible 942 × 500 application window. **Main responsive:** the first enabled main window replying to a Windows message. Neither verifies scan completion or the first fully drawn frame.
- **Hex responsive:** the real Advanced control opens the expected responding modal child. **Inspector responsive:** the nested 640 × 540 Inspector opens and responds. These include startup, readiness, message handling and input retry delays. They do not measure text correctness, frame rate or pixel parity.
- The harness checked its own windows every 2 ms and retried the loaded-file action at intervals of at least 50 ms, alternating the click position by one pixel. The initial loaded-file pilot did not reliably accept repeated clicks at the same coordinate, and a separate one-shot reopen probe was unreliable. Neither is scored. The empty-window case was completed before the failed loaded-file pilot and needs no clicks. The loaded table uses only the subsequent complete paired run. No physical Alt+Tab or reopen latency is claimed.

## Initial build: YARA engine calls

[Timed pairs and ordered-record checks](bench-data/yara-engine.json) · [Runner](../tools/yara_formats_compare.py)

The pinned `diec.exe` does not expose a YARA switch. This is a separate **in-memory engine test**, not a DiE GUI or end-to-end CLI comparison. The reference was classic YARA 4.5.2 from the pinned XYara source. BinaryFacet used YARA-X 1.24.0. Both implementations used the same [16 public format rules](../resources/yara-default/formats.yar). Eight paired rounds alternated launch order. First compilation includes engine setup and reading the rule file; the warm scans follow an untimed pass and reuse the compiled rules.

| Measurement | Classic YARA | BinaryFacet | Classic / BF | BF quicker |
| --- | ---: | ---: | ---: | ---: |
| First rule compilation, ms | 0.59440 | 6.68755 | 0.09× | 0/8 |
| Warm 1 KiB, µs/file | 60.38184 | 20.09126 | 3.01× | 8/8 |
| Warm 4 × 4 MiB, ms/batch | 24.30155 | 0.95665 | 25.40× | 8/8 |

The Rust engine took **11.25 times as long to initialize and compile** in this test. Warm scan times were lower. For the small case, 32 files × 32 passes gave 1,024 scans per round. Each large batch used four generated 4 MiB inputs: repeated text, deterministic noise, data with a PDF header, and data with RIFF and tar markers. Both engines counted hits and hashed match locations. Rust also built its owned report. Neither timer included process launch, fixture reads or JSON serialization. This is a small, format-specific workload, not a result for unrelated rule packs.

A separate, untimed CLI check compared full ordered records on **36/36 fixtures** with no differences, 19 matches and 21 pattern locations. It does not establish parity for the original beta's bundled rules or custom rule sets.

## Initial build: launch and distribution costs

[Process samples and package inventories](bench-data/resources-baseline.json) · [Runner](../tools/bench_resources.py)

`--version` isolates a minimal console invocation. Two unscored warm-up pairs preceded 30 measured pairs. The return code was zero, stderr was empty and both reported `4.1.0` with the respective product's name. This is semantic equivalence, not byte-identical output. Every measured pair favored BinaryFacet for elapsed time. The slowest DiE sample (129.50 ms) is retained.

| Version-only metric | DiE | BF |
| --- | ---: | ---: |
| Elapsed median, ms | 18.886 | 13.170 |
| Elapsed p10 to p90, ms | 18.232 to 21.386 | 12.648 to 14.197 |
| Median peak working set, MiB | 10.902 | 5.238 |
| Median peak private commit, MiB | 2.438 | 1.254 |
| Median page faults (soft and hard) | 2944.5 | 1406.0 |

| Package component | DiE bytes | BF bytes |
| --- | ---: | ---: |
| GUI | 20,314,624 | 58,174,464 |
| CLI | 8,132,096 | 37,706,752 |
| Updater | 161,792 | 9,463,808 |
| Lite | 8,213,504 | Not bundled |
| Bundled DLLs | 30,685,000 | None |
| All executables and bundled DLLs | 67,507,016 | 105,345,024 |
| All files, including data and notices | 85,855,824 (3,548 files) | 113,055,269 (2,895 files) |

The initial runtime occupied **31.7% more logical bytes**, even counting the reference's separate Qt libraries. These are unpacked files, not download bytes, allocated disk blocks or required resident memory. The reference has a separate Lite launcher, while BinaryFacet does not. The packages have different resources and YARA rules. The BinaryFacet inventory included a 2,224-byte banner; see the [inventory notes](bench-methodology.md).

## Test system and artifact identities

AMD Ryzen 5 5600X, 12 logical processors, 15.93 GiB OS-visible memory, Windows x64 build 26300, CPython 3.15 x64. The reference is the [DiE 4.1.0 Windows beta](https://github.com/horsicq/DIE-engine/releases/tag/Beta), asset 872470358. Beta downloads can be replaced: the SHA-256, not the filename or tag, identifies the tested file.

| Artifact | SHA-256 |
| --- | --- |
| DiE reference ZIP | `e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186` |
| die-update.exe | `2e93eb6503d3c92c164a649fec1a890901850dd0f55013927f343dbfe448cfb0` |
| die.exe | `dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef` |
| diec.exe | `b4b4ae5a1ad3d896f31a637858fcde12f7f2c717fc0501a8b27c02564106b2e2` |
| diel.exe | `4823b898e68ef0eb0d823c0812ae83bf684e671cddeaf97edd7637d51543f437` |
| Initial BinaryFacet.exe | `f0e9cb2fa8637dd62a22073dc6d516a9f673e8705a13fa44afae3ac4e3715806` |
| Initial binaryfacet-cli.exe | `66308bfc4bb87eb4dd9cd0bc1e5c40115c2583454a44d4902decaef69c948aba` |
| Initial binaryfacet-update.exe | `6cd75c41377c079ba78711860a709217dfcf6a0c412ff42e14ef7592d7a68603` |
| Curated db (2,844 files) | `111e3f5b45fdd0cd27b7ed19a0214fd7029ca844449194bca4f736de93e4db3d` |
| db_custom (1 file) | `edca93921189b2a32ab3dbaa81ae2b88678ab66808e4f70ed9958c54e0e44c97` |
| Optimized CLI (both suites) | `8c6c0ff8523083d5c370968500b48190a707b7706595e3655d82bcaae866fa43` |
| Classic YARA timing helper | `db0148cddbac07a5c7089cbe8d7a5829786d70cc653aa28d872fcf327eebea71` |
| Rust YARA timing helper | `c11ffe0558638bf80e17a3a68e00dac5a02f33bee0e17268206dc6fbe87f086c` |
| Optimized GUI | `159d6d8492c765b6217911defbc46d8713a35367f72e721008e2ec999a114a00` |

The CLI comparison used a single public DiE-JS database, not the stock beta's complete rule distribution. The GUI also verified `db_custom`. Package hashes and database hashes have different meanings; the latter identify a sorted manifest of file digests. The measured startup, CLI and GUI workloads do not establish engine equivalence on arbitrary inputs. See [rule provenance](RULES.md) and [compatibility limitations](COMPATIBILITY.md).

## Reproduce the comparisons

Use the repository root in PowerShell, CPython 3.12+ x64, and a trusted release build. Obtain the exact reference ZIP separately and keep the original filename under `tools/reference`. The benchmark scripts do not download it. Build first, then run one suite at a time without compiling in parallel. Do not execute any test input.

The examples use a sibling unpacked runtime directory. The GUI runner accepts that directory or a release GUI inside the project. Verify the origin of the binaries first. For the recorded baseline the file hashes must match the table; measuring your own trusted build produces a new result, not a reconstruction of those exact executables.

```powershell
$zip = "tools/reference/die_win64_4.1.0.zip"
$pkg = "../binaryfacet-windows-x64"
$cli = "$pkg/binaryfacet-cli.exe"
$gui = "$pkg/BinaryFacet.exe"
$cliHash = (Get-FileHash -Algorithm SHA256 $cli).Hash.ToLowerInvariant()
$guiHash = (Get-FileHash -Algorithm SHA256 $gui).Hash.ToLowerInvariant()
New-Item -ItemType Directory -Force target | Out-Null

python -I -B tools/bench_resources.py --package $pkg --reference $zip --cli-sha256 $cliHash --label version01 --pairs 30
python -I -B tools/signature_paired_bench.py --exe $cli --reference-zip $zip --source ../Detect-It-Easy-master --repeat 5 --label sig01 --case info_pe32 --case text --case pe32 --case elf64 --case png --case batch6 --case binary6
python -I -B tools/analysis_paired_bench.py --exe $cli --sha256 $cliHash --reference-zip $zip --phase run01 --repeat 8 --output target/analysis-run01.json
python -I -B tools/gui_paired_latency.py --reference $zip --exe $gui --sha256 $guiHash --label guiEmpty01 --repeat 4 --case empty
python -I -B tools/gui_paired_latency.py --reference $zip --exe $gui --sha256 $guiHash --label guiLoaded01 --repeat 4 --case binary --case pe32 --case binary16m
```

The optional `--source` tree supplies `docs/logo_text.png` and `docs/preview.jpg` from [the pinned upstream revision](https://github.com/horsicq/Detect-It-Easy/tree/fee4b3d2be53fae7703ec64831b9102362f840fe). Their bytes are checked. Without it, remove `--source` and any `--case` options that require the images (`png`, `batch6`, `nested`); the resulting suite is smaller. The initial seven-case command excludes the later `nested` addition.

Results go to `tools/results/bench/resources-version01.json`, `target/signature-bench/sig01.json`, the specified analysis path, and `tools/results/bench/gui-pairs-*.json`. Use fresh labels and output paths. The evidence here was sanitized to remove local paths and raw streams; output hashes, timings and counters are preserved.

### Compare builds

For the three-way signature run, keep the initial CLI as `$cli` and supply the newer CLI as `$newCli`. For analysis, pair each build separately with DiE.

```powershell
$newCli = "target/release/binaryfacet.exe"
$newCliHash = (Get-FileHash -Algorithm SHA256 $newCli).Hash.ToLowerInvariant()
python -I -B tools/signature_paired_bench.py --exe $cli --candidate $newCli --reference-zip $zip --source ../Detect-It-Easy-master --repeat 3 --label sig02
python -I -B tools/analysis_paired_bench.py --exe $newCli --sha256 $newCliHash --reference-zip $zip --phase optimized --repeat 8 --output target/analysis-optimized.json
$newGui = "target/release/binaryfacet-gui.exe"
$newGuiHash = (Get-FileHash -Algorithm SHA256 $newGui).Hash.ToLowerInvariant()
python -I -B tools/gui_paired_latency.py --reference $zip --exe $newGui --sha256 $newGuiHash --label guiNew01 --repeat 4 --case binary --case pe32 --case binary16m --case empty
```

### YARA prerequisites and commands

Use CMake, MSVC and the pinned [XYara source archive](https://codeload.github.com/horsicq/XYara/zip/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d) stored here as `tools/reference/xyara.zip`. The SHA-256 must be `83be82e30ffba08e5c8034ac2eeb9263378aa907e8a1fe6194c663db99415dfd`. The first two commands prepare test-only executables before timing. A zero-round run checks results without measuring performance.

```powershell
python -I -B tools/yara_formats_compare.py --prepare-classic tools/reference/xyara.zip
python -I -B tools/yara_formats_compare.py --prepare-rust
python -I -B tools/yara_formats_compare.py --cli $cli --rounds 8
```

The test artifacts stay under `target/yara-formats`. This engine microbenchmark is not equivalent to running two CLI programs.

## Regression check

The benchmark source refresh passed **290 Rust tests**, with no failures and 11 opt-in tests ignored. Both optimized executables in the Windows folder match the hashes of the measured builds. The updater executable was not replaced.
