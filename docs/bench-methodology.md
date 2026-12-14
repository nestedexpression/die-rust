# How to reproduce the Windows benchmarks

These measurements distinguish the cost of starting the CLI, the cost of a complete scan, the memory footprint of that process, and the size of the unpacked distribution. A faster version command does not mean a faster scan, and the size of an executable is not its working set.

## Comparison contract

Use trusted, optimized Windows x64 runtime builds. Do not mix debug or screenshot-enabled builds with release timings. Record the SHA-256 of each scanner, the data actually supplied to it, and each generated input. The reference for the original comparison was the [DiE 4.1.0 Windows beta](https://github.com/horsicq/DIE-engine/releases/tag/Beta), asset 872470358. The Beta link can move. A newer upload with the same filename is not the measured archive. The reference ZIP, temporary binaries, and local paths are not part of this source distribution.

| Artifact | SHA-256 |
| --- | --- |
| DiE Windows ZIP | `e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186` |
| DiE CLI, `diec.exe` | `b4b4ae5a1ad3d896f31a637858fcde12f7f2c717fc0501a8b27c02564106b2e2` |
| DiE desktop, `die.exe` | `dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef` |
| Initial BinaryFacet 0.1.0 CLI | `66308bfc4bb87eb4dd9cd0bc1e5c40115c2583454a44d4902decaef69c948aba` |
| Initial BinaryFacet 0.1.0 desktop | `f0e9cb2fa8637dd62a22073dc6d516a9f673e8705a13fa44afae3ac4e3715806` |

The initial machine was a Windows x64 host (build 26300), AMD Ryzen 5 5600X, 12 logical processors, 15.93 GiB OS-visible RAM, CPython 3.15 x64. Benchmark suites used separate time slots. No special CPU affinity, priority changes, cache flushes, system tuning or outlier removals. Host scheduling, power states, file caches and security scanning can affect the measurements. Repeat on the deployment hardware; no cross-machine or statistical confidence guarantee is implied.

### Version-only launch and size

From the repository root in PowerShell, with 64-bit CPython 3.12+:

```powershell
python -I -B tools/bench_resources.py --package ..\binaryfacet-windows-x64 --reference .\tools\reference\die_win64_4.1.0.zip --label win01 --pairs 30
```

This command expects the initial CLI digest above. For another **trusted** build supply its independently verified 64-character hash with `--cli-sha256` and use a fresh label. Supply a clean, unpacked runtime directory, not the source tree. Add `--inventory-only` to skip process launches. The script makes no downloads. It checks the reference ZIP and both CLI hashes before launch, uses an isolated working area and profile directories, and writes `tools/results/bench/resources-<label>.json` without overwriting existing results.

1. The inventory counts regular files and their logical file lengths, **not** compressed download size, allocated disk blocks, or source size. A manifest hash binds relative paths and file content; the per-file SHA-256 list is sorted by relative POSIX-style path. All bundled runtime DLLs are counted whether or not a particular run loads them.
2. Stage only the CLI and its local runtime dependencies. One sample launches a **new process** with `--version`; there is no scan input or database operation in this case. No shell is involved. Both programs run with redirected streams and no console window. The timer starts immediately before Python's `Popen` and stops on return from `communicate`. This includes launcher overhead, loader work, argument processing, stream collection and exit, not GUI first paint or an internal function timer.
3. Require a zero exit, empty stderr and the exact expected stdout line for that product: `die 4.1.0` or `BinaryFacet 4.1.0`, followed by CRLF. The version numbers agree; the product names make the bytes different. Do not describe this as an exact-output scan.
4. Record two unscored warm-up pairs (AB then BA) and 30 measured pairs by default, alternating which product launches first. Each pair runs serially. Files are read during staging and no OS cache is purged. This is a fresh-process comparison with **warm filesystem caches**, not cold-boot latency.

### Matching scan work

Use the same generated or pinned data-only input bytes, command switches and explicit detection database for paired scans. Fixtures are data only. Do not run a fixture, time a build as a scan, count a failure as a fast sample, or compare scans that returned different results without identifying that mismatch. In particular, the two bundled YARA profiles have different contents; a common supplied rule set is necessary for a same-work YARA comparison. Signature, analysis, YARA, batch and interactive measurements are separate workloads. A single batch process is not equivalent to repeatedly starting the scanner.

The [signature records](bench-data/signatures-baseline.json) use a clean, untimed result from each scanner and then five timed, alternating pairs per case. The launch command includes `-D` with the same curated V3 database (SHA-256 `111e3f5b45fdd0cd27b7ed19a0214fd7029ca844449194bca4f736de93e4db3d`). The [analysis records](bench-data/analysis-baseline.json) use one untimed warm-up and eight alternating pairs per case. Both compare exit code, stdout and stderr with the successful reference output. Each process is fresh; six files in a batch share one process. This is intentionally different from six independent launches.

## Reading the JSON

- `schema`, `suite`, `machine`, `binaries` and `packages` identify the startup run. `warmups` and `pairs` record actual order plus the individual `die` and `binaryfacet` results. A complete report ends with `complete: true`. `summary` gives median, min/max, nearest-rank p10/p90 and paired differences. Signed differences are BinaryFacet minus DiE; a negative duration means BinaryFacet took less time. Ratios divide DiE's median by BinaryFacet's median. There is no ratio for a zero denominator.
- The [startup evidence](bench-data/resources-baseline.json) uses `pairs[i].die` and `pairs[i].binaryfacet`. The two scan suites have the same per-sample timing and memory keys under `cases[id].samples.{die,baseline}` (signatures) and `cases[id].runs.{die,binaryfacet}` (analysis). The binary identity, not the word "baseline", determines which build was tested. Shared records retain output hashes, not the raw streams or private host paths.
- A sample's `wall_ms` is elapsed time, not CPU time. In the CLI suites `bench_resources.process_metrics(p)` runs after the wall clock stops and before closing the original CPython process handle. The helper does not enumerate processes or poll memory. It rejects missing peak counters.
- `peak_working_set_bytes` is Windows' process-lifetime peak of resident pageable memory, including shared pages. It is not private RAM, a sampled average, GPU memory, or the sum of subprocesses. `peak_commit_bytes` is the maximum private commit charge, not bytes written to a page file. `page_faults` includes soft faults and is not a disk-read count. See [process counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex) and [working sets](https://learn.microsoft.com/en-us/windows/win32/memory/working-set).
- `kernel_ms` and `user_ms` come from [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes); their sum is `cpu_ms`. CPU measurements on this host often advance in 15.625 ms steps. A zero sample is below useful resolution, **not** free execution. Use elapsed time for short commands and do not infer CPU speedups from those zeros.
- Sizes are bytes in JSON. Where shown below, MiB means 1,048,576 bytes. Calculate speedups per workload; do not combine percentages or average unrelated benchmark ratios.

## Initial build: measured costs

This inventory and the numbers below describe the **initial** CLI digest listed above, not any subsequent optimized builds. The [JSON evidence](bench-data/resources-baseline.json) contains individual samples, package groups, manifest hashes and executable hashes.

| Uncompressed bytes | DiE 4.1.0 beta | BinaryFacet 0.1.0 |
| --- | ---: | ---: |
| Main GUI | 20,314,624 | 58,174,464 |
| Command-line scanner | 8,132,096 | 37,706,752 |
| Updater | 161,792 | 9,463,808 |
| Separate Lite executable | 8,213,504 | Not included |
| Bundled DLLs | 30,685,000 (31 files) | None |
| All executables and bundled DLLs | 67,507,016 | 105,345,024 |
| All files, including data and notices | **85,855,824** (3,548 files) | **113,055,269** (2,895 files) |

The measured BinaryFacet directory included a 2,224-byte `assets/banner.svg`; without it the corresponding runtime is 113,053,045 bytes. The GUI executables alone are misleading because the original ships separate Qt and runtime libraries. Even after including all distributed files, the initial BinaryFacet package occupies about **31.7% more logical bytes**. The distributions do not include identical features, icons, rule sets or other data. This is not a dependency-closure estimate or a comparison of ZIP compression.

| Version command, 30 measured launches each | DiE | BinaryFacet |
| --- | ---: | ---: |
| Median elapsed | 18.886 ms | 13.170 ms |
| p10 to p90 | 18.232 to 21.386 ms | 12.648 to 14.197 ms |
| Maximum (retained) | 129.503 ms | 17.664 ms |
| Median peak working set | 10.902 MiB | 5.238 MiB |
| Median peak private commit | 2.438 MiB | 1.254 MiB |

BinaryFacet's version command finished sooner in all 30 pairs. The ratio of elapsed medians was 1.434. **Memory use varied with the work.** For example, the median peak working set on the synthetic PE32 signature scan was 43.10 MiB for DiE versus 26.75 MiB for BinaryFacet, while the six-input `binary6` batch was 44.11 versus 185.75 MiB. On `pattern32_info` it was 11.91 versus 70.34 MiB. Do not extrapolate the version command's footprint to real scans.
