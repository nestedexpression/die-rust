# Verified YARA profiles

The installed .yar source trees remain authoritative. There is no on-disk
compiled cache to populate, trust or invalidate. A Windows x64 build includes
two snapshots made by **the same native Rust adapter and YARA-X**. These
are rules, not matching results or prerecorded analysis. The engine still
evaluates every inspected buffer. The GUI's 4.1.0 profile keeps all three
compiler errors as well as its completed declarations. Strict compilation
does not use this intentionally partial profile.

| Profile | Complete rules | Uncompressed bytes | Deflated bytes |
|---|---:|---:|---:|
| Original 4.1.0 | 2,424 | 4,255,429 | 1,253,810 |
| Supplied source | 10,045 | 8,061,861 | 1,906,143 |

The two data blobs total 3,159,953 bytes. The index takes another 989 bytes.
The compiler's original YARA-X warning strings are included because its
serialization format omits them. Dialog diagnostics still come from the
independently verified classic compiler catalog. All three are build inputs;
there is **no** runtime dependency on the tools folder, Python, the classic
C compiler or the reference bridge.

## Validation and rebuilding

* Exact ordered filenames and SHA-256 digests of the files read from disk
  must match the baked source inventory. Cached plans are immutable and
  scoped to a process. Scans re-read the rule files to detect changes.
* The loader verifies an adapter/dependency fingerprint, engine version,
  package digest, bounded decompressed size and digest, warning count and
  rule count. Only private, statically included package bytes can reach
  deserialization. Never deserialize user-supplied native snapshots.
* YARA-X serializes both WebAssembly and, with the feature enabled, the
  compiled module. Wasmtime checks CPU/target compatibility before reusing
  compiled code. If it cannot reuse a native image, YARA-X can recompile
  the portable module. A missing, stale or incompatible snapshot, a changed
  or custom source tree, or a non-Windows-x64 build uses source compilation.
  A stale snapshot makes the validation test fail rather than passing quietly.
* On a trusted Windows x64 development machine with dependencies cached, run
  these from the Rust project root. Regenerate after changing the adapter,
  the enabled YARA-X features or the pinned engine/compiler dependencies.
  The generation script refuses any source set not in the independently
  tested inventory. Review the data and baseline separately for a new release.

```powershell
python -I tools/yara_bake.py
python -I tools/yara_bake.py --check
cargo test --locked --offline --all-features --lib yara::tests -- --nocapture
python -I tools/yara_window.py
cargo build --locked --offline --all-features --bin binaryfacet
python -I tools/yara_parity.py
python -I tools/yara_custom.py
```

See [the reference comparison](yara-parity.md) for staging the optional
test-only classic compiler and the exact records covered by each comparison.

## Timing procedure

```powershell
cargo test --locked --offline --all-features --lib yara::tests::benchmark_yara_profiles -- --ignored --nocapture
cargo build --release --locked --offline --all-features --bin binaryfacet
python -I tools/yara_bake.py --verify-exe target/release/binaryfacet.exe
python -I tools/yara_timings.py --compare-source
```

The packaging check confirms both verified blobs are present without executing
the program. It is not a substitute for the validation and differential tests.
The Rust microbenchmark runs a first dialog scan on a short inert text
fixture, then five times each measures loading sources, scanning a synthetic
PE header via the dialog, and evaluating the same bytes via a retained plan.
It checks that every repeated scan returns the same hits. The output digest
covers initial matches, dialog diagnostics and the repeated fixture's matches;
it deliberately excludes wall time. The CLI benchmark starts a new process
each time, validates the supplied profile and scans two text files. It checks
rule and warning counts plus complete match digests. Its optional control
appends a comment to a temporary copy only; the scanner must use source mode
without changing the hits. Process startups are measured, not disk-cache flushes.

## Observations on Windows x64, 2026-12-13

These are local measurements under concurrent compilation, not a latency
guarantee. See [the underlying samples and digests](yara-performance.json).
The first comparable debug measurements were:

| Dialog | Cold before | Cold after | Warm median before | Warm median after |
|---|---:|---:|---:|---:|
| Original 4.1.0 | 9,729 ms | 532 ms | 387 ms | 35 ms |
| Supplied source | 26,014 ms | 601 ms | 511 ms | 100 ms |

A repeat returned 719 / 962 ms cold and 44 / 100 ms warm, respectively.
All three measurements produced the same per-profile SHA-256 for the
ordered matches and diagnostics. The gain is avoiding repeated parsing,
compilation and initialization; raw evaluation of a retained plan did not
get faster in this test. Warm scans still include disk reads and SHA-256
of every rule source, so file edits are not ignored.

Release CLI median, 10,045 supplied rules, two inert text files, five fresh
processes per measurement:

| Binary and input | Size (bytes) | Median |
|---|---:|---:|
| Initial release build before embedding | 37,961,728 | 3,428.84 ms |
| Rebuilt with both snapshots | 41,111,040 | 85.97 ms |
| Same rebuilt binary, comment-only temporary edit | 41,111,040 | 2,186.11 ms |

The last two rows were interleaved. The matching-record digest was identical
across all 15 launches. Against the modified-source control the new fast
path was 25.4× faster; the previous build was 39.9× slower in its separate
session. Background system load and other ongoing Rust changes can affect
the cross-build comparison, so the same-binary control is the more useful
number. These measurements do **not** represent whole-application startup or
scans with other engines enabled. The release executable also matched all
231 strict and custom fixture pairs, and preserved the expected strict
rejection of the untouched malformed release profile.
