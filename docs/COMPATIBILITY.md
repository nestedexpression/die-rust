# Compatibility and verification

Reference: Windows Detect It Easy 4.1.0 beta. It was used separately as a compatibility oracle. BinaryFacet never shells out to it. Public tests use generated data-only fixtures and do not require the reference program. The optional comparison harnesses under `tools/` require independently obtained reference files with matching hashes.

## Verified changes for 0.1.0

| Area | Measured comparison |
| --- | --- |
| Binary Search | String, signature, and numeric searches each matched all four expected result rows, including offsets, query labels, and per-type values. Controls and font rendering still differ. |
| Visualization | Nine paired Image canvas comparisons matched Qt pixel-for-pixel on generated Binary and PE inputs, including selection and toggling a region. Seven Schema canvas comparisons differed by about 0.06–0.97%. This is not whole-window pixel parity. |
| PE data directories and Import Header | Seven complete visible directory row spans, 140,714 tested pixels, matched Qt on a generated PE32 file. Field selection, bounded Hex/Strings views, and read-only headers were checked. Import Header styling still differs. Name and FirstThunk highlight their actual bytes instead of Qt's first-DWORD highlight in the tested case. |
| Windows focus | 122 private-desktop HWND checks passed on the integration QA build. These covered Binary, PE32 and PE64 nested Hex dialogs; closing, recentering, and minimize/restore; and the top-level focus-recovery case. Physical Explorer Alt+Tab was not tested. |
| Detection | The curated database matched ordered signature results on 28 pinned inert fixtures without script errors. Separate generated DEX and APK fixtures also loaded cleanly. The omitted third-party rules can affect results outside that sample set. |
| YARA | The public starter rules and user-specified file/folder rules were tested separately. With an independently supplied legacy corpus the QA dialog reproduced the original three diagnostics before valid matches. That profile is not the public default. |

## Boundaries

- Static inspection: no native process debugger, file patching, or execution of the inspected file. The signature editor debugger is for trusted rule scripts.
- Not every original Qt utility, format workflow, NFD diagnostic record, integration, or display configuration has been ported or compared. Region Entropy does not reproduce every original plot interaction.
- Online integrations were not part of the automatic checks. Ordinary file inspection is local.
- The previous Disasm scrolling work reduced median measured CPU work by 39–50% on two controlled inputs. This is not a GPU FPS or app-wide speed claim.

See [Rules](RULES.md) for what the public database contains and how to use your own rules.

## Windows build check

For the benchmark source refresh test results, see the [regression check](BENCHMARKS.md#regression-check). Run the same suite with `cargo test --locked --all-features --lib --bins -- --test-threads=1`. The checked-in Windows CI runs the source verification and test/build commands; it has no publishing step.
