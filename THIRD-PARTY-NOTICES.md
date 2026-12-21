# Third-party notices

- [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) / [DIE-engine](https://github.com/horsicq/DIE-engine), copyright hors and contributors: primary and auxiliary DiE signature databases, upstream interface artwork and reference texts are accompanied by `LICENSE-Die-upstream.txt` and applicable notices within the source trees. Desktop artwork (other than the original BinaryFacet application icon) is from DIE-engine commit `f2cc3cfcc83b9e676a2c6891ddab74a1cce91a13`. BinaryFacet is independently named and is not an official upstream release.
- The upstream byte-pattern catalog is accompanied by `resources/signatures/LICENSE`, from horsicq/signatures commit `5d80fb2863d02e9366aee7b3ade6abb7d6598dbb`.
- Capstone and Tree-sitter notices for the desktop build are in `licenses/static-desktop/`. Cargo dependencies are identified in `Cargo.lock` and retain their individual terms.
- Larger third-party YARA and PEiD rule collections and compiled rule images are not distributed here. Runtime support for user-selected rules does not change their licenses. See [Rules](docs/RULES.md) and [YARA notices](licenses/yara/NOTICE.md).

The public DiE database is a curated subset of upstream commit `fee4b3d2be53fae7703ec64831b9102362f840fe`. Rules marked as derived from [APKiD](https://github.com/rednaga/APKiD), dependent rules and shared helper sections, and three rules with separate or unclear attribution are not shipped. The full database can be selected locally, separately from this repository.

See `licenses/signatures/` for the upstream engine, parser, and vgmstream notices applicable to the signature data and ports.
