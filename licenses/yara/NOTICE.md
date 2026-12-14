# YARA scanner notices

Keep these notices with source and binary distributions.

* The public profile `resources/yara-default/formats.yar` is original work
  under the project's MIT license. Its 16 rules identify common file headers.
  They do not determine whether a file is safe.
* The Rust scanner and parser use [YARA-X 1.24.0](https://github.com/VirusTotal/yara-x/tree/v1.24.0)
  (`yara-x` and `yara-x-parser`), BSD-3-Clause. See
  [LICENSE-YARA-X.txt](LICENSE-YARA-X.txt).
* Static file-offset compatibility in the Rust scanner was adapted from the
  YARA Authors' [exefiles.c](https://github.com/horsicq/XYara/blob/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d/3rdparty/yara/src/exefiles.c).
  The pinned reference also informs wide-string compatibility and diagnostic
  names. See [LICENSE-YARA.txt](LICENSE-YARA.txt), BSD-3-Clause. The public
  scanner does not link or launch the classic C engine.
* Compatibility behavior and UI are based on
  [Detect It Easy](https://github.com/horsicq/Detect-It-Easy/tree/fee4b3d2be53fae7703ec64831b9102362f840fe),
  [XYara](https://github.com/horsicq/XYara/tree/4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d),
  [yara_widget](https://github.com/horsicq/yara_widget/tree/2a44e1a1feea562d88df047155ac909957efbec2)
  and [XOptions](https://github.com/horsicq/XOptions/tree/ece0c6844bc06308109b6171faabea5f0dd9fbda).
  See [LICENSE-DiE-compatibility.txt](LICENSE-DiE-compatibility.txt), MIT.

The public distribution does not bundle the upstream master or Windows beta
rule packs or their compiled images. `src/yara_classic.json` contains compiler
diagnostics keyed by source hashes, not rule definitions or scan results.
The app reads user-selected rules locally; their licenses remain separate.
The scanner does not download additional rules when a path is missing.
