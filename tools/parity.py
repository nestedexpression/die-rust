#!/usr/bin/env python3
"""Offline, deterministic comparisons for BinaryFacet. Never executes fixtures.

Only 'record' launches the upstream CLI, after verifying the pinned ZIP and
extracting its CLI dependencies into a fresh private directory. No mode fetches
anything or updates developer installations.
"""
from __future__ import annotations

import argparse
import bz2
from collections import Counter
import csv
import hashlib
import io
import json
import lzma
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
RUST = HERE.parent
SOURCE = RUST.parent / "Detect-It-Easy-master"
DB_REV = "fee4b3d2be53fae7703ec64831b9102362f840fe"
ENGINE_REV = "f2cc3cfcc83b9e676a2c6891ddab74a1cce91a13"
DB_DIGEST = "34c1f3161252529271b6fd49f573eb67edc0dd5c135cb1e7807c36b6b43529b3"
CLI_ZIP_HASH = "e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186"
CLI_EXE_HASH = "b4b4ae5a1ad3d896f31a637858fcde12f7f2c717fc0501a8b27c02564106b2e2"
BASELINE = HERE / "parity-baseline.json"
TREES = ("db", "db_custom", "db_extra", "db_templates", "dbs_min", "dbs_special", "peid_rules", "yara_rules")
OUT = HERE / "results"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def files_in(tree):
    if not tree.is_dir():
        raise ValueError(f"Missing directory: {tree}")
    for path in sorted(tree.rglob("*")):
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
            raise ValueError(f"Refusing redirected path: {path}")
        if path.is_file():
            yield path


def verify_source(source, inventory=False):
    """Match the exact set of exported Git blobs, not just file counts."""
    rows = []
    dst = {p.relative_to(RUST).as_posix() for t in TREES for p in files_in(RUST / t)} if inventory else set()
    for path in files_in(source):
        relative = path.relative_to(source).as_posix()
        if relative.startswith(".git/"):
            continue
        data = path.read_bytes()
        digest = git_blob(data)
        status = "not-runtime"
        if inventory and relative.split("/", 1)[0] in TREES:
            if relative in dst:
                dst.remove(relative)
                status = "byte-identical" if (RUST / relative).read_bytes() == data else "different"
            else:
                status = "missing"
        rows.append((relative, digest, len(data), status))
    fingerprint = sha("".join(f"{h}  {name}\n" for name, h, _, _ in sorted(rows)).encode())
    if fingerprint != DB_DIGEST:
        raise ValueError(f"Source differs from recorded upstream commit {DB_REV}: {fingerprint}. "
                         "Do not replace the baseline with an unreviewed database.")
    if inventory:
        OUT.mkdir(exist_ok=True)
        with (OUT / "inventory.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["upstream_path", "git_blob_sha1", "bytes", "copy_status"])
            writer.writerows(sorted(rows))
            for name in sorted(dst):
                writer.writerow([name, "", "", "destination-only"])
        count = Counter(r[3] for r in rows)
        print(f"Verified {len(rows)} upstream files at {DB_REV}.")
        print(f"Runtime: {count['byte-identical']} byte-identical; {count['different']} changed; "
              f"{count['missing']} missing; {len(dst)} destination only. Other upstream files: {count['not-runtime']}.")
        notice_files = {"yara_rules/COPYING.GPL-2.0", "yara_rules/LICENSE.DiE", "yara_rules/README.md"}
        return int(bool(count["missing"] or count["different"] or (dst - notice_files)))
    return 0


def pe(wide):
    # Section-only PE fixture: a read-only data section, no code, no entry point.
    b = bytearray(1024)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 60, 128)
    struct.pack_into("<4sHHIIIHH", b, 128, b"PE\0\0", 0x8664 if wide else 0x14C,
                     1, 0, 0, 0, 240 if wide else 224, 0x2022 if wide else 0x2102)
    off = 152
    struct.pack_into("<H", b, off, 0x20B if wide else 0x10B)
    struct.pack_into("<I", b, off + 8, 512)
    if wide:
        struct.pack_into("<Q", b, off + 24, 0x140000000)
    else:
        struct.pack_into("<I", b, off + 28, 0x400000)
    struct.pack_into("<II", b, off + 32, 4096, 512)
    struct.pack_into("<II", b, off + 56, 8192, 512)
    struct.pack_into("<H", b, off + 68, 3)
    struct.pack_into("<I", b, off + (108 if wide else 92), 16)
    struct.pack_into("<8sIIIIIIHHI", b, off + (240 if wide else 224), b".rdata", 32, 4096,
                     512, 512, 0, 0, 0, 0, 0x40000040)
    b[512:525] = b"data fixture\n"
    return bytes(b)


def elf(wide):
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1, 1]) + bytes(9)
    # A relocatable object containing no program headers or machine code.
    return ident + struct.pack("<HHI" + ("QQQ" if wide else "III") + "IHHHHHH",
                               1, 62 if wide else 3, 1, 0, 0, 0, 0, 64 if wide else 52,
                               56 if wide else 32, 0, 64 if wide else 40, 0, 0)


def mach(wide):
    return struct.pack("<7I", 0xFEEDFACF if wide else 0xFEEDFACE,
                       0x1000007 if wide else 7, 3, 1, 0, 0, 0) + (bytes(4) if wide else b"")


def mach_data(wide):
    # A non-executable Mach-O object with one data-only segment command.
    segment_len = 72 if wide else 56
    head = struct.pack("<7I", 0xFEEDFACF if wide else 0xFEEDFACE,
                       0x1000007 if wide else 7, 3, 1, 1, segment_len, 0)
    if wide:
        head += bytes(4)
    command = struct.pack("<II16s" + ("QQQQ" if wide else "IIII") + "IIII",
                          0x19 if wide else 1, segment_len, b"__DATA", 0, 256,
                          len(head) + segment_len, 256, 1, 1, 0, 0)
    return head + command + b"section data\n".ljust(256, b"\0")


def fixtures(source):
    text = b"StrataInspect test data.\nNothing here is executable.\n" * 4
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as archive:
        info = zipfile.ZipInfo("greeting.txt", date_time=(2020, 1, 1, 0, 0, 0))
        info.create_system = 0
        archive.writestr(info, text)
    # Use stable, uncompressed DEFLATE block for reproducible GZIP bytes.
    gz = (b"\x1f\x8b\x08\x00" + bytes(5) + b"\xff\x01" +
          struct.pack("<HH", len(text), 0xFFFF ^ len(text)) + text +
          struct.pack("<II", zlib.crc32(text), len(text)))
    # Zero-op empty WASM module and simple static documents.
    yield "text.txt", text
    yield "png.png", (source / "docs" / "logo_text.png").read_bytes()
    yield "photo.jpg", (source / "docs" / "preview.jpg").read_bytes()
    yield "gif.gif", bytes.fromhex("47494638396101000100800000000000ffffff2c00000000010001000002024401003b")
    yield "bitmap.bmp", struct.pack("<2sIHHI", b"BM", 58, 0, 0, 54) + struct.pack(
        "<IiiHHIIiiII", 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0) + bytes(4)
    yield "audio.wav", (b"RIFF" + struct.pack("<I", 100) + b"WAVEfmt " +
                        struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8) +
                        b"data" + struct.pack("<I", 64) + b"\x80" * 64)
    yield "document.pdf", b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
    yield "document.rtf", b"{\\rtf1\\ansi Test document.\\par}\n"
    yield "archive.zip", zipped.getvalue()
    yield "archive.gz", gz
    yield "archive.bz2", bz2.compress(text)
    yield "archive.xz", lzma.compress(text)
    yield "module.wasm", b"\0asm\x01\0\0\0"
    tape = io.BytesIO()
    with tarfile.open(fileobj=tape, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        item = tarfile.TarInfo("greeting.txt")
        item.size = len(text)
        tar.addfile(item, io.BytesIO(text))
    yield "archive.tar", tape.getvalue()
    yield "utf16.txt", b"\xff\xfe" + text.decode("ascii").encode("utf-16le")
    yield "data.json", b'{"language":"rust","purpose":"static analysis"}\n'
    yield "sample.xml", b'<?xml version="1.0" encoding="UTF-8"?><document><item>OK</item></document>\n'
    yield "mach_data32.bin", mach_data(False)
    yield "mach_data64.bin", mach_data(True)
    tiny, large = mach_data(False), mach_data(True)
    fat = struct.pack(">12I", 0xcafebabe, 2, 7, 3, 4096, len(tiny), 12,
                      0x1000007, 3, 8192, len(large), 12)
    yield "universal.bin", fat.ljust(4096, b"\0") + tiny.ljust(4096, b"\0") + large
    yield "plain_compressed.bin", b"\x78\x01" + gz[10:-8] + struct.pack(">I", zlib.adler32(text))
    yield "elf_be32.bin", (b"\x7fELF\x01\x02\x01" + bytes(9) +
                            struct.pack(">HHIIIIIHHHHHH", 1, 20, 1, 0, 0, 0, 0, 52, 32, 0, 40, 0, 0))
    for wide in (False, True):
        for name, make in (("elf", elf), ("mach", mach), ("pe", pe)):
            yield f"{name}{64 if wide else 32}.bin", make(wide)


def run_json(exe, args, cwd, timeout):
    env = dict(os.environ)
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["BINARYFACET_DATA"] = str(RUST)
    p = subprocess.run([str(exe), *map(str, args)], cwd=cwd, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=timeout, env=env, shell=False,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if p.returncode:
        raise ValueError(f"{exe.name} returned {p.returncode}: {p.stderr[:320].decode('utf-8', 'replace')}")
    return json.loads(p.stdout.decode("utf-8-sig"))


def install_reference(staging):
    original = HERE / "reference" / "die_win64_4.1.0.zip"
    data = original.read_bytes()
    if sha(data) != CLI_ZIP_HASH:
        raise ValueError("Reference archive changed; not running any code")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for i in archive.infolist():
            if not re.fullmatch(r"(?:diec\.exe|[A-Za-z0-9_]+\.dll|platforms/q(?:offscreen|windows)\.dll|portable|LICENSE\.txt)", i.filename):
                continue
            target = staging / i.filename
            target.parent.mkdir(exist_ok=True, parents=True)
            with target.open("xb") as f:
                f.write(archive.read(i))
    exe = staging / "diec.exe"
    if sha(exe.read_bytes()) != CLI_EXE_HASH:
        raise ValueError("Reference CLI digest mismatch")
    return exe


def record(source, timeout):
    if os.name != "nt":
        raise ValueError("Re-recording requires the verified Windows CLI; use 'compare' elsewhere")
    verify_source(source)
    result = {"db_revision": DB_REV, "db_digest": DB_DIGEST, "reference_zip": CLI_ZIP_HASH,
              "reference_exe": CLI_EXE_HASH, "reference_version": "4.1.0 beta", "fixtures": {}}
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=HERE) as tmp:
        base = Path(tmp)
        exe = install_reference(base / "cli")
        for name, data in fixtures(source):
            path = base / name
            path.write_bytes(data)
            scan = run_json(exe, ["--json", "--database", source / "db", path], exe.parent, timeout)
            detections = scan["detects"]
            if not detections or not detections[0].get("filetype"):
                raise ValueError("No upstream type returned for " + name)
            result["fixtures"][name] = {"sha256": sha(data), "size": len(data), "detects": detections}
            print(f"{name:18s} {detections[0]['filetype']}", flush=True)
    write_json(BASELINE, result)
    print("Recorded", len(result["fixtures"]), "fixtures")
    return 0


def record_analysis(source, timeout):
    if os.name != "nt":
        raise ValueError("Re-recording requires the verified Windows CLI; use 'compare' elsewhere")
    verify_source(source)
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    if (baseline["db_digest"], baseline["reference_zip"], baseline["reference_exe"]) != (DB_DIGEST, CLI_ZIP_HASH, CLI_EXE_HASH):
        raise ValueError("Unexpected baseline provenance")
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=HERE) as tmp:
        base = Path(tmp)
        exe = install_reference(base / "cli")
        for name, data in fixtures(source):
            path = base / name
            ref = baseline["fixtures"][name]
            if sha(data) != ref["sha256"]:
                raise ValueError("Fixture hash mismatch for " + name)
            path.write_bytes(data)
            common = ["--json", "--database", source / "db"]
            entropy = run_json(exe, [*common, "--entropy", path], exe.parent, timeout)
            digests = run_json(exe, [*common, "--struct", "Hash", path], exe.parent, timeout)
            hashes = {k.lower(): v.lower() for k, v in digests["data"]["Hash"].items()}
            if hashes["sha256"] != ref["sha256"]:
                raise ValueError("Reference SHA-256 disagrees with fixture: " + name)
            ref["analysis"] = {"entropy": float(entropy["total"]), "hashes": hashes}
            print(f"{name:18s} {len(hashes)} hashes, entropy {ref['analysis']['entropy']:.8f}", flush=True)
    write_json(BASELINE, baseline)
    print("Recorded analysis for", len(baseline["fixtures"]), "fixtures")
    return 0


def family(label):
    # Normalize case, punctuation, and the bitness suffix only. Do not equate
    # a generic 'Binary' with a more specific file type.
    s = re.sub(r"[^a-z0-9]+", "", label.casefold())
    return re.sub(r"^(pe|elf|mach|macho)(?:32|64)?$", lambda m: "mach" if m[1]=="macho" else m[1], s)


def sig_key(item, native):
    return (item.get("type" if native else "kind", "").strip().casefold(),
            item.get("name", "").strip().casefold())


def compare(source, exe, signatures, timeout, strict, subset=None, analysis=False):
    if not exe.is_file():
        raise ValueError(f"Build the Rust CLI first: {exe}")
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    if (baseline["db_digest"], baseline["reference_zip"], baseline["reference_exe"]) != (DB_DIGEST, CLI_ZIP_HASH, CLI_EXE_HASH):
        raise ValueError("Unexpected baseline provenance")
    if signatures:
        verify_source(source)
    expected = baseline["fixtures"]
    cases = dict(fixtures(source))
    if set(expected) != set(cases):
        raise ValueError("Fixture set has changed; verify a new reference baseline.")
    if subset:
        if unknown := set(subset) - set(cases):
            raise ValueError(f"Unknown fixtures: {sorted(unknown)}")
        cases = {k: v for k, v in cases.items() if k in subset}
    binary = exe.read_bytes()
    result = {"binary_sha256": sha(binary), "signatures": signatures, "cases": {}}
    analysis_matches = 0
    failures = 0
    same = 0
    exact = 0
    equal_signatures = 0
    with tempfile.TemporaryDirectory(prefix="strata-fixtures-", dir=HERE) as tmp:
        # Rebuilds must neither block on a running Windows .exe nor silently
        # switch revisions midway through the comparison.
        snapshot = Path(tmp) / ("binaryfacet.exe" if os.name == "nt" else "binaryfacet")
        snapshot.write_bytes(binary)
        del binary
        if os.name != "nt":
            snapshot.chmod(0o700)
        for name, data in cases.items():
            ref = expected[name]
            if sha(data) != ref["sha256"]:
                raise ValueError("Fixture hash mismatch for " + name)
            path = Path(tmp) / name
            path.write_bytes(data)
            args = ["--native-json", "--no-yara"]
            if not analysis:
                args.append("--no-analysis")
            args += ["--db", source / "db"] if signatures else ["--no-signatures"]
            args.append(path)
            native = ref["detects"][0]
            row = {"reference": native["filetype"], "sha256": ref["sha256"]}
            result["cases"][name] = row
            try:
                scan = run_json(snapshot, args, RUST, timeout)
                actual = scan["format"]["format"]
                bits = scan["format"].get("bitness")
                bit_match = re.fullmatch(r"(?:PE|ELF|MACH(?:-?O)?)(32|64)", native["filetype"], re.I)
                good = (family(actual) == family(native["filetype"]) and
                        (not bit_match or bits == int(bit_match[1])) and scan["size"] == len(data))
                row.update({"rust": actual, "bitness": bits, "family_and_size_match": good,
                            "raw_label_match": actual == native["filetype"], "warnings": scan.get("warnings", [])})
                same += int(good)
                exact += int(row["raw_label_match"])
                if analysis:
                    expected_hashes = ref["analysis"]["hashes"]
                    computed = scan["analysis"]["hashes"]
                    common = ("md4", "md5", "sha1", "sha224", "sha256", "sha384", "sha512")
                    row["different_hashes"] = [k for k in common if computed.get(k, "").lower() != expected_hashes[k]]
                    row["uncompared_hashes"] = sorted(set(expected_hashes) - set(common))
                    row["entropy_difference"] = abs(scan["analysis"]["entropy"] - ref["analysis"]["entropy"])
                    row["analysis_match"] = (not row["different_hashes"] and
                                             math.isclose(scan["analysis"]["entropy"], ref["analysis"]["entropy"],
                                                          rel_tol=0.0, abs_tol=1e-10))
                    analysis_matches += int(row["analysis_match"])
                if signatures:
                    orig = Counter(sig_key(v, True) for v in native.get("values", []))
                    port = Counter(sig_key(v, False) for v in scan["signatures"])
                    row["only_reference"] = list((orig - port).elements())
                    row["only_rust"] = list((port - orig).elements())
                    diag = scan.get("signature_diagnostics") or {}
                    row["diagnostics"] = {k: diag.get(k) for k in ("attempted", "succeeded")}
                    row["failed_rule_names"] = [failure["rule"] for failure in diag.get("failures", [])]
                    row["sample_errors"] = list(dict.fromkeys(failure.get("error", "")[:240] for failure in diag.get("failures", [])))[:15]
                    row["matching_identity_multiset"] = orig == port
                    row["failed_rules"] = len(diag.get("failures", []))
                    equal_signatures += int(orig == port and not row["warnings"] and not row["failed_rules"])
                print(f"{name:18s} {native['filetype']:12s} {actual:12s} " + ("OK" if good else "DIFF"), flush=True)
            except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as err:
                failures += 1
                row["error"] = str(err)[:400]
                print(f"{name:18s} ERROR: {row['error']}", flush=True)
    summary = {"total": len(cases), "family_and_size": same, "raw_label": exact, "failed_processes": failures}
    if analysis:
        summary["matching_entropy_and_seven_digests"] = analysis_matches
    if signatures:
        summary["matching_top_level_type_and_name_multisets"] = sum(row.get("matching_identity_multiset", False) for row in result["cases"].values())
        summary["matching_top_level_type_and_name_multisets_without_warnings"] = equal_signatures
    result["summary"] = summary
    prefix = "subset-" if subset else ""
    destination = "signatures.json" if signatures else ("analysis.json" if analysis else "formats.json")
    write_json(OUT / (prefix + destination), result)
    print(json.dumps(summary, sort_keys=True))
    return int(bool(failures or strict and (same != len(cases) or signatures and equal_signatures != len(cases) or analysis and analysis_matches != len(cases))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inventory", "record", "record-analysis", "compare"))
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--exe", type=Path, default=RUST / "target" / "release" / ("binaryfacet.exe" if os.name == "nt" else "binaryfacet"))
    parser.add_argument("--analysis", action="store_true", help="Compare whole-file entropy and seven upstream cryptographic hashes")
    parser.add_argument("--signatures", action="store_true", help="Also compare top-level signature identities")
    parser.add_argument("--case", action="append", metavar="NAME", help="Only compare this fixture (repeatable)")
    parser.add_argument("--strict", action="store_true", help="Return nonzero on any comparison difference")
    parser.add_argument("--timeout", type=int, default=90, help="Per-process time limit in seconds")
    args = parser.parse_args()
    source = args.source.resolve()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.action == "inventory":
        return verify_source(source, inventory=True)
    if args.action == "record":
        return record(source, args.timeout)
    if args.action == "record-analysis":
        return record_analysis(source, args.timeout)
    return compare(source, args.exe.resolve(), args.signatures, args.timeout, args.strict, args.case, args.analysis)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"parity: {exc}", file=sys.stderr)
        sys.exit(2)
