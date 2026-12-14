#!/usr/bin/env python3
"""Compare the CLI's actual bytes and exit status to a pinned Windows DiE capture.

No network, shell or target execution. The only executables invoked are the
verified reference scanner (record/verify) and the explicitly selected build
(compare). Arguments are defined below, never loaded as commands from the capture.
"""
from __future__ import annotations

import argparse
from collections import Counter
import concurrent.futures
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

# -I omits the script directory; import only our sibling fixture library.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import parity as source  # noqa: E402

ROOT = source.HERE
BASELINE = ROOT / "exact-cli-baseline.json"
DATABASE = "../../../Detect-It-Easy-master/db"
DATABASE_ARGS = ("-D", DATABASE)
REFERENCE = {
    "schema": 1,
    "system": "Windows x64, redirected byte streams",
    "reference_version": "4.1.0 beta",
    "reference_zip": source.CLI_ZIP_HASH,
    "reference_exe": source.CLI_EXE_HASH,
    "database_revision": source.DB_REV,
    "database_digest": source.DB_DIGEST,
}


def inputs():
    files = dict(source.fixtures(source.SOURCE))
    primary = tuple(files)
    # A store-only ZIP with a real nested archive, two document images and
    # a data-only PE (no entry point). All entries have stable timestamps.
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as archive:
        for name in ("png.png", "archive.zip", "pe32.bin", "photo.jpg"):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.create_system = 0
            archive.writestr(info, files[name])
    files.update({
        "nested.zip": nested.getvalue(),
        "empty.dat": b"",
        "tiny.bin": b"MZ",
        "short.zip": b"PK\x03\x04\x00",
        "one byte.dat": b"\x00",
        "tiny.png": b"\x89PNG\r\n\x1a\n",
        "quoted text.txt": files["text.txt"],
        "folder/alpha.txt": files["text.txt"],
        "folder/beta.zip": files["archive.zip"],
        "folder/sub/a.png": files["png.png"],
        "-leading.txt": files["text.txt"],
    })
    return files, primary


def commands(primary):
    cases = {}

    def add(group, key, *args, db=True):
        name = f"{group}/{key}"
        if name in cases:
            raise ValueError(f"Duplicate command: {name}")
        cases[name] = [*(DATABASE_ARGS if db else ()), *args]

    # Syntax and parser behavior must be measured without pre-injected options.
    for name, args in {
        "no-args": [], "help": ["--help"], "help-short": ["-h"],
        "help-question": ["-?"], "help-all": ["--help-all"],
        "version": ["--version"], "version-short": ["-v"],
        "json-no-target": ["--json"], "format-no-target": ["--format", "text"],
        "unknown-option": ["--bad"], "unknown-short": ["-z"],
        "unknown-value": ["--unknown=value"], "two-unknown": ["--bad", "--other"],
        "short-cluster-unknown": ["-jkX", "text.txt"],
        "unexpected-value": ["--json=1", "text.txt"],
        "help-value": ["--help=false"],
        "missing-db": ["--database"], "missing-short-db": ["-D"],
        "missing-struct": ["-S"], "missing-format": ["--format"],
        "missing-type": ["--filetype"], "missing-tags": ["--include-tags"],
        "removed": ["-E", "PATH", "text.txt"], "removed-long": ["--extradatabase=PATH"],
        "bad-database": ["-D", "MISSING", "text.txt"],
    }.items():
        add("parser", name, *args, db=False)

    for name, args in {
        "missing": ["nothing.here"], "missing-json": ["--json", "nothing.here"],
        "missing-unicode": ["-j", "no-such-\u00e9\u00f1\u00fc.txt"],
        "no-files": ["empty-folder"], "missing-custom": ["-C", "MISSING", "text.txt"],
        "bad-layout": ["--format", "bad", "text.txt"],
        "layout-case": ["--format", "JSON", "text.txt"],
        "empty-layout": ["--format=", "text.txt"],
        "mixed": ["-j", "-x", "text.txt"], "mixed-format": ["--format", "json", "-j", "text.txt"],
        "mixed-cluster": ["-ct", "text.txt"],
        "end-of-options": ["--", "-leading.txt"],
        "quoted-path": ["--json", "quoted text.txt"],
        "unknown-force": ["-F", "not-a-format", "text.txt"],
        "bad-member": ["-jS", "Hash#Blah", "text.txt"],
        "bad-struct": ["-jS", "bogus", "text.txt"],
        "createtest-incomplete": ["--createtest", "text.txt"],
    }.items():
        add("edge", name, *args)

    for name in primary:
        add("json", name, "--json", name)
        add("plain", name, name)

    for name in ("empty.dat", "tiny.bin", "short.zip", "one byte.dat", "tiny.png"):
        add("small", name, "-j", name)
    add("small", "empty-plain", "empty.dat")

    for name, args in {
        "json": ["-j"], "json-cluster": ["-jj"], "json-repeat": ["-j", "-j"],
        "xml": ["-x"], "csv": ["-c"], "tsv": ["-t"], "plaintext": ["-p"],
        "long-text": ["--format", "text"], "long-json": ["--format", "json"],
        "long-xml": ["--format=xml"], "long-csv": ["--format", "csv"],
        "long-tsv": ["--format", "tsv"], "nocolor": ["--nocolor"],
    }.items():
        add("layout", name, *args, "text.txt")

    for name, args in {
        "include": ["--include-tags", "not-a-tag", "text.txt"],
        "include-alt": ["--includetags", "not-a-tag;second", "text.txt"],
        "exclude": ["--exclude-tags", "not-a-tag", "text.txt"],
        "exclude-alt": ["--excludetags", "not-a-tag;second", "text.txt"],
        "force": ["-F", "Binary", "text.txt"],
        "force-other": ["--filetype", "ELF", "text.txt"],
        "hide": ["-U", "archive.zip"], "hide-json": ["-jU", "archive.zip"],
        "verbose": ["-b", "archive.zip"], "verbose-json": ["-jb", "archive.zip"],
        "messages": ["-jM", "text.txt"], "first": ["-jW", "document.pdf"],
        "alltypes": ["-ja", "archive.zip"], "aggressive": ["-jg", "text.txt"],
        "deep": ["--deepscan", "archive.zip"],
        "heuristic": ["-uj", "pe32.bin"],
        "overlay": ["-Oj", "pe32.bin"], "resources": ["-Rj", "pe64.bin"],
        "verbose-pe": ["-b", "pe32.bin"], "verbose-fat": ["-djb", "universal.bin"],
        "database": ["--showdatabase"], "structs": ["-w"],
        "test": ["--test", "folder"], "createtest": ["--createtest", "text.txt", "Plain text", "empty-folder"],
    }.items():
        add("options", name, *args)

    for name, args in {
        "text": ["-e", "text.txt"], "text-json": ["-ej", "text.txt"],
        "text-xml": ["-ex", "text.txt"], "text-csv": ["-ec", "text.txt"],
        "text-tsv": ["-et", "text.txt"], "pe": ["-ej", "pe32.bin"],
        "png": ["--entropy", "--json", "png.png"],
        "entropy-over-info": ["-i", "-e", "text.txt"],
        "entropy-over-struct": ["-e", "-S", "Hash", "text.txt"],
    }.items():
        add("entropy", name, *args)

    for name, args in {
        "text": ["-i", "text.txt"], "text-json": ["-ij", "text.txt"],
        "png": ["-i", "png.png"], "png-json": ["--info", "-j", "png.png"],
        "pe": ["-ij", "pe32.bin"], "elf": ["-ij", "elf64.bin"],
        "zip": ["-ij", "archive.zip"], "mime": ["-jS", "Info#MIME", "text.txt"],
        "hash": ["-jS", "Hash", "text.txt"], "md5": ["-S", "Hash#MD5", "text.txt"],
        "md5-json": ["-jS", "Hash#MD5", "text.txt"],
        "md5-xml": ["-xS", "Hash#MD5", "text.txt"],
        "md5-csv": ["-cS", "Hash#MD5", "text.txt"],
        "md5-tsv": ["-tS", "Hash#MD5", "text.txt"],
        "entropy": ["-jS", "Entropy", "text.txt"],
        "check-format": ["-jS", "Check format", "text.txt"],
        "struct-over-info": ["-ijS", "Hash#MD5", "text.txt"],
    }.items():
        add("info", name, *args)

    for name, args in {
        "archived": ["-Aj", "archive.zip"], "nested": ["-Aj", "nested.zip"],
        "nested-verbose": ["-Adbj", "nested.zip"], "nested-plain": ["-Adb", "nested.zip"],
        "nested-base": ["--json", "nested.zip"],
        "nested-xml": ["-Ax", "nested.zip"],
        "nested-csv": ["-Ac", "nested.zip"],
        "nested-tsv": ["-At", "nested.zip"],
        "folder": ["folder"], "folder-json": ["-j", "folder"],
        "recursive": ["-rj", "folder"], "multi": ["text.txt", "png.png"],
        "multi-json": ["-j", "text.txt", "png.png"],
        "missing-plus-valid": ["nothing.here", "text.txt"],
    }.items():
        add("tree", name, *args)
    return cases


def invoke(exe, arguments, cwd, timeout):
    env = dict(os.environ, BINARYFACET_DATA=str(source.RUST), QT_QPA_PLATFORM="offscreen")
    result = subprocess.run([exe.name, *arguments], executable=str(exe), cwd=cwd,
                            env=env, shell=False, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {"code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def path_tokens(base):
    # Only encode the temporary fixture directory in the stored golden. The
    # expected bytes are expanded *before* comparison. Actual output is untouched;
    # all path delimiters, escaping, case and absolute/relative choices matter.
    return (("{FIXTURES_WIN}", str(base)), ("{FIXTURES_POSIX}", base.as_posix()))


def capture(raw, base):
    text = raw.decode("utf-8", "strict")
    for marker, directory in path_tokens(base):
        if marker in text:
            raise ValueError(f"Unexpected sentinel {marker} in reference output")
        text = text.replace(directory, marker)
    if str(source.RUST) in text or source.RUST.as_posix() in text:
        raise ValueError("Reference output contains a non-relocatable path")
    return text


def apply_golden(text, base):
    for marker, directory in path_tokens(base):
        text = text.replace(marker, directory)
    return text.encode("utf-8")


def writes(files, base):
    for name, data in files.items():
        dest = base / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as f:
            f.write(data)
    (base / "empty-folder").mkdir()


def fixture_manifest(files):
    return {key: source.sha(data) for key, data in files.items()}


def run_cases(exe, cases, base, timeout, jobs):
    # No shell; command strings in a previously recorded baseline are never run.
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {key: pool.submit(invoke, exe, args, base, timeout)
                   for key, args in cases.items()}
        for key, future in futures.items():
            try:
                yield key, future.result()
            except (subprocess.SubprocessError, OSError) as exc:
                yield key, {"process_error": str(exc)[:300]}


def record(files, cases, timeout, jobs, baseline_path=BASELINE):
    result = {**REFERENCE, "fixture_sha256": fixture_manifest(files), "cases": {}}
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=ROOT) as temp:
        base = Path(temp)
        writes(files, base)
        exe = source.install_reference(base / "reference")
        for key, row in run_cases(exe, cases, base, timeout, jobs):
            if "process_error" in row or not 0 <= row["code"] <= 4:
                raise ValueError(f"Reference process failure at {key}: {row}")
            entry = {"args": cases[key], "code": row["code"]}
            for stream in ("stdout", "stderr"):
                entry[stream] = capture(row[stream], base)
                if apply_golden(entry[stream], base) != row[stream]:
                    raise ValueError(f"Lossy capture at {key}/{stream}")
            if key.startswith("json/") and not json.loads(entry["stdout"])["detects"]:
                raise ValueError(f"No native detection in {key}")
            if key.startswith(("plain/", "json/")) and (entry["code"] or entry["stderr"]):
                raise ValueError(f"Reference did not finish: {key}")
            result["cases"][key] = entry
            if len(result["cases"]) % 20 == 0:
                print(f"{len(result['cases'])}/{len(cases)} captured ({key})", flush=True)
    source.write_json(baseline_path, result)
    print(f"Recorded {len(cases)} raw-byte reference commands.")
    return 0


GOLDEN_DIGEST = "43b1b909579912b54b0177e2243dfd2c6d7dac2dca24c08ac986907750c00fe5"


def expected_bytes(case, stream, base, candidate_name=None):
    raw = apply_golden(case[stream], base)
    if candidate_name is None:
        return raw
    # Substitute expected application tokens only in the positions where
    # the official CLI used its own name. Do not normalize the actual bytes.
    if stream == "stdout":
        usage = b"Usage: diec.exe [options] target\r\nDetect It Easy v"
        if raw.startswith(usage):
            raw = (b"Usage: " + candidate_name.encode("utf-8") +
                   b" [options] target\r\nBinaryFacet v" + raw[len(usage):])
        elif raw.startswith(b"die 4.1.0\r\n"):
            raw = b"BinaryFacet" + raw[len(b"die"):]
    elif raw.startswith(b"die: "):
        raw = b"BinaryFacet" + raw[len(b"die"):]
    elif raw.startswith((b"-E was removed: diec ", b"--extradatabase was removed: diec ")):
        raw = raw.replace(b": diec ", b": binaryfacet-cli ", 1)
    return raw


def first_difference(expected, actual):
    offset = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                  min(len(expected), len(actual)))
    start = max(0, offset - 30)
    stop = offset + 130
    return {"offset": offset, "expected": repr(expected[start:stop]), "actual": repr(actual[start:stop]),
            "expected_bytes": len(expected), "actual_bytes": len(actual),
            "expected_sha256": source.sha(expected), "actual_sha256": source.sha(actual)}


def field_difference(expected, actual, path="$"):
    if type(expected) is not type(actual):
        return f"{path}: {type(expected).__name__} != {type(actual).__name__}"
    if isinstance(expected, dict):
        if list(expected) != list(actual):
            return f"{path} keys/order: {list(expected)!r} != {list(actual)!r}"
        for key in expected:
            if delta := field_difference(expected[key], actual[key], f"{path}.{key}"):
                return delta
    elif isinstance(expected, list):
        if len(expected) != len(actual):
            return f"{path} length: {len(expected)} != {len(actual)}"
        for i, (left, right) in enumerate(zip(expected, actual)):
            if delta := field_difference(left, right, f"{path}[{i}]"):
                return delta
    elif expected != actual:
        return f"{path}: {expected!r} != {actual!r}"
    return None


def inspect(case, actual, base, candidate_name):
    if "process_error" in actual:
        return {"exact": False, **actual}
    result = {"expected_code": case["code"], "actual_code": actual["code"],
              "exit_equal": case["code"] == actual["code"]}
    for stream in ("stdout", "stderr"):
        expected = expected_bytes(case, stream, base, candidate_name)
        observed = actual[stream]
        result[stream + "_equal"] = expected == observed
        if expected != observed:
            result[stream + "_difference"] = first_difference(expected, observed)
            if stream == "stdout" and expected.startswith(b"{"):
                try:
                    diff = field_difference(json.loads(expected), json.loads(observed))
                    result["json_diagnostic"] = (diff or "Bytes differ despite equal parsed fields")[:600]
                except (ValueError, UnicodeError) as exc:
                    result["json_diagnostic"] = f"Cannot decode complete JSON: {exc}"[:600]
    result["exact"] = result["exit_equal"] and result["stdout_equal"] and result["stderr_equal"]
    return result


def compare(files, cases, args, baseline_path=BASELINE, golden_digest=GOLDEN_DIGEST,
            output_tag="exact-cli"):
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    digest = source.sha(json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode())
    if digest != golden_digest:
        raise ValueError(f"Unreviewed golden capture: {digest}")
    if any(baseline[k] != value for k, value in REFERENCE.items()):
        raise ValueError("Reference provenance differs")
    if baseline["fixture_sha256"] != fixture_manifest(files):
        raise ValueError("Fixture hashes differ")
    recorded = baseline["cases"]
    if {key: case["args"] for key, case in recorded.items()} != cases:
        raise ValueError("Command list differs from recorded reference")
    groups = {name.split("/")[0] for name in cases}
    selection = set(args.case or ())
    requested = set(args.group or ())
    if invalid := (selection - set(cases)) | (requested - groups):
        raise ValueError(f"No such case/group: {sorted(invalid)}")
    subset = bool(requested or selection)
    if subset:
        cases = {k: v for k, v in cases.items() if k in selection or k.split("/")[0] in requested}
    result = {"golden_sha256": digest, "action": args.action, "cases": {}}
    totals, passes = Counter(), Counter()
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=ROOT) as temp:
        base = Path(temp)
        writes(files, base)
        if args.action == "verify":
            exe = source.install_reference(base / "reference")
            name = None
        else:
            # One immutable snapshot: no build locks or mid-run version changes.
            binary = args.exe.resolve(strict=True)
            data = binary.read_bytes()
            exe = base / "candidate" / binary.name
            exe.parent.mkdir()
            with exe.open("xb") as f:
                f.write(data)
            del data
            name = binary.name
        result.update(binary_sha256=source.sha(exe.read_bytes()), binary_name=exe.name)
        print(f"{exe.name} {result['binary_sha256']} / {len(cases)} commands", flush=True)
        for key, actual in run_cases(exe, cases, base, args.timeout, args.jobs):
            entry = inspect(recorded[key], actual, base, name)
            result["cases"][key] = entry
            group = key.split("/")[0]
            totals[group] += 1
            if entry["exact"]:
                passes[group] += 1
            else:
                detail = (entry.get("process_error") or entry.get("json_diagnostic") or
                          entry.get("stdout_difference", {}).get("actual") or
                          entry.get("stderr_difference", {}).get("actual") or
                          f"exit code: {entry.get('expected_code')} != {entry.get('actual_code')}")
                print(f"DIFF {key}: {ascii(detail)[:220]}", flush=True)
            if len(result["cases"]) % 20 == 0:
                print(f"{len(result['cases'])}/{len(cases)} complete", flush=True)
    stats = {"exact": sum(passes.values()), "total": len(cases),
             "groups": {g: {"exact": passes[g], "total": totals[g]} for g in sorted(totals)}}
    for metric in ("exit_equal", "stdout_equal", "stderr_equal"):
        stats[metric] = sum(case.get(metric, False) for case in result["cases"].values())
    stats["process_errors"] = sum("process_error" in case for case in result["cases"].values())
    result["summary"] = stats
    report = ("reference" if output_tag == "exact-cli" else "reference-" + output_tag) if args.action == "verify" else output_tag
    destination = ("subset-" if subset else "") + report
    source.write_json(source.OUT / (destination + ".json"), result)
    print(json.dumps(stats))
    return int(stats["exact"] != stats["total"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("list", "compare", "verify", "record"))
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    parser.add_argument("--case", action="append", metavar="GROUP/NAME", help="Repeatable exact case name")
    parser.add_argument("--group", action="append", help="Repeatable group; union with --case")
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 5))
    parser.add_argument("--timeout", type=int, default=90, help="Seconds per command")
    args = parser.parse_args()
    files, primary = inputs()
    cases = commands(primary)
    if args.action == "list":
        for key, argv in cases.items():
            print(key, ascii(argv))
        return 0
    if os.name != "nt":
        parser.error("Exact-byte comparison uses the Windows 4.1.0 CLI contract.")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    source.verify_source(source.SOURCE)
    if args.action == "record":
        if args.case or args.group:
            parser.error("Partial reference captures are not supported")
        return record(files, cases, args.timeout, args.jobs)
    return compare(files, cases, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"exact_cli: {exc}", file=sys.stderr)
        sys.exit(2)
