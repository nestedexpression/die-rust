#!/usr/bin/env python3
"""Compare DiE's pinned classic YARA 4.5.2 with BinaryFacet's public Rust engine.

Windows x64, Python 3.10+, CMake + MSVC. No network, private rules or DiE
installation required. Supply the official source archive for XYara commit
4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d (SHA-256 verified before extraction).
Use a trusted checkout and CLI. From the project root, after building the CLI:

    python -I -B tools/yara_formats_compare.py --prepare-classic path/to/xyara.zip
    python -I -B tools/yara_formats_compare.py --prepare-rust
    python -I -B tools/yara_formats_compare.py --cli target/release/binaryfacet.exe --rounds 8

The first command builds two test-only C executables; the second runs
cargo test --release --no-run and saves the instrumented library test path.
Set CARGO_TARGET_DIR normally if using a shared build directory. Use --slot
to retain an additional Rust revision. --rounds 0 checks the full ordered
scan records only. Never pass an untrusted executable. Only generated static
data is scanned. Output is written to the ignored target/yara-formats area.

The timer does NOT measure the DiE or BinaryFacet GUI or end-to-end CLI speed.
Compile = first engine initialization and loading one local source file.
Warm = precompiled, in-memory calls with a 60-second timeout, full offsets
enabled, one untimed prepass. Classic counts hits in its scan callbacks.
Rust builds the ordinary owned report as well; neither writes JSON in the
timed interval. The CLI comparison separately checks full ordered records.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
WORK = PROJECT / "target" / "yara-formats"
PUBLIC = PROJECT / "resources/yara-default/formats.yar"
sys.path.insert(0, str(HERE))
import parity
import yara_parity
import yara_prepare

TEST = "yara::tests::profile_public_formats"
SHA = "5ed23b8c2852c2464b417ef12a9afdfaafc2acc085646fa060fed06dcef886e8"
CMAKE = r"""
cmake_minimum_required(VERSION 3.14)
project(yara_formats C)
set(CMAKE_C_STANDARD 11)
add_subdirectory(classic)
foreach(app yara_oracle yara_speed)
    add_executable(${app} ${app}.c)
    target_include_directories(${app} PRIVATE classic/src/include)
    target_link_libraries(${app} PRIVATE yara)
    if(WIN32)
        target_compile_definitions(${app} PRIVATE YR_BUILDING_STATIC_LIB _CRT_SECURE_NO_WARNINGS)
        target_link_libraries(${app} PRIVATE advapi32)
    endif()
endforeach()
"""

C_SOURCE = r'''
/* Test-only classic 4.5.2 in-memory scan driver. No application linkage. */
#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <yara.h>
#ifdef _WIN32
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER q, f;
    QueryPerformanceCounter(&q);
    QueryPerformanceFrequency(&f);
    return q.QuadPart / f.QuadPart * 1000000000ULL +
        q.QuadPart % f.QuadPart * 1000000000ULL / f.QuadPart;
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}
#endif
typedef struct { uint64_t ns, matches, points, checksum, callbacks; } Stats;
static int sample(YR_SCAN_CONTEXT *ctx, int msg, void *data, void *opaque) {
    Stats *s = (Stats *)opaque;
    if (msg == CALLBACK_MSG_TOO_MANY_MATCHES) return CALLBACK_ERROR;
    if (msg == CALLBACK_MSG_RULE_NOT_MATCHING) s->callbacks++;
    if (msg != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    s->callbacks++;
    s->matches++;
    YR_RULE *rule = (YR_RULE *)data;
    YR_STRING *str = NULL;
    YR_MATCH *hit = NULL;
    yr_rule_strings_foreach(rule, str) {
        yr_string_matches_foreach(ctx, str, hit) {
            s->points++;
            s->checksum = s->checksum * 65599ULL + (uint64_t)hit->offset * 131 + hit->match_length;
        }
    }
    return CALLBACK_CONTINUE;
}
static size_t size_of_sample(int n) { return n<32 ? 1024 : 4*1024*1024; }
static uint8_t *input[36];
static Stats batch(YR_RULES *rules, int first, int end, int repeat) {
    Stats s = {0};
    uint64_t start = now_ns();
    for (int pass=0; pass<repeat; ++pass) {
        for (int i=first; i<end; ++i) {
            if (yr_rules_scan_mem(rules, input[i], size_of_sample(i),
                SCAN_FLAGS_REPORT_RULES_MATCHING | SCAN_FLAGS_REPORT_RULES_NOT_MATCHING,
                sample, &s, 60) != ERROR_SUCCESS) exit(5);
        }
    }
    s.ns=now_ns()-start;
    if (s.callbacks != (uint64_t)16*(end-first)*repeat) exit(6);
    return s;
}
static void emit(Stats s) {
    printf("[%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "]",
           s.ns, s.matches, s.points, s.checksum);
}
int main(void) {
    if (strcmp(YR_VERSION, "4.5.2")) return 1;
    for (int i=0; i<36; i++) {
        char name[16];
        snprintf(name, sizeof(name), "%02d.bin", i);
        FILE *f=fopen(name,"rb");
        size_t n=size_of_sample(i);
        input[i]=(uint8_t*)malloc(n);
        if (!f || !input[i] || fread(input[i],1,n,f)!=n || fgetc(f)!=EOF) return 2;
        fclose(f);
    }
    YR_COMPILER *compiler=NULL;
    YR_RULES *rules=NULL;
    uint64_t start=now_ns();
    if (yr_initialize()!=ERROR_SUCCESS || yr_compiler_create(&compiler)!=ERROR_SUCCESS) return 3;
    FILE *f=fopen("formats.yar","r");
    if (!f || yr_compiler_add_file(compiler,f,"formats","formats.yar")) return 4;
    fclose(f);
    if (yr_compiler_get_rules(compiler,&rules)!=ERROR_SUCCESS || !rules || rules->num_rules!=16) return 4;
    yr_compiler_destroy(compiler);
    uint64_t cold=now_ns()-start;
    batch(rules,0,36,1);
    Stats a=batch(rules,0,32,32), b=batch(rules,32,36,1);
    printf("FORMAT_BENCH {\"compile_ns\":%" PRIu64 ",\"small\":",cold);
    emit(a); printf(",\"large\":"); emit(b); printf("}\n");
    yr_rules_destroy(rules);
    yr_finalize();
    for (int i=0;i<36;i++) free(input[i]);
    return 0;
}
'''


def fixtures():
    headers = [
        b'\x7fELF\x02\x01\x01', b'dex\n035\0', b'\0asm\x01\0\0\0', b'PK\x05\x06',
        b'\x1f\x8b\x08\0', b'\xfd7zXZ\0', b'BZh9', b'7z\xbc\xaf\x27\x1c',
        b'SQLite format 3\0', b'%PDF-1.7', b'\x89PNG\r\n\x1a\n\0\0\0\rIHDR',
        b'GIF89a', b'\xff\xd8\xff\xe0', b'RIFF\x04\0\0\0WAVE',
    ]
    blocks = [h.ljust(1024, b'\0') for h in headers]
    blocks += [b'\0' * 257 + b'ustar\0' + b'\0' * (1024 - 263), parity.pe(False)]
    for i, block in enumerate(blocks):
        yield f'{2*i:02}.bin', block
        at = 257 if i == 14 else 0
        yield f'{2*i+1:02}.bin', block[:at] + b'\xfe' + block[at+1:]
    size = 4 << 20
    # Inert text, fixed seed synthetic noise, a header, and two independent
    # format records. No executables or target-provided files are used.
    prefix = b'Only static data, no instructions.\n'
    yield '32.bin', (prefix * (size // len(prefix) + 1))[:size]
    yield '33.bin', hashlib.shake_256(b'YARA synthetic fixture v1').digest(size)
    yield '34.bin', blocks[9].ljust(size, b'\0')
    yield '35.bin', (blocks[13][:257] + blocks[14][257:]).ljust(size, b'\xa5')


def must(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_manifest(path, filenames):
    paths = {k: {"path": str(v.resolve(strict=True)), "sha": digest(v)} for k, v in filenames.items()}
    path.write_text(json.dumps(paths, indent=2), encoding="utf-8")


def program(manifest, key):
    entry = json.loads(manifest.read_bytes())[key]
    path = Path(entry["path"]).resolve(strict=True)
    must(path.is_file() and entry["sha"] == digest(path), f"{key} changed; prepare again")
    return path


def prepare_classic(archive):
    # Build in a new scratch directory to avoid inheriting a stale CMake
    # cache or modifying an existing upstream source or application.
    with tempfile.TemporaryDirectory(dir=WORK, prefix="classic-") as tmp:
        base = Path(tmp)
        prefix = f"XYara-{yara_prepare.XYARA_COMMIT}/3rdparty/yara/"
        with yara_prepare.verified(archive, yara_prepare.XYARA_SHA256) as z:
            for entry in z.infolist():
                if entry.filename.startswith(prefix) and not entry.is_dir():
                    name = entry.filename[len(prefix):]
                    if name == "CMakeLists.txt" or name.startswith("src/"):
                        yara_prepare.stage(base / "classic", name, z.read(entry))
        (base / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
        (base / "yara_speed.c").write_text(C_SOURCE, encoding="utf-8")
        shutil.copyfile(HERE / "yara_oracle.c", base / "yara_oracle.c")
        build = base / "build"
        subprocess.run(["cmake", "-S", str(base), "-B", str(build),
                        "-DCMAKE_BUILD_TYPE=Release"], check=True, timeout=180)
        subprocess.run(["cmake", "--build", str(build), "--config", "Release",
                        "--parallel", "2"], check=True, timeout=600)
        output = {}
        for tag in ("yara_speed", "yara_oracle"):
            exe = tag + ".exe"
            src = build / "Release" / exe
            if not src.is_file():
                src = build / exe
            output[tag] = WORK / exe
            shutil.copyfile(src, output[tag])
        write_manifest(WORK / "classic.json", output)


def prepare_rust(slot):
    env = dict(os.environ)
    env.pop("STRATA_LOCAL_YARA", None)
    cmd = ["cargo", "test", "--offline", "--release", "--locked", "--all-features",
           "--lib", "--no-run", "--message-format=json-render-diagnostics", "-j", "2"]
    raw = subprocess.check_output(cmd, cwd=PROJECT, env=env, timeout=1800)
    builds = [json.loads(row) for row in raw.splitlines() if row.strip()]
    paths = [Path(m["executable"]) for m in builds if m.get("reason") == "compiler-artifact"
             and m.get("executable") and m["target"]["name"] == "binaryfacet" and m["profile"]["test"]]
    must(len(paths) == 1, f"Expected exactly one library test binary; found {paths}")
    test = WORK / f"rust-{slot}.exe"
    shutil.copyfile(paths[0], test)
    write_manifest(WORK / f"rust-{slot}.json", {"test": test})
    print(f"Release test {slot}: {digest(test)}")


def engine(exe, work, rust):
    args = [str(exe)]
    if rust:
        args += ["--exact", TEST, "--ignored", "--nocapture", "--test-threads=1"]
    proc = subprocess.run(args, cwd=work, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=120, env=dict(os.environ, BINARYFACET_FORMATS_TEST="1"),
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    must(proc.returncode == 0, f"{exe.name}: {proc.returncode} {proc.stderr[-400:]!r}")
    rows = re.findall(rb"FORMAT_BENCH (\{[^\r\n]*\})", proc.stdout)
    must(len(rows) == 1, "Missing or ambiguous measurement")
    stats = json.loads(rows[0])
    must(stats["small"][1:3] == [512, 544] and stats["large"][1:3] == [3, 4],
         f"Unexpected count: {stats}")
    return stats


def compare(cli, slot, rounds):
    must(digest(PUBLIC) == SHA, "The public format profile changed; review its contract")
    oracle = program(WORK / "classic.json", "yara_oracle")
    files = dict(fixtures())
    with tempfile.TemporaryDirectory(dir=WORK, prefix="static-") as tmp:
        base = Path(tmp)
        # Freeze the CLI for the entire comparison; do not mutate any install.
        copied = base / "native.exe"
        shutil.copyfile(cli.resolve(strict=True), copied)
        data = base / "inputs"
        data.mkdir()
        result = yara_parity.scan("public-formats", copied, oracle, data, files,
                                  {"formats.yar": PUBLIC.read_bytes()})
        result["cli_sha256"] = digest(copied)
        result["xyara_sha256"] = yara_prepare.XYARA_SHA256
        result["inputs"] = {name: hashlib.sha256(blob).hexdigest() for name, blob in files.items()}
        must(not result["differences"], f"Different records: {result['differences']}")
        must([result[key] for key in ("scans", "rules", "classic_callbacks",
             "classic_matches", "classic_patterns")] == [36, 16, 576, 19, 21],
             "The reference workload changed")
        print("Matched 36/36 files, 16 rules, 576 classic callbacks, 19 matches, 21 locations.")
        if rounds:
            c = program(WORK / "classic.json", "yara_speed")
            r = program(WORK / f"rust-{slot}.json", "test")
            result["timing"] = timing(c, r, data, rounds)
        must(digest(data / "formats.yar") == SHA and
             all((data / n).read_bytes() == blob for n, blob in files.items()), "Input changed")
        output = WORK / (f"timing-{slot}.json" if rounds else f"records-{slot}.json")
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print("Result:", output)


def timing(c, r, work, rounds):
    engines = {"classic_4_5_2": c, "binaryfacet": r}
    reports = {key: [] for key in engines}
    expected = None
    for i in range(rounds):
        order = list(engines)[::(-1 if i % 2 else 1)]
        for label in order:
            row = engine(engines[label], work, label == "binaryfacet")
            evidence = [row[k][1:] for k in ("small", "large")]
            if expected is None:
                expected = evidence
            must(evidence == expected, f"Match or location checksum changed at {label} round {i}")
            reports[label].append(row)
    medians = {}
    for label, rows in reports.items():
        medians[label] = {
            "first_compile_ms": statistics.median(x["compile_ns"] for x in rows) / 1e6,
            "small_us_per_file": statistics.median(x["small"][0] for x in rows) / (1024*1000),
            "large_ms_per_16MiB": statistics.median(x["large"][0] for x in rows) / 1e6,
        }
    print(json.dumps(medians, indent=2))
    return {"scope": "in-memory engine, not GUI/CLI; first compile includes rule IO",
            "small": "32 x 1024 bytes repeated 32 times", "large": "4 x 4 MiB",
            "columns": ["elapsed_ns", "matches", "locations", "location_checksum"],
            "sha256": {k: digest(v) for k, v in engines.items()},
            "order": "alternating, classic first", "medians": medians, "samples": reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare-classic", type=Path, metavar="XYARA_ZIP")
    mode.add_argument("--prepare-rust", action="store_true")
    mode.add_argument("--cli", type=Path)
    parser.add_argument("--rounds", default=0, type=int, help="even paired rounds, 0 to 40")
    parser.add_argument("--slot", default="current", help="identifier for this Rust build")
    a = parser.parse_args()
    must(os.name == "nt", "This helper targets Windows x64")
    must(0 <= a.rounds <= 40 and a.rounds % 2 == 0, "Use an even number of rounds from 0 to 40")
    must(re.fullmatch(r"[a-zA-Z0-9_-]{1,30}", a.slot), "Invalid slot name")
    must(WORK.resolve() == WORK, "Refusing a redirected test directory")
    WORK.mkdir(exist_ok=True, parents=True)
    if a.prepare_classic:
        prepare_classic(a.prepare_classic)
    elif a.prepare_rust:
        prepare_rust(a.slot)
    else:
        compare(a.cli, a.slot, a.rounds)


if __name__ == "__main__":
    main()
