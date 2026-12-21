#!/usr/bin/env python3
"""Build a reference-only detector from the pinned XYara libyara C sources.

This tool does not fetch files, install anything, or change the Rust build.
Supply the pinned official archives in the locations listed by --help.
"""
import argparse
import hashlib
import pathlib
import subprocess
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
WORK = HERE / "yara-ref"
XYARA_COMMIT = "4b67cb558ac1e6164ec9a4f4f9efa046f7ce8e0d"
XYARA_SHA256 = "83be82e30ffba08e5c8034ac2eeb9263378aa907e8a1fe6194c663db99415dfd"
DIE_SHA256 = "e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186"
REF_DB = HERE.parent / "yara_rules_4.1.0"
RELEASE_FILES = ("crypto_signature.yar", "DiE_BasicHeuristics_by_DosX.yar",
                 "DiE_EnhancedHeuristics_by_DosX.yar", "DiE_InterestingThings_by_DosX.yar",
                 "DosX_Heuristic.yar", "info.ini", "malware_analisys.yar", "packer.yar",
                 "packer_compiler_signatures.yar")

def verified(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"{path.name}: archive hash mismatch")
    return zipfile.ZipFile(path)

def stage(root, relative, data):
    p = pathlib.PurePosixPath(relative)
    if p.is_absolute() or ".." in p.parts or "\\" in relative or ":" in relative:
        raise ValueError(f"unsafe archive member: {relative}")
    dst = root / p
    if not dst.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"path outside staging directory: {relative}")
    if dst.exists():
        if dst.read_bytes() != data:
            raise ValueError(f"unexpected file already exists: {dst}")
    else:
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(data)

def prepare():
    with verified(HERE / "reference" / "die_win64_4.1.0.zip", DIE_SHA256) as archive:
        for name in RELEASE_FILES:
            stage(REF_DB, name, archive.read("yara_rules/" + name))
    with verified(WORK / "xyara.zip", XYARA_SHA256) as archive:
        prefix = f"XYara-{XYARA_COMMIT}/3rdparty/yara/"
        for entry in archive.infolist():
            if entry.filename.startswith(prefix) and not entry.is_dir():
                name = entry.filename[len(prefix):]
                if name == "CMakeLists.txt" or name.startswith("src/"):
                    stage(WORK / "classic", name, archive.read(entry))
    stage(WORK, "CMakeLists.txt", b"""cmake_minimum_required(VERSION 3.14)
project(yara_oracle LANGUAGES C)
set(CMAKE_C_STANDARD 11)
add_subdirectory(classic)
add_executable(yara_oracle ../yara_oracle.c)
target_include_directories(yara_oracle PRIVATE classic/src/include)
target_link_libraries(yara_oracle PRIVATE yara)
if(WIN32)
    target_compile_definitions(yara_oracle PRIVATE YR_BUILDING_STATIC_LIB _CRT_SECURE_NO_WARNINGS)
    target_link_libraries(yara_oracle PRIVATE advapi32)
endif()
""")

def main():
    parser = argparse.ArgumentParser(description=__doc__,
        epilog="Expects tools/yara-ref/xyara.zip and tools/reference/die_win64_4.1.0.zip")
    parser.add_argument("--stage-only",action="store_true")
    args = parser.parse_args()
    prepare()
    print("Verified the pinned release and XYara source archives.", flush=True)
    if args.stage_only:
        return
    subprocess.run(["cmake", "-S", str(WORK), "-B", str(WORK / "build"),
                    "-DCMAKE_BUILD_TYPE=Release"], check=True)
    subprocess.run(["cmake","--build",str(WORK / "build"),"--config","Release",
                    "--parallel","2","--target","yara_oracle"], check=True)

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.CalledProcessError) as err:
        print(f"Reference build failed: {err}", file=sys.stderr)
        sys.exit(2)
