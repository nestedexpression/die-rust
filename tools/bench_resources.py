#!/usr/bin/env python3
"""Windows release resource measurements. Reads only our own subprocess handles.

Call process_metrics(p) immediately after communicate(), before leaving the
Popen context. No process enumeration, injection or sampling is performed.
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
import datetime
from functools import lru_cache
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile


class _MemoryCounters(C.Structure):
    _fields_ = [("cb", W.DWORD), ("PageFaultCount", W.DWORD)] + [
        (field, C.c_size_t) for field in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
            "PagefileUsage", "PeakPagefileUsage", "PrivateUsage")
    ]


class _MemoryStatus(C.Structure):
    _fields_ = [("length", W.DWORD), ("load", W.DWORD)] + [
        (field, C.c_uint64) for field in (
            "total_physical", "available_physical", "total_page", "available_page",
            "total_virtual", "available_virtual", "available_extended")
    ]


@lru_cache(maxsize=1)
def _api():
    if os.name != "nt":
        raise RuntimeError("Windows process accounting required.")
    kernel = C.WinDLL("kernel32", use_last_error=True)
    mem = kernel.K32GetProcessMemoryInfo
    mem.restype = W.BOOL
    mem.argtypes = [W.HANDLE, C.POINTER(_MemoryCounters), W.DWORD]
    cpu = kernel.GetProcessTimes
    cpu.restype = W.BOOL
    cpu.argtypes = [W.HANDLE] + [C.POINTER(C.c_uint64)] * 4
    physical = kernel.GlobalMemoryStatusEx
    physical.restype = W.BOOL
    physical.argtypes = [C.POINTER(_MemoryStatus)]
    return mem, cpu, physical


def process_metrics(p):
    """High-water marks and CPU counters for one completed CPython Popen."""
    if p.returncode is None:
        raise ValueError("Call communicate() or wait() first.")
    mem, cpu, _ = _api()
    handle = int(p._handle)
    counters = _MemoryCounters()
    counters.cb = C.sizeof(counters)
    if not mem(handle, C.byref(counters), counters.cb):
        raise C.WinError(C.get_last_error())
    if not counters.PeakWorkingSetSize or not counters.PeakPagefileUsage:
        raise RuntimeError("Windows did not preserve the terminated child's peak counters.")
    times = [C.c_uint64() for _ in range(4)]
    if not cpu(handle, *(C.byref(t) for t in times)):
        raise C.WinError(C.get_last_error())
    kernel, user = times[2].value, times[3].value
    return {
        "peak_working_set_bytes": counters.PeakWorkingSetSize,
        "peak_commit_bytes": counters.PeakPagefileUsage,
        "page_faults": counters.PageFaultCount,
        "cpu_ms": (kernel + user) / 10000,
        "kernel_ms": kernel / 10000,
        "user_ms": user / 10000,
    }


def machine():
    """Only nonidentifying system facts; no hostname, paths or serial numbers."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    info = _MemoryStatus()
    info.length = C.sizeof(info)
    if not _api()[2](C.byref(info)):
        raise C.WinError(C.get_last_error())
    version = sys.getwindowsversion()
    return {
        "cpu_model": cpu, "logical_processors": os.cpu_count(),
        "physical_ram_bytes": info.total_physical,
        "windows_build": f"{version.major}.{version.minor}.{version.build}",
        "architecture": platform.machine(), "python": platform.python_version(),
        "runner_bits": C.sizeof(C.c_void_p) * 8,
    }


# 0.1.0 Windows runtime built by the project, and the original 4.1.0 archive.
# The optional reference is independently obtained and never distributed here.
DIE_ZIP = "e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186"
DIE_CLI = "b4b4ae5a1ad3d896f31a637858fcde12f7f2c717fc0501a8b27c02564106b2e2"
RELEASE_CLI = "66308bfc4bb87eb4dd9cd0bc1e5c40115c2583454a44d4902decaef69c948aba"
SUITE = "version-startup"
VERSION_LINES = {"die": b"die 4.1.0\r\n", "binaryfacet": b"BinaryFacet 4.1.0\r\n"}


def _group(name):
    parts = name.lower().split("/")
    tail = parts[-1]
    if tail.endswith(".exe"):
        return "executables"
    if tail.endswith(".dll"):
        return "runtime_dlls"
    if parts[0] in ("db", "db_custom", "db_extra", "db_templates", "dbs_special"):
        return "die_scripts"
    if parts[0] == "yara_rules" or parts[:2] == ["resources", "yara-default"]:
        return "yara_data"
    return "other_files"


def _inventory(entries):
    """Count regular-file payload bytes; do not compare a ZIP to a directory."""
    groups = {}
    manifest = {}
    seen = set()
    executables = {}
    for relative, content in entries:
        name = relative.casefold()
        if name in seen:
            raise ValueError(f"Duplicate relative package member: {relative}")
        seen.add(name)
        digest = hashlib.sha256(content).hexdigest()
        manifest[relative] = digest
        group = _group(relative)
        summary = groups.setdefault(group, {"files": 0, "bytes": 0})
        summary["files"] += 1
        summary["bytes"] += len(content)
        if group == "executables":
            executables[relative] = {"bytes": len(content), "sha256": digest}
    listing = "".join(f"{h}  {p}\n" for p, h in sorted(manifest.items()))
    return {
        "files": len(seen),
        "bytes": sum(row["bytes"] for row in groups.values()),
        "executables_plus_dlls_bytes": sum(groups.get(k, {}).get("bytes", 0)
                                            for k in ("executables", "runtime_dlls")),
        "groups": groups,
        "manifest_sha256": hashlib.sha256(listing.encode("utf-8")).hexdigest(),
        "executables": executables,
    }


def _package_files(base):
    for path in base.rglob("*"):
        if path.is_symlink() or path.is_junction():
            raise ValueError("Redirected member in candidate package")
        if path.is_file():
            yield path.relative_to(base).as_posix(), path.read_bytes()


def _prepare(zipfile_path, package_dir, stage, candidate_hash):
    raw = zipfile_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIE_ZIP:
        raise ValueError("Wrong Windows reference ZIP; no executable launched")
    original, candidate = stage / "die", stage / "binaryfacet"
    original.mkdir()
    candidate.mkdir()
    if not package_dir.is_dir() or package_dir.is_symlink() or package_dir.is_junction():
        raise ValueError("Expected the clean BinaryFacet runtime directory")
    for name in ("BinaryFacet.exe", "binaryfacet-cli.exe", "binaryfacet-update.exe"):
        if not (package_dir / name).is_file():
            raise ValueError(f"Missing package entry: {name}")
    if any((package_dir / name).exists() for name in ("src", "target", "Cargo.toml")):
        raise ValueError("Measure a release runtime, not a build or source directory")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        reference = _inventory((item.filename, archive.read(item))
                               for item in archive.infolist() if not item.is_dir())
        for item in archive.infolist():
            if not re.fullmatch(r"(?:diec\.exe|[A-Za-z0-9_]+\.dll|platforms/q(?:offscreen|windows)\.dll|portable)",
                                item.filename):
                continue
            path = original / item.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:
                f.write(archive.read(item))
    inventory = {"die": reference, "binaryfacet": _inventory(_package_files(package_dir))}
    binary = (package_dir / "binaryfacet-cli.exe").read_bytes()
    paths = {"die": original / "diec.exe", "binaryfacet": candidate / "binaryfacet-cli.exe"}
    with paths["binaryfacet"].open("xb") as f:
        f.write(binary)
    for name, digest in (("die", DIE_CLI), ("binaryfacet", candidate_hash)):
        if (hashlib.sha256(paths[name].read_bytes()).hexdigest() != digest
                or inventory[name]["executables"][paths[name].name]["sha256"] != digest):
            raise ValueError(f"{name}: executable hash mismatch; no executable launched")
    return inventory, paths


def _environment(work):
    # Avoid loading plug-ins or per-user configuration from the caller.
    system = Path(os.environ["SystemRoot"])
    env = {"SystemRoot": str(system), "WINDIR": str(system),
           "PATH": os.pathsep.join((str(system / "System32"), str(system))),
           "QT_QPA_PLATFORM": "offscreen"}
    for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE"]:
        path = work / key
        path.mkdir()
        env[key] = str(path)
    return env


def _version(name, exe, work, env):
    # Deliberately use the same path for both CLIs, including redirection,
    # startup, loader, option handling, stream capture and process exit.
    start = time.perf_counter_ns()
    with subprocess.Popen([exe.name, "--version"], executable=str(exe),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, shell=False, cwd=work, env=env,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            stdout, stderr = child.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise
        elapsed = (time.perf_counter_ns() - start) / 1e6
        counters = process_metrics(child)
        if child.returncode != 0 or stdout != VERSION_LINES[name] or stderr:
            raise RuntimeError(f"Invalid {name} --version response; cannot score this comparison")
        return {
            "wall_ms": elapsed, **counters, "exit": child.returncode,
            "stdout": stdout.decode("ascii"), "stderr": "",
            "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
            "semantic_match": True,
        }


def _distribution(values):
    ordered = sorted(values)
    return {
        "n": len(ordered), "min": ordered[0],
        "p10": ordered[math.ceil(0.1 * len(ordered)) - 1],
        "median": statistics.median(ordered),
        "p90": ordered[math.ceil(0.9 * len(ordered)) - 1],
        "max": ordered[-1],
    }


def _summarize(pairs):
    summary = {}
    for field in ("wall_ms", "cpu_ms", "peak_working_set_bytes", "peak_commit_bytes",
                  "page_faults"):
        die = [row["die"][field] for row in pairs]
        facet = [row["binaryfacet"][field] for row in pairs]
        d, b = _distribution(die), _distribution(facet)
        summary[field] = {
            "die": d, "binaryfacet": b,
            "die_over_binaryfacet_medians": d["median"] / b["median"] if b["median"] else None,
            "binaryfacet_minus_die_paired": _distribution([b - d for d, b in zip(die, facet)]),
            "binaryfacet_lower_pairs": sum(b < d for d, b in zip(die, facet)),
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description="Windows release sizes and version-only launch cost")
    parser.add_argument("--package", type=Path, required=True, help="Clean BinaryFacet Windows runtime")
    parser.add_argument("--reference", type=Path, required=True, help="Pinned upstream Windows ZIP")
    parser.add_argument("--cli-sha256", default=RELEASE_CLI,
                        help="Expected SHA-256 of your own trusted BinaryFacet 0.1.0 build")
    parser.add_argument("--pairs", type=int, default=30)
    parser.add_argument("--inventory-only", action="store_true", help="No child processes")
    parser.add_argument("--label", required=True, help="Alphanumeric, e.g. win01; will not overwrite")
    args = parser.parse_args()
    if os.name != "nt" or sys.version_info < (3, 12) or C.sizeof(C.c_void_p) != 8:
        parser.error("Use Windows x64 CPython 3.12+")
    if not re.fullmatch("[0-9a-fA-F]{64}", args.cli_sha256):
        parser.error("Provide the complete approved SHA-256")
    if not re.fullmatch("[A-Za-z0-9_-]{1,48}", args.label):
        parser.error("Invalid label")
    if args.pairs < 2 or args.pairs > 200 or args.pairs % 2:
        parser.error("Use an even number of pairs between 2 and 200")
    here = Path(__file__).resolve().parent
    output = here / "results" / "bench" / f"resources-{args.label}.json"
    if not output.resolve().is_relative_to(here) or output.exists():
        parser.error("Provide a fresh output label within tools/results/bench")
    result = {
        "schema": 1, "suite": "runtime-inventory" if args.inventory_only else SUITE,
        "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "machine": machine(), "archive_sha256": DIE_ZIP,
        "binaries": {"die": DIE_CLI, "binaryfacet": args.cli_sha256.lower()},
        "inventory_method": "logical file bytes; includes DLLs and all bundled data; excludes directories",
        "manifest_method": "sha256 of UTF-8 concatenated file_sha256 + two spaces + relative POSIX path + LF, sorted by path",
    }
    with tempfile.TemporaryDirectory(prefix="scanner-version-") as temp:
        stage = Path(temp)
        result["packages"], paths = _prepare(args.reference, args.package, stage,
                                             args.cli_sha256.lower())
        for name, facts in result["packages"].items():
            print(name, "logical bytes", facts["bytes"], "files", facts["files"], flush=True)
        if not args.inventory_only:
            work = stage / "work"
            work.mkdir()
            env = _environment(work)
            result.update({
                "argv": ["--version"], "warmups": [], "pairs": [],
                "contract": "exact expected product name plus the same 4.1.0 version, CRLF, exit 0, empty stderr",
                "cache": "new processes; filesystem caches not cleared",
                "timing": "perf_counter_ns before Popen through communicate; pipes; no console window",
                "pair_order": "die first on even 0-based pairs, BinaryFacet first on odd pairs",
                "stats": "median and nearest-rank p10/p90; all measured samples; 2 warm-up pairs excluded",
            })
            for i in range(-2, args.pairs):
                order = ["die", "binaryfacet"] if i % 2 == 0 else ["binaryfacet", "die"]
                pair = {"index": i, "order": order}
                for name in order:
                    pair[name] = _version(name, paths[name], work, env)
                result["warmups" if i < 0 else "pairs"].append(pair)
            result["summary"] = _summarize(result["pairs"])
    result["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result["complete"] = True
    output.parent.mkdir(exist_ok=True, parents=True)
    with output.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write("\n")
    print(output.name, "complete", flush=True)
    for key, row in result.get("summary", {}).items():
        print(key, "medians:", row["die"]["median"], "vs", row["binaryfacet"]["median"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
