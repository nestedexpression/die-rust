#!/usr/bin/env python3
"""Windows: paired process-to-action timings on generated, inert documents.

python -I -B tools/gui_paired_latency.py --label test1 --repeat 6 \
    --exe ../binaryfacet-windows-x64/BinaryFacet.exe --sha256 <verified-sha256> \
    --reference tools/reference/die_win64_4.1.0.zip

No user desktop, screenshot, global input, arbitrary document or network access.
Visible/WM_NULL is NOT scan completion. The stronger endpoint is the first
responding, owned Hex child reached via the real Advanced control. The nested
Inspector proves that Hex controls work, not GPU completion or pixel parity.
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_capture as g  # noqa: E402
import gui_focus_recovery as focus  # noqa: E402

ROOT = g.source.RUST
CLOCK = time.perf_counter
POLL, RETRY = 0.002, 0.050
CASES = ("empty", "binary", "pe32", "binary16m")
ORDERS = (("qt", "binaryfacet"), ("binaryfacet", "qt"))
DB = "111e3f5b45fdd0cd27b7ed19a0214fd7029ca844449194bca4f736de93e4db3d"
CUSTOM = "edca93921189b2a32ab3dbaa81ae2b88678ab66808e4f70ed9958c54e0e44c97"
send = g.bind(g.U, "SendMessageTimeoutW", W.LPARAM, g.PTR, W.UINT, W.WPARAM,
              W.LPARAM, W.UINT, W.UINT, C.POINTER(C.c_size_t))
cpu_times = g.bind(g.K, "GetProcessTimes", W.BOOL, g.PTR, *([C.POINTER(C.c_uint64)] * 4))


def ms(start):
    return round((CLOCK() - start) * 1000, 3)


def cpu(proc):
    fields = [C.c_uint64() for _ in range(4)]
    g.check(cpu_times(proc.hProcess, *(C.byref(v) for v in fields)), "child CPU time")
    return (fields[2].value + fields[3].value) / 10000


def fixture(case):
    if case == "empty":
        return b""
    if case == "binary16m":
        return bytes(range(256)) * 65536
    return g.fixture(case)[1]


def install(base, args):
    src = args.exe.resolve(strict=True)
    package = ROOT.parent / "binaryfacet-windows-x64"
    if (args.exe.is_symlink() or not (src.is_relative_to(ROOT) or src.parent == package)
            or src.name.lower() not in ("binaryfacet.exe", "binaryfacet-gui.exe")):
        raise ValueError("Expected a local project release GUI")
    raw = src.read_bytes()
    if g.source.sha(raw) != args.sha256:
        raise ValueError("BinaryFacet snapshot differs from requested SHA-256")
    candidate = base / "bf" / "BinaryFacet.exe"
    candidate.parent.mkdir()
    with candidate.open("xb") as f:
        f.write(raw)
    if g.source.sha(candidate.read_bytes()) != args.sha256:
        raise ValueError("BinaryFacet snapshot copy is damaged")
    archive = args.reference.resolve(strict=True)
    if archive.name != "die_win64_4.1.0.zip" or archive.parent.name != "reference":
        raise ValueError("Expected reference/die_win64_4.1.0.zip")
    # Use the existing pinned ZIP + native image validation and path guard.
    here = g.source.HERE
    try:
        g.source.HERE = archive.parent.parent
        (base / "qt").mkdir()
        qt = g.install_reference(base / "qt", False)
    finally:
        g.source.HERE = here
    # A stock Qt installation and BinaryFacet ship different rules. Use the
    # same verified curated set, not whichever DB happens to be on the PATH.
    counts = {}
    for part, digest in (("db", DB), ("db_custom", CUSTOM)):
        directory = ROOT / part
        rows = []
        for f in g.source.files_in(directory):
            rel = f.relative_to(directory)
            data = f.read_bytes()
            rows.append((rel.as_posix(), g.source.sha(data)))
            destination = base / "shared" / part / rel
            destination.parent.mkdir(exist_ok=True, parents=True)
            with destination.open("xb") as writer:
                writer.write(data)
        actual = g.source.sha("".join(f"{h}  {p}\n" for p, h in sorted(rows)).encode())
        if actual != digest:
            raise ValueError(f"{part}: unverified rule tree")
        counts[part] = {"files": len(rows), "sha256": actual}
    return {"qt": qt, "binaryfacet": candidate}, counts


def profile(base, work, exe, is_qt):
    env = focus.private_env(work)
    main, custom = (base / "shared" / leaf for leaf in ("db", "db_custom"))
    if is_qt:
        env["QT_PLUGIN_PATH"] = str(exe.parent)
        ini = exe.parent / "die.ini"
        if ini.is_symlink() or ini.resolve() != ini:
            raise ValueError("Invalid portable test settings")
        ini.write_text("[View]\nAdvanced=true\n[Scan]\n"
                       f"Die\\Database\\Main\\Path={main.as_posix()}\n"
                       f"Die\\Database\\Custom\\Path={custom.as_posix()}\n", encoding="utf-8")
    else:
        env["BINARYFACET_DATA"] = str(base / "shared")
        ini = Path(env["BINARYFACET_GUI_CONFIG"]) / "binaryfacet-gui.json"
        config = {"advanced": True, "db": str(main), "custom": str(custom)}
        ini.write_text(json.dumps(config), encoding="utf-8")
    return env, ini


def responsive(w, pid):
    if not g.owned(w["hwnd"], pid) or not g.is_enabled(w["hwnd"]):
        return False
    result = C.c_size_t()
    # WM_NULL with SMTO_BLOCK | SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT.
    return bool(send(w["hwnd"], 0, 0, 0, 0x23, 30, C.byref(result)))


def observe(proc, desk):
    if g.wait(proc.hProcess, 0) != 0x102:
        raise RuntimeError("Private child exited during trial")
    return g.windows(desk, proc.pid)


def main_window(proc, desk, start, row):
    while CLOCK() - start < 30:
        for w in observe(proc, desk):
            if w["client"] != [942, 500]:
                continue
            if w["dpi"] != 96:
                raise RuntimeError("This fixed-layout test needs 100% scaling")
            if "visible_ms" not in row:
                row["visible_ms"] = ms(start)
            if responsive(w, proc.pid):
                row.update(main_ping_ms=ms(start), main_cpu_ms=cpu(proc))
                return w
        time.sleep(POLL)
    raise RuntimeError("No responding main client")


def open_child(proc, desk, owner, point, title, size):
    """Retry only while the original parent is visible, enabled and owned."""
    started = CLOCK()
    attempted = 0
    last = -1.0
    while CLOCK() - started < 12:
        current = None
        child = None
        current_windows = observe(proc, desk)
        for w in current_windows:
            if w["hwnd"] == owner["hwnd"] and w["client"] == owner["client"]:
                current = w
            if w["title"] == title and w["client"] == size and w["enabled"]:
                child = w
        if child is not None:
            if current and not current["enabled"] and responsive(child, proc.pid):
                if (not attempted or child["dpi"] != 96
                        or focus.get_window(child["hwnd"], focus.GW_OWNER) != owner["hwnd"]):
                    raise RuntimeError("Unverified child or owner")
                return child, attempted
        elif (current and current["enabled"] and CLOCK() - last >= RETRY and responsive(current, proc.pid)):
            last = CLOCK()
            g.click(current, proc.pid, point[0] + (attempted % 2), point[1], immediate=True)
            attempted += 1
        time.sleep(POLL)
    windows = [(w["client"], w["enabled"]) for w in current_windows]
    raise RuntimeError(f"No {title} child after {attempted} local clicks; windows: {windows}")


def dismiss(proc, desk, view, owner):
    if not g.owned(view["hwnd"], proc.pid) or not g.is_enabled(view["hwnd"]):
        raise RuntimeError("Lost expected test child")
    g.check(g.post(view["hwnd"], 0x10, 0, 0), "close owned child")
    deadline = CLOCK() + 10
    while CLOCK() < deadline:
        windows = observe(proc, desk)
        if all(w["hwnd"] != view["hwnd"] for w in windows) and any(
                w["hwnd"] == owner["hwnd"] and responsive(w, proc.pid) for w in windows):
            return
        time.sleep(POLL)
    raise RuntimeError("Closing child did not restore parent")


def sample(base, desktop, desk, exe, scheme, doc, case, work):
    qt = scheme == "qt"
    env, ini = profile(base, work, exe, qt)
    args = [str(doc)] if doc else []
    row = {"build": scheme, "case": case}
    start = CLOCK()
    proc = g.spawn(exe, args, exe.parent, desktop, env)
    try:
        root = main_window(proc, desk, start, row)
        if doc:
            title, size = ("PE", [1348, 485]) if case == "pe32" else ("Binary", [815, 486])
            point = (587 if qt else 518, 136)
            view, n = open_child(proc, desk, root, point, title, size)
            row.update(launch_hex_ms=ms(start), hex_cpu_ms=cpu(proc), hex_clicks=n)
            sub, n = open_child(proc, desk, view, (size[0] - 111, 50), "Inspector", [640, 540])
            row.update(launch_inspector_ms=ms(start), inspector_cpu_ms=cpu(proc),
                       inspector_clicks=n, hex_title=title, hex_client=size)
            time.sleep(0.120)
            dismiss(proc, desk, sub, view)
            time.sleep(0.120)
            dismiss(proc, desk, view, root)
            time.sleep(0.120)
        if not g.owned(root["hwnd"], proc.pid) or not g.is_enabled(root["hwnd"]):
            raise RuntimeError("Main client was not restored")
        g.check(g.post(root["hwnd"], 0x10, 0, 0), "close root")
        code = g.D()
        if (g.wait(proc.hProcess, 8000) != 0 or not g.exit_code(proc.hProcess, C.byref(code))
                or code.value != 0):
            raise RuntimeError("Application did not close normally")
        row["exit"] = code.value
    finally:
        focus.shutdown(desk, proc)
    if qt:
        saved = ini.read_text(encoding="utf-8-sig")
        if "Advanced=true" not in saved or "ScanAfterOpen=true" not in saved or any(
                f"Die\\Database\\{key}\\Path={directory.as_posix()}" not in saved
                for key, directory in [("Main", base / "shared/db"),
                                       ("Custom", base / "shared/db_custom")]):
            raise RuntimeError("Qt test profile did not preserve the paired rule trees")
    else:
        saved = json.loads(ini.read_bytes())
        if not (saved["advanced"] and saved["scan_after_open"] and saved["analysis"]
                and Path(saved["custom"]) == base / "shared/db_custom"
                and (saved["db"] is None or Path(saved["db"]) == base / "shared/db")):
            raise RuntimeError("BinaryFacet test settings did not persist")
    row["profile_verified"] = True
    return row


def summarize(pairs):
    metrics = [k for k in pairs[0]["qt"] if k.endswith("_ms")]
    out = {}
    for key in metrics:
        qt = [p["qt"][key] for p in pairs]
        bf = [p["binaryfacet"][key] for p in pairs]
        out[key] = {"qt_median": round(statistics.median(qt), 3),
                    "binaryfacet_median": round(statistics.median(bf), 3),
                    "qt_range": [min(qt), max(qt)], "binaryfacet_range": [min(bf), max(bf)],
                    "binaryfacet_faster": sum(r < q for r, q in zip(bf, qt)),
                    "pairs": len(pairs),
                    "median_delta_ms": round(statistics.median(r-q for r, q in zip(bf, qt)), 3)}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="Short alphanumeric, never reused")
    parser.add_argument("--reference", type=Path,
                        default=g.source.HERE / "reference/die_win64_4.1.0.zip")
    parser.add_argument("--exe", type=Path, default=ROOT / "BinaryFacet.exe")
    parser.add_argument("--sha256", required=True, type=str.lower, help="Expected GUI digest")
    parser.add_argument("--repeat", type=int, default=6)
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--pilot", action="store_true", help="One setup probe only; not a score")
    args = parser.parse_args()
    if not (args.label.isascii() and args.label.isalnum() and len(args.label) <= 48):
        parser.error("Use a short alphanumeric test label")
    if not 1 <= args.repeat <= 30:
        parser.error("Use 1..30 pairs per case")
    selected = list(dict.fromkeys(args.case or CASES))
    directory = g.source.OUT / "bench"
    if directory.resolve() != directory:
        raise ValueError("Evidence directory must be local and not redirected")
    directory.mkdir(exist_ok=True, parents=True)
    evidence = directory / f"gui-pairs-{args.label}.json"
    rounds = 0 if args.pilot else args.repeat
    report = {
        "schema": 1, "completed": False, "pairs": rounds, "pilot": args.pilot,
        "diagnose_no_analysis": False,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "archive": g.source.CLI_ZIP_HASH,
        "binaries": {"binaryfacet": args.sha256, "qt": g.REF_GUI_HASH},
        "setup": {
            "advanced": True, "auto_scan": True, "same_input_and_db": True, "dpi": 96,
            "fresh_process_and_profile": True, "cache_flushed": False,
            "discarded_warmups_per_case": 1, "private_desktop": True,
            "retry_ms": int(RETRY*1000), "poll_ms": int(POLL*1000),
            "visible_ms": "First 942x500 main HWND, not necessarily enabled.",
            "main_ping_ms": "First enabled main replying to WM_NULL, not scan completion.",
            "launch_hex_ms": "Process creation to responding modal Hex via real Advanced control.",
            "launch_inspector_ms": "Process creation to responding nested 640x540 Inspector.",
            "cpu_ms": "Cumulative child kernel + user time at endpoint; may exceed elapsed time.",
            "limitations": "HWND endpoints, not GPU pixels, visual smoothness or result equivalence. "
                           "Control probes retry until accepted; include polling, native message handling "
                           "and application scheduling. Advanced always enabled. No cold-cache claim."
        },
        "cases": {}, "summary": {}
    }
    # Never overwrite an earlier observation. The private evidence includes no
    # local paths, window text derived from filenames, or screenshot contents.
    with evidence.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
    desktop, desk = g.new_desktop()
    try:
        with tempfile.TemporaryDirectory(prefix="paired-gui-", dir=g.source.HERE) as temp:
            base = Path(temp)
            binaries, report["database"] = install(base, args)
            for i, case in enumerate(selected):
                raw = fixture(case)
                digest = g.source.sha(raw)
                doc = (base / (case + ".bin")) if raw else None
                if doc:
                    doc.write_bytes(raw)
                rows = report["cases"][case] = {"bytes": len(raw), "sha256": digest, "measured": []}
                for n in range(rounds + 1):
                    order = ORDERS[(n+i+1) % 2]
                    result = {"order": order}
                    if n:
                        rows["measured"].append(result)
                    else:
                        rows["warmup"] = result
                    for scheme in order:
                        print(case, n, scheme, flush=True, end=" ")
                        work = base / f"{i}-{n}-{scheme}"
                        row = result[scheme] = sample(base, desktop, desk, binaries[scheme], scheme,
                                                     doc, case, work)
                        print(json.dumps(row), flush=True)
                        if doc and g.source.sha(doc.read_bytes()) != digest:
                            raise RuntimeError("The test input changed during inspection")
                        g.source.write_json(evidence, report)
                if rounds:
                    report["summary"][case] = summarize(rows["measured"])
        report["completed"] = True
    finally:
        g.close_desktop(desk)
        report["ended_utc"] = datetime.now(timezone.utc).isoformat()
        g.source.write_json(evidence, report)
    print("Paired GUI checks completed:", evidence.name, flush=True)


if __name__ == "__main__":
    main()
