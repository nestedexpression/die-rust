#!/usr/bin/env python3
"""Exercise the actual Advanced inspector's owner and restore paths on Windows.

All targets are made here, on a private desktop created without switch rights.
No SendInput, hooks, global keyboard, desktop capture, physical Alt+Tab or
modification of the desktop the user is using. The default probe uses two
instances; --hex-nested uses just one, with a generated inert input. Only
the isolated instances are targeted. This exercises the ordering, disabled
owner, minimize and popup activation mechanisms, not Explorer's switcher UI.
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_capture as g  # noqa: E402

ROOT = g.source.RUST
OUT = g.OUT / "focus"
OLD = "40316d3295b0186e10f0b95a36dbbfe6e533461bdb06efb2122bed3b9a0034e5"
J = ROOT / "compat-build-4.1.0-optimized-20261213j" / "BinaryFacet.exe"
SW_HIDE, SW_SHOW, SW_MINIMIZE, SW_RESTORE = 0, 5, 6, 9
GW_OWNER, GA_ROOTOWNER = 4, 3
SWP_ASYNCWINDOWPOS, SWP_NOMOVE, SWP_NOSIZE, SWP_NOACTIVATE = 0x4000, 2, 1, 16
GWL_STYLE, GWL_EXSTYLE = -16, -20
WM_SYSCOMMAND, SC_MINIMIZE, SC_RESTORE = 0x112, 0xF020, 0xF120
WS_MINIMIZEBOX, WS_EX_TOOLWINDOW, WS_EX_APPWINDOW = 0x20000, 0x80, 0x40000
get_window = g.bind(g.U, "GetWindow", g.PTR, g.PTR, W.UINT)
ancestor = g.bind(g.U, "GetAncestor", g.PTR, g.PTR, W.UINT)
popup = g.bind(g.U, "GetLastActivePopup", g.PTR, g.PTR)
style = g.bind(g.U, "GetWindowLongW", W.LONG, g.PTR, C.c_int)
iconic = g.bind(g.U, "IsIconic", W.BOOL, g.PTR)
show = g.bind(g.U, "ShowWindowAsync", W.BOOL, g.PTR, C.c_int)


class GUI(C.Structure):
    _fields_ = [("cbSize", g.D), ("flags", g.D)] + [
        (field, g.PTR) for field in ("active", "focus", "capture", "menu", "move", "caret")
    ] + [("caretRect", W.RECT)]


gui_info = g.bind(g.U, "GetGUIThreadInfo", W.BOOL, g.D, C.POINTER(GUI))


def private_env(base):
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINARYFACET_")}
    for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE", "BINARYFACET_GUI_CONFIG"]:
        part = base / key
        part.mkdir(parents=True)
        env[key] = str(part)
    env["BINARYFACET_DATA"] = str(ROOT)
    env["QT_QPA_PLATFORM"] = "windows"
    return env


def until(call, label, timeout=12.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        item = call()
        if item:
            return item
        time.sleep(0.04)
    raise RuntimeError(f"No {label} after {timeout:g}s")


def shutdown(desk, proc):
    for delay in (900, 1200, 1500):
        if g.wait(proc.hProcess, 0) == 0:
            break
        for w in g.windows(desk, proc.pid):
            if w["enabled"] and g.owned(w["hwnd"], proc.pid):
                g.post(w["hwnd"], 0x10, 0, 0)
                break
        if g.wait(proc.hProcess, delay) == 0:
            break
    if g.wait(proc.hProcess, 0):
        # Only the process created here, via the handle returned on creation.
        g.stop(proc.hProcess, 1)
        g.wait(proc.hProcess, 2000)
    g.close(proc.hProcess)


class Probe:
    def __init__(self, desktop, desk, exe, base, qt, report):
        self.desktop, self.desk = desktop, desk
        self.exe, self.base, self.qt, self.report = exe, base, qt, report
        self.procs, self.handles = {}, {}

    def add(self, name, args):
        env = private_env(self.base / name)
        if self.report.get("wait_gpu") and name == "root":
            env["BINARYFACET_GUI_CAPTURE"] = str(self.base / "ready.png")
        if self.qt:
            env["QT_PLUGIN_PATH"] = str(self.exe.parent)
        proc = g.spawn(self.exe, args, self.exe.parent, self.desktop, env)
        self.procs[name] = proc
        w = until(lambda: next((w for w in g.windows(self.desk, proc.pid)
                               if w["client"][0] > 600 and w["enabled"]), None),
                  f"{name} window", 35)
        self.handles[name] = w["hwnd"]
        return w

    def owner(self, name):
        return self.procs["peer" if name == "peer" else "root"]

    def target(self, name):
        """Refuse stale, external or ambiguous HWNDs before any UI operation."""
        proc, hwnd = self.owner(name), self.handles[name]
        if g.wait(proc.hProcess, 0) != 0x102 or not g.owned(hwnd, proc.pid):
            raise RuntimeError(f"Stale {name}")
        if hwnd not in self.order():
            raise RuntimeError(f"{name} is not on the isolated test desktop")
        return hwnd

    def visible(self, name):
        hwnd = self.target(name)
        return next((w for w in g.windows(self.desk, self.owner(name).pid)
                     if w["hwnd"] == hwnd and w["enabled"]), None)

    def order(self):
        order = []

        @g.WndEnum
        def see(hwnd, _):
            if hwnd in self.handles.values():
                order.append(hwnd)
            return True

        g.enum_windows(self.desk, see, 0)
        return order

    def role(self, h):
        return next((key for key, value in self.handles.items() if value == h), None)

    def state(self, name):
        h = self.handles[name]
        proc = self.owner(name)
        if not g.owned(h, proc.pid):
            return {"exists": False}
        info = GUI()
        info.cbSize = C.sizeof(GUI)
        pid = g.D()
        tid = g.get_pid(h, C.byref(pid))
        ok = tid and pid.value == proc.pid and gui_info(tid, C.byref(info))
        fr = W.RECT()
        g.get_frame(h, C.byref(fr))
        ex = style(h, GWL_EXSTYLE)
        return {
            "exists": True, "hwnd": h, "visible": bool(g.is_visible(h)),
            "enabled": bool(g.is_enabled(h)), "iconic": bool(iconic(h)),
            "frame": [fr.left, fr.top, fr.right, fr.bottom],
            "owner": self.role(get_window(h, GW_OWNER)),
            "root_owner": self.role(ancestor(h, GA_ROOTOWNER)),
            "last_popup": self.role(popup(h)),
            "active_for_thread": self.role(info.active) if ok else None,
            "focus_for_thread": self.role(info.focus) if ok else None,
            "min_button": bool(style(h, GWL_STYLE) & WS_MINIMIZEBOX),
            "tool_window": bool(ex & WS_EX_TOOLWINDOW),
            "app_window": bool(ex & WS_EX_APPWINDOW),
        }

    def observe(self, tag, delay=0.48):
        time.sleep(delay)
        states = {name: self.state(name) for name in self.handles}
        z = [self.role(h) for h in self.order()]
        shown = [name for name in z if states[name].get("visible") and not states[name]["iconic"]]
        self.report["steps"][tag] = {"windows": states, "z": z, "shown": shown}
        detail = " ".join(
            f"{k}[{'on' if w['enabled'] else 'off'} {w['owner'] or '-'} "
            f"{'min' if w['iconic'] else 'vis' if w['visible'] else 'hid'}]"
            for k, w in states.items() if w["exists"])
        print(tag, ">".join(shown), detail, flush=True)
        return states

    def present(self, name, no_activate=False):
        flags = SWP_ASYNCWINDOWPOS | SWP_NOMOVE | SWP_NOSIZE
        if no_activate:
            flags |= SWP_NOACTIVATE
        g.check(g.set_position(self.target(name), None, 0, 0, 0, 0, flags), f"present {name}")

    def command(self, name, command):
        g.check(g.post(self.target(name), WM_SYSCOMMAND, command, 0), "private system command")

    def change(self, name, how):
        show(self.target(name), how)

    def click(self, name, x, y):
        w = self.visible(name)
        if not w:
            raise RuntimeError(f"{name} is hidden or disabled")
        g.click(w, self.owner(name).pid, x, y, immediate=not self.qt)

    def child(self, title="Binary", key="inspector"):
        w = until(lambda: next((w for w in g.windows(self.desk, self.procs["root"].pid)
                               if w["title"] == title and w["enabled"] and (title != "Binary" or w["client"] == [815, 486])), None),
                  f"enabled {title}", 16)
        self.handles[key] = w["hwnd"]
        return w

    def check(self, key, ok):
        self.report["checks"][key] = bool(ok)

    def returned(self, tag, name="inspector"):
        states = self.observe(tag)
        visible = self.report["steps"][tag]["shown"]
        ok = (visible[:1] == [name] and states[name].get("enabled")
              and not states["root"].get("enabled") and "root" in visible)
        self.check(tag, ok)
        return ok

    def run(self):
        doc = self.base / "inert.bin"
        doc.write_bytes(g.fixture("binary")[1])
        self.report["input_sha256"] = g.source.sha(doc.read_bytes())
        root = self.add("root", [str(doc)])
        if self.report.get("wait_gpu"):
            until(lambda: (self.base / "ready.png").is_file(), "completed GPU frame", 70)
            time.sleep(0.7)
        else:
            time.sleep(5.5)
        root = until(lambda: self.visible("root"), "stable main")
        if root["client"] != [942, 500]:
            raise RuntimeError(f"Unexpected main geometry {root['client']}")
        self.click("root", 837, 78)
        if self.report.get("wait_gpu"):
            until(lambda: (self.base / "ready-advanced.png").is_file(), "advanced GPU frame", 25)
        time.sleep(1.3)
        self.click("root", 642 if self.qt else 591, 136)
        original = self.child()
        if original["client"] != [815, 486]:
            raise RuntimeError("Unexpected Binary inspector geometry")
        opening = self.observe("open")
        owner, child = opening["root"], opening["inspector"]
        self.check("native_owner", child["owner"] == "root")
        self.check("no_second_task", not child["app_window"])
        # GetAncestor follows GetParent semantics for overlapped windows and
        # can disagree with GW_OWNER. Keep a distinct strict Qt comparison.
        self.report["qt_structure"] = {"ga_rootowner_matches": child["root_owner"] == "root"}
        self.check("modal", not owner["enabled"] and child["enabled"])
        # A separate, otherwise empty instance covers the entire modal client.
        # This is the only sibling we ever raise or inspect.
        self.add("peer", [])
        l, t, r, b = child["frame"]
        g.check(g.set_position(self.target("peer"), None, l-30, t-30, max(1024, r-l+60),
                               max(640, b-t+60), SWP_ASYNCWINDOWPOS), "cover privately")
        away = self.observe("switch_away", 0.85)
        peer = away["peer"]["frame"]
        self.check("peer_covers", self.report["steps"]["switch_away"]["shown"][:1] == ["peer"]
                   and peer[0] <= l and peer[1] <= t and peer[2] >= r and peer[3] >= b)
        # Re-order the actual root without activating the child explicitly.
        # An HWND-owned popup must stay over its owner and the covering peer.
        self.present("root", no_activate=True)
        self.observe("root_requested_under_peer", 0.3)
        # Explorer does not run on this private desktop. Release the peer
        # without touching either scanner window; their relative order is real.
        self.change("peer", SW_HIDE)
        self.returned("raise_root")
        self.present("root")
        self.returned("activate_root")
        late = self.observe("activate_root_late", 1.25)
        state = late["inspector"]
        self.check("late_return", state.get("hwnd") == child["hwnd"]
                   and state.get("enabled") and not state.get("iconic")
                   and self.report["steps"]["activate_root_late"]["shown"][:1] == ["inspector"]
                   and not late["root"]["enabled"])
        self.report["qt_structure"].update({
            "last_popup_matches": late["root"]["last_popup"] == "inspector",
            "thread_focus_matches": state["focus_for_thread"] == "inspector",
            "thread_activation_matches": state["active_for_thread"] == "inspector"})
        self.check("late_keyboard_focus", state["focus_for_thread"] == "inspector" and
                   state["active_for_thread"] == "inspector")
        print("Thread after recovery:", self.report["qt_structure"], flush=True)
        self.change("root", SW_MINIMIZE)
        mini = self.observe("minimize_root")
        self.check("root_minimized", mini["root"].get("iconic"))
        self.check("group_hidden", not mini["inspector"].get("visible")
                   or mini["inspector"].get("iconic"))
        self.change("root", SW_RESTORE)
        self.present("root")
        self.returned("restore_root")
        self.change("root", SW_HIDE)
        self.observe("hide_root", 0.4)
        self.change("root", SW_RESTORE)
        self.present("root")
        self.returned("unhide_root")
        # Inspect the real child style. Do not invent a minimize-button action
        # on a build that has deliberately removed that button.
        if child["min_button"]:
            self.command("inspector", SC_MINIMIZE)
            minimal = self.observe("minimize_child")
            self.report["child_minimized"] = minimal["inspector"].get("iconic")
            self.change("peer", SW_SHOW)
            self.present("peer")
            time.sleep(0.2)
            self.change("peer", SW_HIDE)
            self.command("root", SC_RESTORE)
            self.present("root")
            self.returned("root_after_child_min")
        else:
            self.report["child_minimized"] = "button absent"
        # Probe a stale hidden child separately from ordinary task switching.
        # Do not silently use the test-side repair as proof of app recovery.
        if self.report.get("test_hide"):
            self.change("inspector", SW_RESTORE)
            time.sleep(0.4)
            self.change("inspector", SW_HIDE)
            self.observe("forced_hide")
            self.command("root", SC_RESTORE)
            self.present("root")
            hidden = self.observe("activate_after_hide", 1.1)
            live = hidden["inspector"]
            self.check("hidden_recovery", hidden["root"].get("enabled") or
                       (live.get("visible") and not live.get("iconic") and live.get("enabled")
                        and self.report["steps"]["activate_after_hide"]["shown"][:1] == ["inspector"]))
        # An explicit harness restore is a cleanup step, not a pass above.
        if self.state("inspector").get("exists"):
            self.change("inspector", SW_RESTORE)
            time.sleep(0.35)
            self.present("inspector")
            self.observe("explicit_child_cleanup")
            if self.visible("inspector"):
                g.check(g.post(self.target("inspector"), 0x10, 0, 0), "dismiss child")
        until(lambda: self.visible("root"), "reenabled root")
        closed = self.observe("close")
        self.check("owner_restored", closed["root"]["enabled"] and
                   not closed["inspector"].get("visible"))
        # Reopen through another real Advanced button, not the capture flag.
        self.click("root", 454 if self.qt else 350, 136)
        self.child(key="reopened")
        again = self.observe("reopen")
        self.check("reopen", again["reopened"]["enabled"] and not again["root"]["enabled"])
        self.check("reopen_owned", again["reopened"]["owner"] == "root")
        self.check("reopen_no_second_task", not again["reopened"]["app_window"])
        g.check(g.post(self.target("reopened"), 0x10, 0, 0), "dismiss reopened")
        until(lambda: self.visible("root"), "final root")
        self.observe("closed_again", 0.25)

    def run_hex_nested(self, fixture):
        """Real native HWNDs only, never process or inspect another desktop."""
        doc = self.base / "inert.bin"
        doc.write_bytes(g.fixture(fixture)[1])
        self.report["input_sha256"] = g.source.sha(doc.read_bytes())
        self.report["fixture"] = fixture
        root = self.add("root", [str(doc)])
        if self.report.get("wait_gpu"):
            until(lambda: (self.base / "ready.png").is_file(), "completed GPU frame", 90)
            time.sleep(0.7)
        else:
            time.sleep(5.5)
        root = until(lambda: self.visible("root"), "stable main")
        if root["client"] != [942, 500]:
            raise RuntimeError(f"Unexpected main geometry {root['client']}")
        self.click("root", 837, 78)
        if self.report.get("wait_gpu"):
            until(lambda: (self.base / "ready-advanced.png").is_file(), "advanced GPU frame", 35)
        time.sleep(1.3)
        self.click("root", 587 if self.qt else 518, 136)
        title, size = ("Binary", [815, 486]) if fixture == "binary" else ("PE", [1348, 485])
        owner = self.child(title)
        if owner["client"] != size:
            raise RuntimeError(f"Unexpected {title} inspector geometry")
        self.observe("hex_open", 1.0)
        self.check("main_blocked", not self.state("root")["enabled"])
        old_hwnd = owner["hwnd"]
        for key, name, offset, expected, method in (
                ("inspect", "Inspector", 100, [640, 540], "esc"),
                ("strings", "Strings", 33, [830, 599], "close"),
                ("strings_again", "Strings", 39, [830, 599], "esc"),
                ("inspect_again", "Inspector", 106, [640, 540], "close")):
            self.click("inspector", size[0] - 11 - offset, 50)
            child = self.child(name, key)
            if child["client"] != expected:
                raise RuntimeError(f"Unexpected nested {name} geometry {child['client']}")
            states = self.observe(key, 1.1)
            live = states[key]
            self.check(key + "_owner", live["owner"] == "inspector" and
                       states["inspector"].get("owner") == "root")
            self.check(key + "_modal", live["enabled"] and not states["root"]["enabled"] and
                       not states["inspector"]["enabled"] and not live["app_window"])
            self.check(key + "_focus", live["active_for_thread"] == key and
                       live["focus_for_thread"] == key)
            self.check(key + "_z", self.report["steps"][key]["shown"][:3] ==
                       [key, "inspector", "root"])
            l, t, r, b = states["inspector"]["frame"]
            x, y, x1, y1 = live["frame"]
            self.check(key + "_center", abs(l + r - x - x1) <= 2 and
                       abs(t + b - y - y1) <= 2)
            if self.report.get("test_hide") and key in ("inspect", "strings"):
                prefix = "" if key == "inspect" else "strings_"
                self.change("root", SW_MINIMIZE)
                mini = self.observe(prefix + "nested_min", 0.7)
                self.check(prefix + "minimized_as_group", mini["root"].get("iconic") and
                           not mini["inspector"].get("visible") and not mini[key].get("visible"))
                self.change("root", SW_RESTORE)
                self.present("root")
                recovered = self.observe(prefix + "nested_restore", 1.4)
                self.check(prefix + "restore_live_child", recovered[key].get("visible") and
                           recovered[key].get("enabled") and
                           not recovered["inspector"].get("enabled") and
                           not recovered["root"].get("enabled") and
                           recovered[key].get("active_for_thread") == key)
            if method == "esc":
                g.gesture(self.visible(key), self.procs["root"].pid, "key", "esc")
            else:
                g.check(g.post(self.target(key), 0x10, 0, 0), "dismiss nested Hex child")
            until(lambda: not self.state(key).get("visible") and self.visible("inspector"),
                  "return to the same Hex inspector", 20)
            back = self.observe("closed_" + key, 0.85)
            parent = back["inspector"]
            self.check(key + "_restored", parent.get("hwnd") == old_hwnd and parent["enabled"]
                       and not back["root"]["enabled"] and not back[key].get("visible"))
            self.check(key + "_refocus", parent["active_for_thread"] == "inspector" and
                       parent["focus_for_thread"] == "inspector")
            # A closed HWND can be recycled. Never attribute a future popup
            # to an old role, even on a run of the same kind of dialog.
            del self.handles[key]
        g.gesture(self.visible("inspector"), self.procs["root"].pid, "key", "esc")
        until(lambda: self.visible("root"), "final root", 20)
        closed = self.observe("close_hex")
        self.check("root_restored", closed["root"]["enabled"] and
                   not closed["inspector"].get("visible"))
        self.check("input_unchanged", g.source.sha(doc.read_bytes()) == self.report["input_sha256"])

    def stop(self):
        for proc in reversed(list(self.procs.values())):
            shutdown(self.desk, proc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--exe", type=Path, help="Local project GUI executable, copied before testing")
    source.add_argument("--reference", action="store_true", help="Test pinned portable Qt 4.1.0")
    parser.add_argument("--label", required=True, help="Unique, alphanumeric evidence label")
    parser.add_argument("--wait-gpu", action="store_true", help="Wait for a capture-enabled QA build to finish scanning before physical client-coordinate clicks")
    parser.add_argument("--hex-nested", choices=("binary", "pe32", "pe64"),
                        help="Check modal Hex Inspector/Strings children on fixed inert fixtures")
    parser.add_argument("--hide", action="store_true", help="Also test external hide/restore (or root minimize on both nested Hex children)")
    parser.add_argument("--sha256", help="Require a particular SHA-256 for the candidate")
    args = parser.parse_args()
    if not (args.label.isascii() and args.label.isalnum() and len(args.label) <= 48):
        parser.error("Use a short alphanumeric test label")
    for p in (g.source.OUT, g.OUT, OUT):
        if p.resolve() != p:
            raise RuntimeError("Refusing redirected evidence directory")
        p.mkdir(exist_ok=True)
    evidence = OUT / (args.label + ".json")
    if evidence.exists() or evidence.is_symlink():
        raise FileExistsError(evidence)
    data = {"steps": {}, "checks": {}, "test_hide": args.hide, "wait_gpu": args.wait_gpu,
            "method": "Private non-input desktop, two disposable instances, HWND actions only. "
                      "No physical keys; not a test of the Explorer UI."}
    desktop, desk = g.new_desktop()
    with tempfile.TemporaryDirectory(prefix="focus-", dir=g.source.HERE) as wd:
        base = Path(wd)
        stage = base / "application"
        stage.mkdir()
        if args.reference:
            exe = g.install_reference(stage, False)
            digest = g.REF_GUI_HASH
        else:
            original = (args.exe or J).absolute()
            if (not original.resolve(strict=True).is_relative_to(ROOT)
                    or original.is_symlink() or original.suffix.lower() != ".exe"
                    or not original.name.lower().startswith(("binaryfacet", "qa-", "strata-focus-"))):
                raise ValueError("Expected a local scanner GUI image under the project")
            exe = stage / "BinaryFacet.exe"
            exe.write_bytes(original.read_bytes())
            digest = args.sha256 or (None if args.exe else OLD)
        actual = g.source.sha(exe.read_bytes())
        if digest and digest.lower() != actual:
            raise ValueError("Executable hash mismatch")
        data["exe_sha256"] = actual
        print("SHA256:", actual, flush=True)
        p = Probe(desktop, desk, exe, base, args.reference, data)
        try:
            if args.hex_nested:
                data["method"] = "One private non-input instance with generated Hex test data; HWND-only actions."
                p.run_hex_nested(args.hex_nested)
            else:
                p.run()
        except Exception as exc:
            data["error"] = str(exc)
            raise
        finally:
            p.stop()
            with evidence.open("x", encoding="utf-8") as file:
                json.dump(data, file, indent=2)
    g.close_desktop(desk)
    failed = [key for key, ok in data["checks"].items() if not ok]
    print("FAILED:", failed, "evidence:", evidence.name)
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
