#!/usr/bin/env python3
"""Windows-only, private-desktop visual tests of the real GUIs.

The desktop is unique, never activated or switched to. The only enumerated
windows and only input messages belong to the child launched here. No global
input or full-screen capture. A missing desktop is a hard failure. Test files
are generated inert data, optionally PE images, never launched.
"""
from __future__ import annotations

import argparse
import ctypes as C
from ctypes import wintypes as W
from collections import Counter
import io
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parity as source  # noqa: E402

if os.name != "nt":
    raise SystemExit("Windows-only visual test")

REF_GUI_HASH = "dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef"
OUT = source.OUT / "gui"
U = C.WinDLL("user32", use_last_error=True)
G = C.WinDLL("gdi32", use_last_error=True)
K = C.WinDLL("kernel32", use_last_error=True)
PTR = C.c_void_p
D = W.DWORD
I = C.c_int
B = W.BOOL
P = C.POINTER


class Startup(C.Structure):
    _fields_ = [
        ("cb", D), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR), ("lpTitle", W.LPWSTR),
        ("dwX", D), ("dwY", D), ("dwXSize", D), ("dwYSize", D), ("dwXCountChars", D),
        ("dwYCountChars", D), ("dwFillAttribute", D), ("dwFlags", D), ("wShowWindow", W.WORD),
        ("cbReserved2", W.WORD), ("lpReserved2", PTR), ("hStdInput", PTR),
        ("hStdOutput", PTR), ("hStdError", PTR),
    ]


class Process(C.Structure):
    _fields_ = [("hProcess", PTR), ("hThread", PTR), ("pid", D), ("tid", D)]


def bind(dll, name, ret, *argtypes):
    f = getattr(dll, name)
    f.restype, f.argtypes = ret, argtypes
    return f


WndEnum = C.WINFUNCTYPE(B, PTR, W.LPARAM)
create_desktop = bind(U, "CreateDesktopW", PTR, W.LPCWSTR, PTR, PTR, D, D, PTR)
set_desktop = bind(U, "SetThreadDesktop", B, PTR)
close_desktop = bind(U, "CloseDesktop", B, PTR)
create_process = bind(K, "CreateProcessW", B, W.LPCWSTR, W.LPWSTR, PTR, PTR, B, D, PTR,
                      W.LPCWSTR, P(Startup), P(Process))
enum_windows = bind(U, "EnumDesktopWindows", B, PTR, WndEnum, W.LPARAM)
get_pid = bind(U, "GetWindowThreadProcessId", D, PTR, P(D))
get_text = bind(U, "GetWindowTextW", I, PTR, W.LPWSTR, I)
get_class = bind(U, "GetClassNameW", I, PTR, W.LPWSTR, I)
is_visible = bind(U, "IsWindowVisible", B, PTR)
is_enabled = bind(U, "IsWindowEnabled", B, PTR)
get_dpi = bind(U, "GetDpiForWindow", W.UINT, PTR) if hasattr(U, "GetDpiForWindow") else None
get_client = bind(U, "GetClientRect", B, PTR, P(W.RECT))
set_position = bind(U, "SetWindowPos", B, PTR, PTR, I, I, I, I, W.UINT)
get_frame = bind(U, "GetWindowRect", B, PTR, P(W.RECT))
to_screen = bind(U, "ClientToScreen", B, PTR, P(W.POINT))
post = bind(U, "PostMessageW", B, PTR, W.UINT, W.WPARAM, W.LPARAM)
wait = bind(K, "WaitForSingleObject", D, PTR, D)
exit_code = bind(K, "GetExitCodeProcess", B, PTR, P(D))
stop = bind(K, "TerminateProcess", B, PTR, W.UINT)
close = bind(K, "CloseHandle", B, PTR)
print_window = bind(U, "PrintWindow", B, PTR, PTR, W.UINT)
memory_dc = bind(G, "CreateCompatibleDC", PTR, PTR)
dib_section = bind(G, "CreateDIBSection", PTR, PTR, PTR, W.UINT, P(PTR), PTR, D)
select = bind(G, "SelectObject", PTR, PTR, PTR)
delete_object = bind(G, "DeleteObject", B, PTR)
delete_dc = bind(G, "DeleteDC", B, PTR)
gdi_flush = bind(G, "GdiFlush", B)


def check(value, action):
    if not value:
        raise OSError(f"{action}: {C.WinError(C.get_last_error())}")
    return value


def install_reference(stage, supplied):
    archive = source.HERE / "reference" / "die_win64_4.1.0.zip"
    if source.sha(archive.read_bytes()) != source.CLI_ZIP_HASH:
        raise ValueError("Reference archive changed")
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            name = i.filename
            parts = PurePosixPath(name).parts
            if (not parts or i.is_dir() or (name.lower().endswith(".exe") and name != "die.exe")):
                continue
            if (PurePosixPath(name).is_absolute() or ".." in parts or "\\" in name
                    or ":" in name or name != "/".join(parts)):
                raise ValueError("Unexpected archive member")
            if supplied and parts[0] in ("db", "db_custom", "yara_rules"):
                continue
            out = stage / name
            out.parent.mkdir(exist_ok=True, parents=True)
            with out.open("xb") as f:
                f.write(z.read(i))
    if supplied:
        source.verify_source(source.SOURCE)
        for group in ("db", "db_custom", "yara_rules"):
            for path in source.files_in(source.SOURCE / group):
                out = stage / path.relative_to(source.SOURCE)
                out.parent.mkdir(exist_ok=True, parents=True)
                with out.open("xb") as f:
                    f.write(path.read_bytes())
    exe = stage / "die.exe"
    if not (stage / "portable").exists() or source.sha(exe.read_bytes()) != REF_GUI_HASH:
        raise ValueError("GUI archive incomplete")
    return exe


def spawn(exe, args, folder, desktop, env):
    startup = Startup()
    startup.cb = C.sizeof(startup)
    startup.lpDesktop = desktop
    proc = Process()
    command = C.create_unicode_buffer(subprocess.list2cmdline([str(exe), *args]))
    environment = C.create_unicode_buffer("\0".join(k + "=" + v for k, v in
                                          sorted(env.items(), key=lambda p: p[0].upper())) + "\0\0")
    # Unicode environment; no console. The GUI is rendered on a private
    # non-interactive desktop, never on the user's visible one.
    check(create_process(str(exe), command, None, None, False, 0x08000400, environment,
                         str(folder), C.byref(startup), C.byref(proc)), "isolated GUI startup")
    close(proc.hThread)
    return proc


def owned(hwnd, pid):
    owner = D()
    return get_pid(hwnd, C.byref(owner)) and owner.value == pid


def windows(desk, pid):
    result = []
    @WndEnum
    def collect(hwnd, _):
        if not owned(hwnd, pid) or not is_visible(hwnd):
            return True
        title = C.create_unicode_buffer(512)
        cls = C.create_unicode_buffer(128)
        get_text(hwnd, title, len(title))
        get_class(hwnd, cls, len(cls))
        client = W.RECT()
        frame = W.RECT()
        origin = W.POINT(0, 0)
        if not get_client(hwnd, C.byref(client)) or not get_frame(hwnd, C.byref(frame)):
            return True
        to_screen(hwnd, C.byref(origin))
        if client.right >= 5 and client.bottom >= 5:
            result.append({"hwnd": hwnd, "title": title.value, "class": cls.value,
                           "client": [client.right, client.bottom], "dpi": get_dpi(hwnd) if get_dpi else None,
                           "frame": [frame.left, frame.top, frame.right, frame.bottom],
                           "origin": [origin.x, origin.y], "enabled": bool(is_enabled(hwnd))})
        return True
    enum_windows(desk, collect, 0)
    return result


def png(data, width, height):
    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))
    rgb = bytearray(width * height * 3)
    rgb[0::3] = data[2::4]
    rgb[1::3] = data[1::4]
    rgb[2::3] = data[0::4]
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        rows.extend(rgb[width * y * 3:width * (y+1) * 3])
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(rows), 4)) + chunk(b"IEND", b""))


def capture(window, pid, path):
    hwnd = window["hwnd"]
    width, height = window["client"]
    if not owned(hwnd, pid) or width * height > 12_000_000:
        raise ValueError("Refusing to capture unowned or oversized window")
    header = C.create_string_buffer(struct.pack("<IiiHHIIiiII", 40, width, -height,
                                             1, 32, 0, 0, 0, 0, 0, 0))
    dc = check(memory_dc(None), "memory DC")
    bits = PTR()
    bmp = check(dib_section(dc, header, 0, C.byref(bits), None, 0), "bitmap")
    old = select(dc, bmp)
    try:
        # Capture the child client only. Never read a screen or desktop DC.
        for flags in (3, 1):
            C.memset(bits, 0, width * height * 4)
            succeeded = bool(print_window(hwnd, dc, flags))
            gdi_flush()
            pixels = C.string_at(bits, width * height * 4)
            swatches = Counter(C.cast(bits, P(C.c_uint32))[:width * height])
            if len(swatches) > 3:
                break
        data = png(pixels, width, height)
        path.write_bytes(data)
        window.update(file=path.name, print_success=succeeded, colors=len(swatches),
                      common=[(f"#{c & 0xFFFFFF:06x}", n) for c, n in swatches.most_common(8)],
                      sha256=source.sha(data))
    finally:
        select(dc, old)
        delete_object(bmp)
        delete_dc(dc)


def completed_children(base):
    children = set()
    for path in base.glob("native-client-dialog-*.png"):
        if path.is_symlink() or not path.is_file():
            raise ValueError("Invalid secondary frame")
        try:
            if path.stat().st_size >= 24:
                with path.open("rb") as file:
                    file.seek(-8, 2)
                    if file.read(8) == b"IEND\xaeB\x60\x82":
                        children.add(path.name)
        except PermissionError:
            # The printer's write handle may still deny readers.
            continue
    return children


def click(window, pid, x, y, immediate=False):
    hwnd = window["hwnd"]
    if not (owned(hwnd, pid) and window["enabled"] and
            0 <= x < window["client"][0] and 0 <= y < window["client"][1]):
        raise ValueError("Refusing click outside the private test window")
    point = (y << 16) | x
    for message, mask in ((0x200, 0), (0x201, 1), (0x202, 0)):
        check(post(hwnd, message, mask, point), "private click")
        # A non-interactive desktop has no real cursor. Queue all of Winit's
        # events in one frame, before the system posts a synthetic MouseLeave.
        if not immediate:
            time.sleep(0.06)


def gesture(window, pid, command, argument):
    """Send only whitelisted inspection gestures directly to the owned HWND.

    These are target-local messages, not physical keyboard state. A toolkit
    may ignore a modifier or a wheel on an inactive private desktop; validate
    the resulting client rather than inferring success from PostMessage.
    """
    hwnd = window["hwnd"]
    if not owned(hwnd, pid) or not window["enabled"]:
        raise ValueError("Not an enabled test window")

    def send(msg, value, point):
        if not owned(hwnd, pid):
            raise ValueError("Stale test handle")
        check(post(hwnd, msg, value, point), "private input")
    if command == "resize":
        x, y = map(int, argument.lower().split("x"))
        if not (480 <= x <= 2400 and 320 <= y <= 1600):
            raise ValueError("Unsupported test size")
        l, t, r, b = window["frame"]
        w, h = window["client"]
        # No movement, no z-order change, no activation, asynchronous.
        check(set_position(hwnd, None, 0, 0, x+r-l-w, y+b-t-h, 0x4016), "resize client")
        return
    if command in ("filtertext", "filterkeys", "filtertranslated", "filterburst",
                   "importfilter", "importtranslated"):
        # Explicit test literals only, never clipboard/keyboard access. The
        # fixture and the previously clicked filter/search field are checked
        # at the call site in addition to this process/owner/size check.
        if command in ("importfilter", "importtranslated"):
            if (window["title"] != "PE" or window["client"] != [1348, 485]
                    or argument not in ("beta", "size")):
                raise ValueError("Expected the synthetic PE import grid")
            command = "filtertranslated" if command == "importtranslated" else "filtertext"
        elif (window["title"] != "Binary" or window["client"] != [1363, 653]
                or argument not in ("i", "inert", "case-0", "Wide row", "QA")):
            raise ValueError("Expected the synthetic Strings pane")
        for char in argument:
            if command in ("filterkeys", "filtertranslated", "filterburst"):
                # Some Winit versions form a text event from the key-down
                # pair, ignoring an isolated character event. These messages
                # are posted to this private client, never to the OS input log.
                vk = ord(char.upper()) if char != "-" else 0xbd
                sc = U.MapVirtualKeyW(vk, 0)
                if not 0 < sc <= 255:
                    raise ValueError("Missing test glyph scan code")
                bits = (sc << 16) | 1
                send(0x100, vk, bits)
                if command == "filterkeys":
                    send(0x102, ord(char), bits)
                elif command == "filtertranslated":
                    time.sleep(0.035)
                send(0x101, vk, bits | 0xc0000000)
                if command == "filtertranslated":
                    time.sleep(0.02)
            else:
                send(0x102, ord(char), 1)
        return
    if command == "helptext":
        # The only console command here prints built-in Qt help. Never send
        # arbitrary expressions or content from the database, user or network.
        if (argument not in ("0", "breakpoints", "files", "running", "stack", "status")
                or window["title"] != "Debugger"):
            raise ValueError("Expected the pinned local script debugger")
        for char in (".help" if argument == "0" else ".help " + argument):
            send(0x102, ord(char), 1)
        return
    if command == "key":
        keys = {"enter": 0x0d, "esc": 0x1b, "escape": 0x1b, "up": 0x26, "down": 0x28,
                "left": 0x25, "right": 0x27, "pgup": 0x21, "pgdn": 0x22, "home": 0x24, "end": 0x23,
                "ctrl+g": 0x47, "ctrl+f": 0x46, "ctrl+home": 0x24, "ctrl+end": 0x23, "f3": 0x72}
        key = keys.get(argument.lower())
        if key is None:
            raise ValueError("Unsupported inspection key")
        ctrl = argument.lower().startswith("ctrl+")
        if ctrl:
            send(0x100, 0x11, 0x001d0001)
        flags = {0x0d: 0x001c0001, 0x1b: 0x00010001}.get(key, 1)
        send(0x100, key, flags)
        send(0x101, key, flags | 0xc0000000)
        if ctrl:
            send(0x101, 0x11, 0xc01d0001)
        return
    x, y = map(int, argument.split(","))
    if not (0 <= x < window["client"][0] and 0 <= y < window["client"][1]):
        raise ValueError("Point outside the verified client")
    point = (y << 16) | x
    sx, sy = window["origin"]
    screen = (((sy + y) & 0xffff) << 16) | ((sx + x) & 0xffff)
    send(0x200, 0, point)
    if command == "right":
        send(0x204, 2, point)
        send(0x205, 0, point)
    elif command == "menu":
        send(0x7b, hwnd, screen)
    elif command in ("wheelup", "wheeldown"):
        send(0x20a, ((120 if command == "wheelup" else -120) & 0xffff) << 16, screen)
    elif command == "double":
        send(0x201, 1, point)
        send(0x202, 0, point)
        send(0x203, 1, point)
        send(0x202, 0, point)
    else:
        raise ValueError("Unknown gesture")


def observe(desk, proc, folder, label):
    entries = windows(desk, proc.pid)
    if not entries:
        code = D()
        exit_code(proc.hProcess, C.byref(code))
        raise RuntimeError(f"No visible test window on isolated desktop. Process status {code.value:#x}")
    for index, window in enumerate(entries):
        capture(window, proc.pid, folder / f"{label}-{index}.png")
        print(label, index, ascii(window["title"]), window["client"], window["colors"], flush=True)
    return entries


EXTRA_FIXTURES = {
    "elf64": "elf64.bin", "elf32": "elf32.bin", "zip": "archive.zip",
    "pdf": "document.pdf", "png": "png.png", "gif": "gif.gif", "jpeg": "photo.jpg",
    "rtf": "document.rtf", "gz": "archive.gz", "wav": "audio.wav", "bmp": "bitmap.bmp", "json": "data.json",
}


# Additional data-only PE structures shared with scanner consistency checks.
# Some reduced QA distributions do not include the separate fixture module.
if (Path(__file__).parent / "pe_import_fixture.py").is_file():
    import pe_import_fixture as import_pe
    PE_IMPORT_CASES = tuple(import_pe.CASES)
else:
    PE_IMPORT_CASES = ()


PE_DEBUG_CASES = ()
if PE_IMPORT_CASES and (Path(__file__).parent / "pe_debug_fixture.py").is_file():
    import pe_debug_fixture as debug_pe
    PE_DEBUG_CASES = debug_pe.CASES


def fixture(name):
    if name in PE_DEBUG_CASES:
        return f"{name}.bin", debug_pe.fixture(name)
    if name in PE_IMPORT_CASES:
        return f"{name}.bin", import_pe.fixture(name)
    if name in EXTRA_FIXTURES:
        file = EXTRA_FIXTURES[name]
        return file, dict(source.fixtures(source.SOURCE))[file]
    if name == "elfsections":
        # A note-only core with explicit section names and one PT_NOTE.
        # No PT_LOAD, no instructions, no executable section or entry point.
        ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\x00")
        desc = bytes(range(128, 256))
        note = struct.pack("<III", 8, len(desc), 0x1357) + b"Fixture\x00" + desc
        names = b"\x00.shstrtab\x00.note.fixture\x00"
        string_offset = 120 + len(note)
        shoff = (string_offset + len(names) + 7) & ~7
        header = ident + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, 64, shoff, 0, 64, 56, 1, 64, 3, 1)
        phdr = struct.pack("<IIQQQQQQ", 4, 4, 120, 0, 0, len(note), len(note), 4)
        section1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, string_offset, len(names), 0, 0, 1, 0)
        section2 = struct.pack("<IIQQQQIIQQ", 11, 7, 0, 0, 120, len(note), 0, 0, 4, 0)
        return ("fixture.core", (header + phdr + note + names).ljust(shoff, b"\x00")
                + bytes(64) + section1 + section2)
    if name == "elfnote":
        # Metadata-only ELF64 core. A single read-only PT_NOTE, no PT_LOAD,
        # no linkable or executable sections, no executable entry.
        ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\x00")
        header = ident + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        note = struct.pack("<III", 8, 8, 1) + b"Fixture\x00" + b"QA data\x00"
        phdr = struct.pack("<IIQQQQQQ", 4, 4, 120, 0, 0, len(note), len(note), 4)
        return "notice.core", header + phdr + note
    if name == "dos":
        # DOS header and only a data label in a .bin file. No PE signature.
        data = b"Data-only MZ visual probe.\r\n".ljust(64, b"\x00")
        header = struct.pack("<2s13H", b"MZ", 64+len(data), 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 64, 0)
        return "dosdata.bin", header.ljust(64, b"\x00") + data
    if name == "elfcomment":
        # Read-only ET_REL metadata, section-name and comment sections only.
        ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\x00")
        names = b"\x00.shstrtab\x00.comment\x00"
        note = b"\x00clang version 18.1.0\x00"
        header = ident + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, 128, 0, 64, 0, 0, 64, 3, 1)
        strings = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64, len(names), 0, 0, 1, 0)
        comment = struct.pack("<IIQQQQIIQQ", 11, 1, 0x30, 0, 64+len(names), len(note), 0, 0, 1, 1)
        return "comment.o", (header + names + note).ljust(128, b"\x00") + bytes(64) + strings + comment
    if name == "dex":
        # DEX 035, header and map only. No strings, classes, methods, or code.
        offset = 0x70
        maps = struct.pack("<IHHIIHHII", 2, 0, 0, 1, 0, 0x1000, 0, 1, offset)
        header = bytearray(offset)
        header[:8] = b"dex\n035\x00"
        struct.pack_into("<6I", header, 32, offset + len(maps), offset, 0x12345678, 0, 0, offset)
        struct.pack_into("<2I", header, 104, len(maps), offset)
        data = header + maps
        data[12:32] = hashlib.sha1(data[32:]).digest()
        struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
        return "classes.dex", bytes(data)
    if name == "apk":
        # Non-installable, unsigned ZIP: text manifest and the empty DEX above.
        manifest = b'<?xml version="1.0"?><manifest package="invalid.fixture"/>'
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for filename, data in [("AndroidManifest.xml", manifest), fixture("dex")]:
                info = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
                info.create_system = 0
                z.writestr(info, data)
        return "fixture.apk", buf.getvalue()
    if name == "jar":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for filename, data in [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"), fixture("java")]:
                info = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
                info.create_system = 0
                z.writestr(info, data)
        return "fixture.jar", buf.getvalue()
    if name == "java":
        # Java class declaration with a constant pool, no methods, no code.
        def utf8(s):
            return b"\x01" + struct.pack(">H", len(s)) + s
        header = struct.pack(">IHHH", 0xCAFEBABE, 0, 52, 5)
        constants = (utf8(b"Fixture") + b"\x07\x00\x01" +
                     utf8(b"java/lang/Object") + b"\x07\x00\x03")
        return "Fixture.class", header + constants + struct.pack(">7H", 0x21, 2, 4, 0, 0, 0, 0)
    if name == "text":
        return next(source.fixtures(source.SOURCE))
    if name == "macho":
        return "mach_data64.bin", source.mach_data(True)
    if name == "mixedbinary":
        # Prefix of non-text bytes, followed by the same 244 rows at +0x400.
        # Keep the overall size 128 KiB so both fixtures share address width.
        raw = fixture("mixedstrings")[1]
        return "mixedbinary.bin", (b"\xff\x80" * 512) + raw[:-1024]
    if name == "mixedstrings":
        # Synthetic 128 KiB non-executable Binary fixture. All URL-shaped
        # strings use the reserved .invalid suffix. Never visit any link.
        data = bytearray(128 * 1024)
        for index in range(1, 245):
            offset = 0x200 * index
            if index % 4 == 0:
                row = f"https://case-{index:03d}.invalid/path/{index:03d}".encode("ascii")
            elif index % 4 == 1:
                row = f"Row {index:03d} - \u041f\u0440\u0438\u043c\u0435\u0440 \u0442\u0435\u043a\u0441\u0442\u0430".encode("utf-16le")
            elif index % 4 == 2:
                row = f"Plain text, inert string number {index:03d}.".encode("ascii")
            else:
                row = f"Wide row for QA {index:03d}.".encode("utf-16le")
            data[offset:offset+len(row)] = row
        return "mixedstrings.bin", bytes(data)
    if name == "binary":
        return "binary.bin", bytes(range(256)) * 4
    if name not in ("pe32", "pe64"):
        raise ValueError("Unexpected fixture")
    return name + ".bin", source.pe(name == "pe64")


def new_desktop():
    desktop = "StrataGuiQA_" + secrets.token_hex(12)
    # No DESKTOP_SWITCHDESKTOP access is requested.
    U.SetProcessDPIAware()
    desk = check(create_desktop(desktop, None, None, 0, 0xC7, None), "private desktop")
    check(set_desktop(desk), "bind private desktop")
    return desktop, desk


def record_frames(base, report, label):
    """Associate completed child framebuffer names with the step that produced them."""
    names = {path.name for path in base.glob("native-client*.png")
             if not path.is_symlink() and path.is_file() and path.stat().st_size}
    steps = report.setdefault("frame_steps", {})
    previous = {n for batch in steps.values() for n in batch}
    steps[label] = sorted(names - previous)
    report.setdefault("step_blocks", []).append(label)


def main(options=None, *, prepared=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=["reference", "supplied", "rust"])
    parser.add_argument("fixture", choices=["empty", "pe32", "pe64", "binary", "mixedstrings", "mixedbinary", "java", "macho", "text", "elfcomment", "elfnote", "elfsections", "dos", "jar", "dex", "apk", *EXTRA_FIXTURES, *PE_IMPORT_CASES, *PE_DEBUG_CASES])
    parser.add_argument("--nfd-cli", type=Path, help="Record native Rust NFD fields on the same inert document")
    parser.add_argument("--step", action="append", default=[], metavar="TAG:INDEX:X:Y:WAIT",
                        help="Click, or replace X:Y with key:esc, double:x,y, right:x,y, resize:WxH, wheelup:x,y etc.")
    parser.add_argument("--guard", action="append", default=[], metavar="TAG:TITLE:WxH",
                        help="Before a step require an enabled window with this exact title/size (ROOT for main)")
    parser.add_argument("--await-child", action="append", default=[], metavar="TAG",
                        help="Measure the indicated Rust action until a new completed child GPU frame")
    parser.add_argument("--child-timeout", type=float, default=120, metavar="SECONDS",
                        help="Limit an explicit --await-child to 0.1-180 seconds (default: 120)")
    parser.add_argument("--translated-keys", action="store_true",
                        help="Use target-local translated keystrokes instead of explicit WM_CHAR for fixed filter tests")
    parser.add_argument("--resize-inspector", action="store_true",
                        help="Resize the generated Binary child on its first appearance rather than after first paint")
    parser.add_argument("--burst-keys", action="store_true",
                        help="Deliver the whitelisted lowercase test literal in a single event batch")
    parser.add_argument("--advanced", action="store_true")
    parser.add_argument("--client", metavar="WxH",
                        help="Resize the test program's main client on its first appearance")
    parser.add_argument("--same-path", action="store_true",
                        help="Use a stable generated path, with digest verification and no overwrites")
    parser.add_argument("--engine", choices=["Automatic", "Die", "Nfd", "Yara"], help="Load this engine in the scratch Rust profile")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--supplied-yara", action="store_true", help="Use verified supplied YARA files in a disposable Rust profile")
    profiles.add_argument("--legacy-yara", action="store_true", help="Choose the original 4.1.0 beta YARA files and their compiler diagnostics in a disposable profile")
    profiles.add_argument("--fixture-yara", choices=["valid", "partial"], help="Use a temporary rules directory matching only the data-only PE32; partial includes one malformed rule")
    parser.add_argument("--dialog", choices=["yara", "options", "hash", "hex", "disasm", "strings", "map", "directory", "search", "entropy", "info", "log", "signatures", "shortcuts", "about", "nfd", "details"],
                        help="Request a local inspection pane in a capture-enabled Rust GUI")
    parser.add_argument("--require-native", action="store_true", help="Require a GPU client screenshot from the Rust debug GUI")
    parser.add_argument("--run-label", default="")
    parser.add_argument("--wait", type=float, default=3.0)
    parser.add_argument("--ready-timeout", type=float, default=0.0, metavar="TIMEOUT",
                        help="Measure the first visible client and the first native rendered screenshot, if available")
    parser.add_argument("--wait-dialog", type=float, default=0.0, metavar="TIMEOUT",
                        help="After --wait, wait at most TIMEOUT seconds for the Rust first child framebuffer")
    parser.add_argument("--exe", type=Path, default=source.RUST / "BinaryFacet.exe")
    args = parser.parse_args(options)
    if prepared and (args.profile != "reference" or args.nfd_cli):
        parser.error("Prepared desktops are only for unmodified reference fixture batches")
    if args.nfd_cli and args.fixture == "empty":
        parser.error("--nfd-cli requires a non-empty fixture")
    if args.fixture_yara and (args.profile != "rust" or args.fixture != "pe32"):
        parser.error("--fixture-yara only accepts the data-only Rust pe32 fixture")
    if args.profile != "rust" and (args.advanced or args.require_native or args.dialog or args.supplied_yara
                                   or args.legacy_yara or args.engine):
        parser.error("--advanced, --dialog, --supplied-yara, --legacy-yara and --require-native are Rust GUI switches")
    guards = {}
    for value in args.guard:
        tag, title, size = value.split(":")
        if tag in guards or tag not in {s.split(":")[0] for s in args.step}:
            parser.error("Guard must identify a single, named test step")
        guards[tag] = (title, list(map(int, size.lower().split("x"))))
    if args.resize_inspector and (args.profile != "rust" or not args.require_native
                                  or args.fixture != "mixedbinary" or "open" not in args.await_child):
        parser.error("--resize-inspector is reserved for the mixedbinary direct-launch QA probe")
    if args.client and not args.ready_timeout:
        parser.error("--client requires --ready-timeout")
    if not 0.1 <= args.child_timeout <= 180:
        parser.error("--child-timeout requires between 0.1 and 180 seconds")
    if args.await_child and (args.profile != "rust" or not args.require_native
                             or not set(args.await_child) <= {s.split(":")[0] for s in args.step}):
        parser.error("--await-child needs named Rust steps and --require-native")
    if args.wait_dialog and (not args.dialog or not 0.1 <= args.wait_dialog <= 180):
        parser.error("--wait-dialog requires --dialog and a timeout of 0.1-180 seconds")
    if not 0.0 <= args.ready_timeout <= 180:
        parser.error("--ready-timeout must be between 0 and 180 seconds")
    if not 0.1 <= args.wait <= 120:
        parser.error("Wait must be between 0.1 and 120 seconds")
    tag = args.profile + "-" + args.fixture
    if args.run_label:
        if not args.run_label.isalnum():
            raise ValueError("Invalid run label")
        tag += "-" + args.run_label
    if args.advanced:
        tag += "-advanced"
    if args.engine:
        tag += "-" + args.engine.lower()
    if args.supplied_yara:
        tag += "-supplied"
    if args.dialog:
        tag += "-" + args.dialog
    out = OUT / tag
    out.mkdir(exist_ok=True, parents=True)
    if prepared:
        desktop, desk, reference_stage = prepared
    else:
        desktop, desk = new_desktop()
    report = {"profile": args.profile, "fixture": args.fixture, "dialog": args.dialog, "observations": {}}
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=source.HERE) as temp:
        base = Path(temp)
        stage = reference_stage if prepared else base / "app"
        if not prepared:
            stage.mkdir()
        if prepared:
            exe = stage / "die.exe"
            if source.sha(exe.read_bytes()) != REF_GUI_HASH or not (stage / "portable").is_file():
                raise ValueError("Reference executable or portable marker changed")
        elif args.profile in ("reference", "supplied"):
            exe = install_reference(stage, args.profile == "supplied")
        else:
            original = args.exe.resolve(strict=True)
            exe = stage / original.name
            exe.write_bytes(original.read_bytes())
        report["exe_sha256"] = source.sha(exe.read_bytes())
        print("Isolated", tag, report["exe_sha256"], flush=True)
        argv = []
        if args.fixture != "empty":
            filename, payload = fixture(args.fixture)
            if args.same_path:
                # The path is derived from generated data, never a user path.
                # A pre-existing fixture must match exactly; no overwrite.
                directory = OUT / "paired" / source.sha(payload)[:12]
                for part in (OUT, directory.parent, directory):
                    if part.resolve() != part:
                        raise ValueError("Non-local test directory")
                    part.mkdir(exist_ok=True)
                target = directory / filename
                if Path(filename).name != filename or ":" in filename or target.resolve() != target:
                    raise ValueError("Bad stable test path")
                try:
                    with target.open("xb") as f:
                        f.write(payload)
                except FileExistsError:
                    pass
                if (not target.is_file() or target.stat().st_size != len(payload)
                        or target.read_bytes() != payload):
                    raise ValueError("Stable fixture differs; refusing reuse")
                report["shared_test_path"] = target.relative_to(OUT).as_posix()
            else:
                target = base / filename
                target.write_bytes(payload)
            argv.append(str(target))
            report["data_sha256"] = source.sha(payload)
            if args.nfd_cli:
                candidate = base / "candidate.exe"
                candidate.write_bytes(args.nfd_cli.resolve(strict=True).read_bytes())
                report["nfd_exe_sha256"] = source.sha(candidate.read_bytes())
                result = source.run_json(candidate, ["--native-json", "--nfd", "--no-analysis", target], base, 45)
                report["nfd"] = result["nfd"]
                print("NFD candidate", report["nfd_exe_sha256"], json.dumps(result["nfd"]), flush=True)
        env = dict(os.environ)
        for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE"]:
            folder = base / key
            folder.mkdir()
            env[key] = str(folder)
        env["QT_QPA_PLATFORM"] = "windows"
        env["QT_PLUGIN_PATH"] = str(stage)
        env["BINARYFACET_DATA"] = str(source.RUST)
        if args.profile == "rust":
            config = base / "config"
            config.mkdir()
            settings = {}
            if args.engine:
                settings["engine"] = args.engine
                report["engine"] = args.engine
            if args.supplied_yara:
                source.verify_source(source.SOURCE)
                settings["yara"] = str(source.SOURCE / "yara_rules")
                report["supplied_yara"] = source.DB_REV
            if args.legacy_yara:
                # Preserve the historical stock-probe output names; identify
                # the explicitly selected profile in the evidence manifest.
                rules = source.RUST / "yara_rules_4.1.0"
                archive = source.HERE / "reference" / "die_win64_4.1.0.zip"
                if source.sha(archive.read_bytes()) != source.CLI_ZIP_HASH:
                    raise ValueError("Reference archive changed")
                with zipfile.ZipFile(archive) as z:
                    expected = {p.filename.split("/", 1)[1]: source.sha(z.read(p))
                                for p in z.infolist() if not p.is_dir() and p.filename.startswith("yara_rules/")}
                actual = {p.relative_to(rules).as_posix(): source.sha(p.read_bytes())
                          for p in source.files_in(rules)}
                if not expected or actual != expected:
                    raise ValueError("Legacy YARA files differ from the original release")
                settings["yara"] = str(rules)
                report["legacy_yara"] = source.CLI_ZIP_HASH
            if args.fixture_yara:
                rules = base / "custom rules"
                rules.mkdir()
                (rules / "LocalDemo.yar").write_bytes(
                    b'rule CustomRecord {\n strings:\n  $text = "data fixture"\n condition: $text\n}\n')
                if args.fixture_yara == "partial":
                    (rules / "Broken.yar").write_bytes(b"rule Incomplete { condition:")
                settings["yara"] = str(rules)
                report["fixture_yara"] = args.fixture_yara
            if settings:
                source.write_json(config / "binaryfacet-gui.json", settings)
            env["BINARYFACET_GUI_CONFIG"] = str(config)
            env["BINARYFACET_GUI_CAPTURE"] = str(base / "native-client.png")
            for key in ("BINARYFACET_GUI_ADVANCED", "BINARYFACET_GUI_DIALOG"):
                env.pop(key, None)
            if args.advanced:
                env["BINARYFACET_GUI_ADVANCED"] = "1"
            if args.dialog:
                env["BINARYFACET_GUI_DIALOG"] = args.dialog
        start = time.monotonic()
        proc = spawn(exe, argv, stage, desktop, env)
        try:
            if args.ready_timeout:
                frame = base / "native-client.png"
                while time.monotonic() - start < args.ready_timeout and wait(proc.hProcess, 0) != 0:
                    visible = next((w for w in windows(desk, proc.pid) if w["client"][0] > 600), None)
                    if "visible_ms" not in report and visible is not None:
                        if args.client:
                            gesture(visible, proc.pid, "resize", args.client)
                            report["requested_client"] = args.client
                        report["visible_ms"] = round((time.monotonic() - start)*1000, 3)
                        print("First visible client:", report["visible_ms"], "ms", flush=True)
                    if args.profile == "rust" and args.require_native:
                        if frame.is_file() and frame.stat().st_size:
                            report["gpu_ready_ms"] = round((time.monotonic() - start)*1000, 3)
                            print("First application GPU screenshot:", report["gpu_ready_ms"], "ms", flush=True)
                            break
                    elif "visible_ms" in report:
                        break
                    time.sleep(0.01)
                if "visible_ms" not in report:
                    raise RuntimeError("No visible application client before timeout")
            time.sleep(args.wait)
            if args.wait_dialog:
                deadline = time.monotonic() + args.wait_dialog
                frame = base / "native-client-dialog-1.png"
                while time.monotonic() < deadline and wait(proc.hProcess, 0) != 0:
                    if frame.exists() and frame.stat().st_size:
                        break
                    time.sleep(0.25)
                if not frame.is_file() or not frame.stat().st_size:
                    raise RuntimeError("No completed dialog framebuffer before timeout")
                report["elapsed_to_dialog_seconds"] = round(time.monotonic() - start, 3)
                print("Dialog frame ready at", report["elapsed_to_dialog_seconds"], "seconds", flush=True)
                time.sleep(0.35)
            active = observe(desk, proc, out, "main")
            report["observations"]["main"] = active
            record_frames(base, report, "main")
            for step in args.step:
                label, index, x, y, delay = step.split(":")
                if not label.isalnum() or label in report["observations"] or not (0 <= float(delay) <= 120):
                    raise ValueError("Invalid GUI test step")
                selected = active[int(index)]
                if label in guards:
                    title, size = guards[label]
                    roots = ("Detect It Easy v4.1.0", "BinaryFacet v0.1.0")
                    matches = (selected["title"].startswith(roots) if title == "ROOT"
                               else selected["title"] == title)
                    if not matches or size != selected["client"] or not selected["enabled"]:
                        report["stopped_before"] = {"step": label, "expected": guards[label],
                                                    "actual": [selected["title"], selected["client"]]}
                        print("Stopped before unexpected window", report["stopped_before"], flush=True)
                        break
                if label in args.await_child:
                    existing_children = completed_children(base)
                    click_start = time.perf_counter_ns()
                if x == "importfilter":
                    # Exact process, fixture, previous action, field, client and
                    # literal. No synthetic desktop-wide input or clipboard.
                    expected = {"beta": ["libfield", "0", "1180", "126"],
                                "size": ["symfield", "0", "800", "333"]}.get(y)
                    preceding = len(report["step_blocks"]) - 2
                    if (args.fixture != "imp32" or index != "0" or preceding < 0
                            or args.step[preceding].split(":")[:4] != expected
                            or report["observations"]["open"][0]["hwnd"] != selected["hwnd"]
                            or guards.get(label) != ("PE", [1348, 485])):
                        raise ValueError("Import filters require the fixed synthetic PE32 route")
                    mode = "importtranslated" if args.profile == "rust" else "importfilter"
                    gesture(selected, proc.pid, mode, y)
                elif x == "filtertext":
                    if (args.fixture != "mixedbinary" or not report.get("step_blocks")
                            or report["step_blocks"][-1] not in ("filter", "regexentry")):
                        raise ValueError("Filter only on the synthetic mixedbinary test")
                    mode = "filtertranslated" if args.translated_keys else "filterkeys"
                    if args.burst_keys:
                        mode = "filterburst"
                    gesture(selected, proc.pid, mode if args.profile == "rust" else x, y)
                elif x in ("right", "double", "wheelup", "wheeldown", "menu", "key", "resize", "helptext"):
                    gesture(selected, proc.pid, x, y)
                elif x == "enter":
                    # Local acknowledgment of a YARA diagnostic in this test
                    # application's own PE inspector. Never global keyboard input.
                    if (args.profile != "rust" or selected["title"] not in ("PE", "Error") or not selected["enabled"]
                            or not owned(selected["hwnd"], proc.pid)):
                        raise ValueError("Not a private PE window")
                    check(post(selected["hwnd"], 0x0100, 0x0d, 0x001c0001), "private Enter down")
                    check(post(selected["hwnd"], 0x0101, 0x0d, 0xc01c0001), "private Enter up")
                elif x == "close":
                    if len(active) <= 1 or not selected["enabled"] or not owned(selected["hwnd"], proc.pid):
                        raise ValueError("Refusing to close the primary window during a probe")
                    post(selected["hwnd"], 0x0010, 0, 0)
                else:
                    click(selected, proc.pid, int(x), int(y), args.profile == 'rust')
                if args.resize_inspector and label == "open":
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        found = next((w for w in windows(desk, proc.pid)
                                      if w["title"] == "Binary" and w["enabled"]), None)
                        if found is not None:
                            report["first_inspector_client"] = found["client"]
                            gesture(found, proc.pid, "resize", "1363x653")
                            report["requested_inspector"] = [1363, 653]
                            break
                        time.sleep(0.003)
                    else:
                        raise RuntimeError("The direct Binary test client never opened")
                if label in args.await_child:
                    while True:
                        new_children = completed_children(base) - existing_children
                        elapsed = (time.perf_counter_ns() - click_start) / 1e6
                        if new_children:
                            report.setdefault("action_gpu_ms", {})[label] = round(elapsed, 3)
                            print("Action GPU", label, round(elapsed, 3), "ms", flush=True)
                            break
                        if elapsed >= args.child_timeout * 1000 or wait(proc.hProcess, 0) == 0:
                            raise RuntimeError(f"No completed child after {label}")
                        time.sleep(0.01)
                time.sleep(float(delay))
                active = observe(desk, proc, out, label)
                report["observations"][label] = active
                record_frames(base, report, label)
        finally:
            for window in windows(desk, proc.pid):
                if owned(window["hwnd"], proc.pid):
                    post(window["hwnd"], 0x0010, 0, 0)
            if wait(proc.hProcess, 2000) != 0:
                for window in windows(desk, proc.pid):
                    if owned(window["hwnd"], proc.pid):
                        post(window["hwnd"], 0x0010, 0, 0)
                if wait(proc.hProcess, 1500) != 0:
                    stop(proc.hProcess, 1)
                    wait(proc.hProcess, 2000)
            close(proc.hProcess)
            report["native_frames"] = {}
            for path in sorted(base.glob("native-client*.png")):
                if path.is_symlink() or path.stat().st_size > 64 * 1024 * 1024:
                    raise ValueError("Invalid native capture")
                data = path.read_bytes()
                if not data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR") or not data.endswith(b"IEND\xaeB\x60\x82"):
                    raise ValueError("Incomplete native capture")
                path_out = out / path.name
                path_out.write_bytes(data)
                size = struct.unpack_from(">II", data, 16)
                report["native_frames"][path.name] = {"size": size, "sha256": source.sha(data)}
                print("GPU", path.name, *size, flush=True)
            viewport = base / "native-client-viewport.json"
            if viewport.is_file() and not viewport.is_symlink() and viewport.stat().st_size <= 64 * 1024:
                report["viewport"] = json.loads(viewport.read_bytes())
                source.write_json(out / "viewport.json", report["viewport"])
            profile = base / "config" / "binaryfacet-gui.json"
            if profile.is_file() and not profile.is_symlink() and profile.stat().st_size <= 512 * 1024:
                data = profile.read_bytes()
                report["config_sha256"] = source.sha(data)
                (out / "profile.json").write_bytes(data)
                if args.fixture_yara:
                    saved = json.loads(data)
                    report["custom_yara_saved"] = (saved.get("yara") == settings["yara"]
                                                   and "client" in saved and "engine" in saved)
            for ini in stage.glob("*.ini"):
                if ini.stat().st_size <= 256 * 1024:
                    (out / ("portable-" + ini.name)).write_bytes(ini.read_bytes())
            source.write_json(out / "capture.json", report)
    # Windows releases the isolated desktop when the bound thread exits.
    if not prepared:
        close_desktop(desk)
    if report.get("stopped_before"):
        return 2
    if args.fixture_yara and not report.get("custom_yara_saved"):
        print("The GUI did not persist the explicit test rules folder.", file=sys.stderr)
        return 2
    if args.require_native and "native-client.png" not in report.get("native_frames", {}):
        print("No native GPU capture. A flat PrintWindow bitmap is not valid evidence.", file=sys.stderr)
        return 2
    if args.dialog and not any(name.startswith("native-client-dialog-") for name in report.get("native_frames", {})):
        print("No secondary GPU frame. Requested dialog was not verified.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
