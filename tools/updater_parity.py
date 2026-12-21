"""Replay the Rust and pinned original updater on an isolated loopback source."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_SHA = "e47d07146ead19d5101e3e9427b4763b96ef9297902bbc11b7e3439dfa97a186"


def bundled(name: str, data: bytes = b"// isolated rule fixture\n") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), data,
                   compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


class Source(http.server.BaseHTTPRequestHandler):
    payload = bundled("db/Binary/fixture.0.sg")
    digest = None
    requests = []

    def do_GET(self):
        self.requests.append(self.path)
        if self.path == "/db.zip":
            data = self.payload
        elif self.path == "/db.zip.md5":
            data = (self.digest or hashlib.md5(self.payload).hexdigest()).encode() + b"  db.zip\n"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, _format, *_args):
        return


def stage_reference(folder: Path) -> Path:
    archive = ROOT / "tools/reference/die_win64_4.1.0.zip"
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == REFERENCE_SHA
    with zipfile.ZipFile(archive) as z:
        for record in z.infolist():
            name = record.filename
            if name == "die-update.exe" or ("/" not in name and name.lower().endswith(".dll")):
                assert Path(name).name == name
                (folder / name).write_bytes(z.read(record))
    return folder / "die-update.exe"


def invoke(exe: Path, db: Path, address: str, arg: str, *, original: bool) -> tuple:
    extras = ["--noproxy"] if original else []
    p = subprocess.run(
        [str(exe), "--nosettings", "-j", "-D", str(db), "-U", address, arg, *extras],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert not p.stderr, p.stderr.decode(errors="replace")
    obj = json.loads(p.stdout)
    keys = ("operation", "status", "updateAvailable", "installed", "remoteMd5", "installedMd5", "signatures")
    return p.returncode, tuple(obj.get(k) for k in keys)


def main():
    executable = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/debug/binaryfacet-update.exe"
    assert executable.is_file()
    parent = ROOT / "tools/results"
    parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="updater-parity-", dir=parent) as work:
        work = Path(work).resolve()
        assert work.parent == parent.resolve()
        ref = stage_reference(work)
        databases = [work / "reference/db", work / "rust/db"]
        for db in databases:
            db.mkdir(parents=True)
            (db / "_init").write_bytes(b"// original before test\n")
            custom = db.parent / "db_custom"
            custom.mkdir()
            (custom / "_init").write_bytes(b"// preserve custom\n")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        address = f"http://127.0.0.1:{server.server_port}/db.zip"
        cases = [
            ("check-only", "--check", 1, None, None),
            ("bad-checksum", "--update", 5, "0" * 32, None),
            ("invalid-member", "--update", 5, None, bundled("db/../outside.sg")),
            ("install", "--update", 0, None, None),
            ("up-to-date", "--check", 0, None, None),
        ]
        for label, arg, expected, digest, body in cases:
            Source.payload = body or bundled("db/Binary/fixture.0.sg")
            Source.digest = digest
            outputs = []
            for exe, db, original in zip((ref, executable), databases, (True, False)):
                Source.requests.clear()
                result = invoke(exe, db, address, arg, original=original)
                outputs.append(result)
                if label == "check-only":
                    assert Source.requests == ["/db.zip.md5"], Source.requests
                if label in ("check-only", "bad-checksum", "invalid-member"):
                    assert (db / "_init").read_bytes() == b"// original before test\n"
                    assert not (db / "die-update.ini").exists()
                else:
                    assert (db / "Binary/fixture.0.sg").read_bytes() == b"// isolated rule fixture\n"
                    assert (db / "die-update.ini").is_file()
                assert (db.parent / "db_custom/_init").read_bytes() == b"// preserve custom\n"
                assert not (db.parent / "outside.sg").exists()
            assert outputs[0] == outputs[1], (label, outputs)
            assert outputs[0][0] == expected, (label, outputs)
            print(f"{label}: matched")
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    print(f"5/5 updater cases matched; candidate SHA-256 {hashlib.sha256(executable.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()