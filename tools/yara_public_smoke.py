#!/usr/bin/env python3
"""Exercise a trusted public CLI in a clean, offline, portable directory.

Use only a CLI you built or verified. The generated input has no code. Nothing
from the input or the YARA directory is launched. The only test process is the
CLI itself, using a scratch cwd and no development data-root override.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = Path("resources/yara-default")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path, help="Trusted project CLI to test")
    args = parser.parse_args()
    exe = args.cli.resolve(strict=True)
    require(exe.is_file(), "Not a CLI image")
    image = exe.read_bytes()
    # Optional extra exclusion check when local full-mode assets are present;
    # neither the public source tree nor this smoke test requires those assets.
    for package in (ROOT / "tools/yara-snapshots").glob("*.deflate"):
        payload = package.read_bytes()
        require(payload and payload not in image, f"Unexpected private package: {package.name}")
    print("CLI SHA-256:", hashlib.sha256(image).hexdigest())
    with tempfile.TemporaryDirectory(prefix="yara-portable-") as tmp:
        base = Path(tmp)
        app = base / "portable app"
        work = base / "other cwd"
        custom = base / "local rules"
        for directory in (app / RULE_DIR, work / RULE_DIR, custom):
            directory.mkdir(parents=True)
        copied = app / exe.name
        copied.write_bytes(image)
        shutil.copymode(exe, copied)
        shutil.copyfile(ROOT / RULE_DIR / "formats.yar", app / RULE_DIR / "formats.yar")
        (work / RULE_DIR / "wrong.yar").write_text(
            "rule WrongDirectory { condition: true }", encoding="utf-8")
        env = dict(os.environ)
        env.pop("BINARYFACET_DATA", None)
        env.pop("STRATA_LOCAL_YARA", None)

        # The same data-only PE32 as the GUI oracle; no code or entrypoint.
        data = bytearray(1024)
        data[:2] = b"MZ"
        data[60] = 128
        data[128:130] = b"PE"
        for offset, value in [(132, 0x14c), (134, 1), (148, 224), (150, 0x2102),
                              (152, 0x10b), (220, 3)]:
            data[offset:offset+2] = value.to_bytes(2, "little")
        for offset, value in [(160, 512), (180, 0x400000), (184, 4096), (188, 512),
                              (208, 8192), (212, 512), (244, 16), (384, 32),
                              (388, 4096), (392, 512), (396, 512), (412, 0x40000040)]:
            data[offset:offset+4] = value.to_bytes(4, "little")
        data[376:382] = b".rdata"
        data[512:525] = b"data fixture\n"
        sample = work / "pe32.bin"
        sample.write_bytes(data)

        def run(*options, ok=True):
            result = subprocess.run(
                [str(copied), *map(str, options)], cwd=work, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=90, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            require((result.returncode == 0) == ok, (options, result.returncode, result.stderr[:400]))
            return result.stdout

        def scan(*options):
            return json.loads(run("--native-json", "--no-signatures", "--no-analysis", *options, "--", sample))

        require(run("--check-yara").strip() == b"16 YARA rules compiled", "Unexpected public profile")
        result = scan()
        require([r["id"] for r in result["yara"]] == ["Format_PE"], "Wrong signature set or missing PE result")
        require(result["yara"][0]["patterns"][0]["offset"] == 128, "Incorrect header offset")
        dialog = scan("--yara-dialog")
        require(dialog["yara_rule_count"] == 16 and dialog["yara"] == result["yara"],
                "Unexpected default dialog profile")
        print("Portable default: 16 formats, PE header located at 0x80.")

        rule = custom / "fixture.yar"
        rule.write_text('rule TextRecord { strings: $text = "data fixture" condition: $text }', encoding="utf-8")
        for user_choice in (rule, custom):
            user = scan("--yara-rules", user_choice)
            require([r["id"] for r in user["yara"]] == ["TextRecord"], "Explicit local selection not honored")
            hit = user["yara"][0]["patterns"][0]
            require((hit["offset"], hit["length"]) == (512, 12), "Wrong custom literal span")
        (custom / "broken.yar").write_text("rule Missing { condition:", encoding="utf-8")
        run("--check-yara", "--yara-rules", custom, ok=False)
        partial = scan("--yara-dialog", "--yara-rules", custom)
        require(any(row["is_error"] and row["file"] == "broken.yar" for row in partial["yara_diagnostics"]),
                "Missing live compiler diagnostic")
        require([r["id"] for r in partial["yara"]] == ["TextRecord"], "Lost valid local results")
        run("--check-yara", "--yara-rules", base / "absent", ok=False)
        require(sample.read_bytes() == data, "Input changed")
        print("Explicit file/folder and partial diagnostics passed; generated input unchanged.")


if __name__ == "__main__":
    main()
