# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise actual PDF readers, not the writer's content stream representation."""
import argparse
import os
import tempfile
from pathlib import Path
import subprocess
import time
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont

parser = argparse.ArgumentParser()
target = parser.add_mutually_exclusive_group()
target.add_argument("--published", type=Path, help="published app directory containing the fixture as probe.dll")
target.add_argument("--image", help="exercise the saved product image with the existing IdentityFixture")
parser.add_argument("--without-ocr", action="store_true", help="require fail-closed behavior without the helper")
args = parser.parse_args()
published = args.published
if args.image:
    probe = Path("tests/IdentityFixture/bin/Release/net11.0/SecPal.IdentityFixture.dll").resolve(strict=True)
    scratch = tempfile.TemporaryDirectory()
    work = Path(scratch.name) / "output"
    # Private parent; only the synthetic I/O subdirectory is writable by image UID 1654.
    work.mkdir()
    work.chmod(0o777)
    os.chdir(work)

font = ImageFont.truetype("DejaVuSans.ttf", 28)
first = Image.new("RGB", (400, 160), "white")
second = Image.new("RGB", (320, 128), "white")
for page, line in [(first, [(20, "Tür"), (120, "Größe")]),
                   (second, [(20, "Öl"), (100, "für"), (200, "Köln")])]:
    for x, word in line:
        ImageDraw.Draw(page).text((x, 20), word, font=font, fill="navy")
ImageDraw.Draw(first).text((30, 80), "GESPERRT", font=font, fill="red")
ImageDraw.Draw(first).rectangle((369, 110, 371, 111), fill="red")
Path("first.rgb").write_bytes(first.tobytes())
Path("second.rgb").write_bytes(second.tobytes())
ImageDraw.Draw(first).rectangle((20, 75, 209, 119), fill="black")
ImageDraw.Draw(first).rectangle((369, 110, 378, 119), fill="black")
binary = Path("/app") if args.image else published or Path("tests/DocumentOutput/bin/Release/net11.0")
if published or args.image:
    fixture = ["exec", "--depsfile", binary / "SecPal.deps.json", "--runtimeconfig",
               binary / "SecPal.runtimeconfig.json", binary / "probe.dll", "exercise-document-output"]
    if args.image:
        docker = ["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                  "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=768m", "--cpus=2",
                  "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m", "--workdir=/output",
                  "-v", f"{probe}:/app/probe.dll:ro", "-v", f"{work}:/output:rw", "--entrypoint=dotnet"]
        if not args.without_ocr:
            # Even with the English model present the German model is mandatory.
            empty = Path(scratch.name) / "empty"
            empty.touch(mode=0o644)
            subprocess.run([*docker, "-v", f"{empty}:/app/document-ocr-data/deu.traineddata:ro",
                            args.image, *fixture, "unavailable"], check=True, timeout=30)
        fixture = [*docker, args.image, *fixture]
    else:
        fixture = ["dotnet", *fixture]
else:
    fixture = ["dotnet", binary / "DocumentOutput.dll"]
worker = binary / "document-ocr"
if args.without_ocr:
    if not args.image:
        assert not worker.exists()
    fixture.append("unavailable")
subprocess.run(fixture, check=True, timeout=30)

if not args.without_ocr and not args.image:
    baseline = next(int(line.split(":")[1]) for line in Path("/proc/self/status").read_text().splitlines()
                    if line.startswith("Seccomp_filters:"))

    # Hold the real process just before the first byte. Check its effective policy,
    # then reject a truncated frame and a valid frame with trailing bytes.
    for payload in [b"\\x01", b"\\x01\\0\\x01\\0RGB!"]:
        with subprocess.Popen([worker.resolve()], cwd=binary, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env={"OMP_THREAD_LIMIT": "1", "OMP_NUM_THREADS": "1"}) as proc:
            try:
                path = Path(f"/proc/{proc.pid}")
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    status = dict(line.split(":", 1) for line in (path / "status").read_text().splitlines())
                    if int(status["Seccomp_filters"]) > baseline and int(status["NoNewPrivs"]) == 1:
                        break
                    time.sleep(.01)
                else:
                    raise RuntimeError("Missing OCR confinement")
                limits = (path / "limits").read_text()
                assert "268435456" in limits
                # Check the live closure after initialization, not just DT_NEEDED.
                libraries = {Path(line.split()[-1]).name.split(".so")[0]
                             for line in (path / "maps").read_text().splitlines() if ".so" in line}
                assert libraries == {"ld-linux-x86-64", "libc", "libm", "libgcc_s", "libstdc++"}, libraries
                assert {fd.name for fd in (path / "fd").iterdir()} == {"0", "1"}
                output, _ = proc.communicate(payload, timeout=4)
                assert proc.returncode == 125 and not output
            finally:
                if proc.poll() is None:
                    proc.kill()


def check(name, pages, expected):
    def draw(fmt, target="-"):
        return subprocess.check_output(["mutool", "draw", "-q", "-F", fmt, "-o", target, name])

    assert len(subprocess.check_output(["mutool", "show", name, "pages"]).splitlines()) == len(pages)
    assert draw("txt").decode().split() == expected
    draw("ppm", "render%d.ppm")
    for number, page in enumerate(pages, start=1):
        # A painted black overlay alone would pass a rendering comparison.
        raw = subprocess.check_output(["mutool", "show", "-b", name,
                                       f"pages/{number}/Resources/XObject/Im"])
        assert raw == page.tobytes()
        with Image.open(f"render{number}.ppm") as image:
            assert image.size == page.size and image.tobytes() == page.tobytes()
    return ET.fromstring(draw("stext"))


tree = check("export.pdf", [first, second], ["Tür", "Größe", "Öl", "für", "Köln"])
chars = tree.findall("./page")[0].findall(".//char")
assert list(map(float, chars[0].get("quad").split())) == [20, 20, 40, 20, 20, 52, 40, 52]
assert chars[0].get("c") == "T" and abs(float(chars[0].get("x")) - 20) < 1
assert abs(float(next(c for c in chars if c.get("c") == "G").get("x")) - 120) < 1
check("scan.pdf", [first], [])
if args.without_ocr:
    print("OCR unavailable: no fallback OK")
else:
    check("recognized.pdf", [first], ["Tür", "Größe"])
    check("mixed.pdf", [first, second], ["Tür", "Größe", "Öl", "für", "Köln"])
    print("OCR: pending, isolated worker, busy/cancel/retry, blank and mixed pages OK")
print("PDF: exact RGB, page order, word positions, Unicode and redactions OK")
if args.image:
    os.chdir(probe.parent)
    scratch.cleanup()
