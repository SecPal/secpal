# SPDX-FileCopyrightText: 2027 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check the two docker save archives used for document qualification."""
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tarfile

NATIVE = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/native_inventory.py"))


def saved_payload(path, identity, publish):
    # Image IDs bind the config; diff IDs bind the *uncompressed* tar streams.
    with tarfile.open(path) as image:
        manifest, = json.load(image.extractfile("manifest.json"))
        raw = image.extractfile(manifest["Config"]).read()
        config = json.loads(raw)
        if ("sha256:" + hashlib.sha256(raw).hexdigest() != identity["id"]
                or config["rootfs"]["diff_ids"] != identity["layers"]):
            raise ValueError(f"Wrong saved image identity: {path}")
        start = config["config"]
        if (start["Entrypoint"] != ["dotnet", "SecPal.dll"] or start.get("Cmd")
                or start["WorkingDir"] != "/app"):
            raise ValueError(f"Wrong application start: {path}")
        result = []
        layers = zip(manifest["Layers"], identity["layers"], strict=True)
        for index, (name, digest) in enumerate(layers):
            stream = image.extractfile(name)
            if stream.peek(2).startswith(b"\x1f\x8b"):
                stream = gzip.GzipFile(fileobj=stream)
            if "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Wrong saved layer: {name}")
            if index >= publish:
                stream.seek(0)
                result.append(payload(stream, ocr=index > publish))
        return result


def payload(stream, *, ocr=False):
    files = {}
    seen = set()
    with tarfile.open(fileobj=stream, mode="r:") as layer:
        for entry in layer:
            name = entry.name.removeprefix("./")
            if name in seen:
                raise ValueError(f"Duplicate layer entry: {name}")
            seen.add(name)
            if ocr:
                mode = 0o755 if entry.isdir() or name == NATIVE["OCR"] else 0o644
                if entry.uid or entry.gid or entry.mode & 0o7777 != mode:
                    raise ValueError(f"Unexpected OCR ownership or mode: {name}")
            if entry.isdir():
                if ocr and name not in ("app", "app/document-ocr-data", "app/document-ocr-licenses"):
                    raise ValueError(f"Unexpected OCR directory: {name}")
                continue
            if not entry.isfile():
                raise ValueError(f"Unexpected layer entry: {name}")
            files[name] = hashlib.file_digest(layer.extractfile(entry), "sha256").hexdigest()
    return files


def verify(reference, variant, build):
    parent = build["reference"]
    runtime = build["runtime"]["image"]
    if not parent["layers"] or runtime["layers"][:-1] != parent["layers"]:
        raise ValueError("Wrong OCR parent")
    # The last shared COPY is the complete backend publish, including Vite.
    publish = len(parent["layers"]) - 1
    product, = saved_payload(reference, parent, publish)
    application, extra = saved_payload(variant, runtime, publish)
    if (not {"app/SecPal.dll", "app/wwwroot/index.html"} <= product.keys()
            or not any(name.startswith("app/wwwroot/assets/") for name in product)
            or application != product):
        raise ValueError("Missing or different published application or web files")
    expected = {name: build["native"]["files"][name] for name in NATIVE["OCR_FILES"]}
    if extra != expected:
        raise ValueError("Last layer must contain only the staged OCR files")


if __name__ == "__main__":
    reference, variant = map(Path, sys.argv[1:])
    verify(reference, variant, json.loads(variant.with_name("effective-build.json").read_bytes()))
