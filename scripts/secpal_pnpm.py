#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read the registry-only, single-importer pnpm v9 lock owned by this project."""

import base64
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys


PACKAGE = r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?"
COORDINATE = re.compile(rf"(?P<name>{PACKAGE})@(?P<version>{VERSION})")
DEPENDENCIES = ("dependencies", "optionalDependencies", "devDependencies")
EDGES = DEPENDENCIES[:2]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_yaml(data):
    # Imported only by the hosted qualifier and inventory checks, never by
    # the installed merge service, which checks signed commits and CI evidence.
    import yaml

    class UniqueLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            result = super().construct_mapping(node, deep=deep)
            require(len(result) == len(node.value), "Duplicate YAML key")
            return result

    require(len(data) <= 1024 * 1024, "pnpm lockfile is too large")
    try:
        require(not any(isinstance(token, (yaml.AliasToken, yaml.AnchorToken, yaml.TagToken))
                        for token in yaml.scan(data)), "Unexpected YAML reference or tag")
        return yaml.load(data, Loader=UniqueLoader)
    except yaml.YAMLError as exception:
        raise ValueError("Invalid single-document pnpm lockfile") from exception


def package_pair(key):
    match = COORDINATE.fullmatch(key.partition("(")[0])
    require(match, "Unexpected pnpm package identity or non-registry reference")
    return match.group("name", "version")


def tarball(name, version):
    return f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


def integrity_bytes(value):
    require(isinstance(value, str) and value.startswith("sha512-"), "Unexpected pnpm integrity algorithm")
    digest = base64.b64decode(value[7:], validate=True)
    require(len(digest) == 64, "Unexpected pnpm integrity length")
    return digest


class Lock:
    def __init__(self, data):
        document = parse_yaml(data)
        require(isinstance(document, dict) and set(document) == {"lockfileVersion", "settings", "importers", "packages", "snapshots"}
                and document["lockfileVersion"] == "9.0" and document["importers"].keys() == {"."},
                "Unexpected pnpm lockfile format, importer or config")
        self.settings = document["settings"]
        self.root = document["importers"]["."]
        self.snapshots = document["snapshots"]
        self.packages = {}
        require(self.root.keys() <= set(DEPENDENCIES), "Unexpected pnpm importer property")
        for key, entry in document["packages"].items():
            name, version = package_pair(key)
            require(key == f"{name}@{version}", "Invalid package entry with peer suffix")
            resolution = entry["resolution"]
            require(resolution.keys() <= {"tarball", "integrity"} and resolution.get("tarball", tarball(name, version)) == tarball(name, version),
                    "Unexpected pnpm registry or resolution type")
            integrity_bytes(resolution["integrity"])
            self.packages[name, version] = entry
        require(self.packages and {package_pair(key) for key in self.snapshots} == self.packages.keys(),
                "pnpm package and snapshot inventories disagree")
        require(self.reachable(DEPENDENCIES) == self.packages.keys(), "pnpm inventory contains unreachable packages")

    def importer_matches(self, manifest):
        return all({name: entry["specifier"] for name, entry in self.root.get(scope, {}).items()} == manifest.get(scope, {})
                   and all(package_pair(f"{name}@{entry['version']}")[1] == entry["specifier"]
                           and entry.keys() == {"specifier", "version"} for name, entry in self.root.get(scope, {}).items())
                   for scope in DEPENDENCIES)

    def reachable(self, groups):
        queued = [f"{name}@{item['version']}" for scope in groups for name, item in self.root.get(scope, {}).items()]
        visited = set()
        while queued:
            key = queued.pop()
            if key in visited:
                continue
            require(key in self.snapshots, "pnpm snapshot is missing a resolved dependency")
            visited.add(key)
            for scope in EDGES:
                queued.extend(f"{name}@{version}" for name, version in self.snapshots[key].get(scope, {}).items())
        return {package_pair(key) for key in visited}

    def topology(self, rewrites):
        def rewrite(text):
            return COORDINATE.sub(lambda match: f"{match['name']}@{rewrites.get(match.group('name', 'version'), match['version'])}", text)

        def reference(name, value):
            return rewrite(f"{name}@{value}").removeprefix(f"{name}@")

        imports = {
            scope: {name: {"specifier": reference(name, value["specifier"]), "version": reference(name, value["version"])}
                    for name, value in items.items()}
            for scope, items in self.root.items()
        }
        snapshots = {}
        for key, snapshot in self.snapshots.items():
            normalized = rewrite(key)
            require(normalized not in snapshots, "Ambiguous pnpm snapshot after version comparison")
            snapshots[normalized] = {
                field: {name: reference(name, value) for name, value in contents.items()} if field in EDGES else contents
                for field, contents in snapshot.items()
            }
        return imports, snapshots

    def versions(self):
        versions = defaultdict(set)
        for name, version in self.packages:
            versions[name].add(version)
        return versions


def validate_trivy(lock_path, report):
    lock = Lock(lock_path.read_bytes())
    rows = [row for row in report["Results"] if row.get("Type") == "pnpm" and row.get("Target") == lock_path.name]
    require(len(rows) == 1, "Missing pnpm lockfile inventory in Trivy")
    actual = {(item["Name"], item["Version"]) for item in rows[0]["Packages"]}
    require(actual == lock.packages.keys(), "Trivy package inventory differs from pnpm-lock.yaml")


def stage_typescript_compiler(web, inputs, resolved):
    web = web.resolve()
    lock_data = (web / "pnpm-lock.yaml").read_bytes()
    lock = Lock(lock_data)
    wrapper_version = lock.root["devDependencies"]["typescript"]["version"]
    native_name = "@typescript/typescript-linux-x64"
    native_version = lock.snapshots[f"typescript@{wrapper_version}"]["optionalDependencies"][native_name]
    archive = lock.packages[native_name, native_version]["resolution"]["integrity"]

    wrapper, native = (Path(path).resolve(strict=True) for path in resolved)
    for path, name, version in ((wrapper, "typescript", wrapper_version), (native, native_name, native_version)):
        require(path.is_relative_to(web / "node_modules"), "Resolved TypeScript package escaped the frozen install")
        installed = json.loads(path.read_bytes())
        require((installed["name"], installed["version"]) == (name, version),
                f"Installed {name} differs from pnpm-lock.yaml")

    compiler = (native.parent / "lib/tsc").resolve(strict=True)
    require(compiler.is_relative_to(native.parent) and compiler.is_file() and compiler.stat().st_mode & 0o111,
            "Missing executable in the resolved TypeScript native package")
    with compiler.open("rb") as binary:
        header = binary.read(20)
    require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00",
            "Expected the Linux amd64 TypeScript ELF")

    rootfs = inputs / "typescript-rootfs"
    rootfs.mkdir()
    staged = rootfs / "tsc"
    shutil.copyfile(compiler, staged)
    staged.chmod(0o755)
    with staged.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    evidence = {
        "typescript_version": wrapper_version,
        "package": native_name,
        "version": native_version,
        "integrity": archive,
        "path": compiler.relative_to(web).as_posix(),
        "sha256": digest,
        "lock_sha256": hashlib.sha256(lock_data).hexdigest(),
    }
    (inputs / "typescript-compiler.json").write_text(json.dumps(evidence) + "\n")


if __name__ == "__main__":
    try:
        if sys.argv[1] == "typescript-compiler":
            stage_typescript_compiler(Path(sys.argv[2]), Path(sys.argv[3]), json.load(sys.stdin))
        else:
            validate_trivy(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(f"pnpm source inventory failed: {exc}")
