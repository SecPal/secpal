#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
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
    def __init__(self, data, *, inventory=False):
        document = parse_yaml(data)
        # Automatic qualification uses the strict default, even for an unchanged override.
        self.overrides = {}
        if inventory and isinstance(document, dict) and "overrides" in document:
            self.overrides = document.pop("overrides")
            require(self.overrides == {"orval@8.54.0>js-yaml": "4.3.3"}, "Unexpected pnpm override")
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
        if self.overrides:
            self._check_orval_patch()

    def _check_orval_patch(self):
        # GHSA-2xrw-5p2q-h55j: temporary development-only patch, not a general override facility.
        expected = {
            ("orval", "8.54.0"): "sha512-urw6E3jjcQnLggt4/ayD1opSILQobpVKrNrB09lvzIU/RoFoHHmGYNAZc5PD7dr9VLUrEo9umct6rdg0R7g/Fw==",
            ("js-yaml", "4.3.3"): "sha512-Ba8qCsNXxvfnGJyExbqwstn5IFwq8XC2HkzWmJasttDy0B+wDPhZ6CfwcSpSUcgjChic8VBPQG0yumFhofT0rQ==",
        }
        actual = {key: entry["resolution"]["integrity"] for key, entry in self.packages.items()
                  if key[0] in {"orval", "js-yaml"}}
        require(actual == expected, "Unexpected Orval patch versions or integrity")
        parent = self.root.get("devDependencies", {}).get("orval", {})
        edges = [(key, field, entry[field]["js-yaml"]) for key, entry in self.snapshots.items()
                 for field in EDGES if "js-yaml" in entry.get(field, {})]
        require(parent.get("specifier") == "8.54.0"
                and edges == [(f"orval@{parent.get('version')}", "dependencies", "4.3.3")]
                and all("js-yaml" not in entries for entries in self.root.values())
                and not self.reachable(EDGES).intersection(expected), "Unexpected Orval patch edge")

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


def web_inventory(web, lock_data):
    lock = Lock(lock_data, inventory=True)
    workspace = parse_yaml((web / "pnpm-workspace.yaml").read_bytes())
    require(isinstance(workspace, dict) and workspace.get("overrides", {}) == lock.overrides,
            "pnpm workspace overrides differ from the lockfile")
    return lock


def validate_trivy(lock_path, report):
    lock = Lock(lock_path.read_bytes(), inventory=True)
    rows = [row for row in report["Results"] if row.get("Type") == "pnpm" and row.get("Target") == lock_path.name]
    require(len(rows) == 1, "Missing pnpm lockfile inventory in Trivy")
    actual = {(item["Name"], item["Version"]) for item in rows[0]["Packages"]}
    require(actual == lock.packages.keys(), "Trivy package inventory differs from pnpm-lock.yaml")


def typescript_package(lock):
    wrapper_version = lock.root["devDependencies"]["typescript"]["version"]
    snapshot = lock.snapshots[f"typescript@{wrapper_version}"]
    if re.fullmatch(r"6\.0\.[0-9]+", wrapper_version):
        require(not any(snapshot.get(scope) for scope in EDGES), "Unexpected dependency in JavaScript TypeScript")
        name, version, format_ = "typescript", wrapper_version, "javascript"
    else:
        name = "@typescript/typescript-linux-x64"
        version = snapshot["optionalDependencies"][name]
        format_ = "elf"
    return {
        "typescript_version": wrapper_version,
        "package": name,
        "version": version,
        "format": format_,
        "integrity": lock.packages[name, version]["resolution"]["integrity"],
    }


def file_sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def compiler_sha256(rootfs, format_):
    if format_ == "elf":
        staged = rootfs / "tsc"
        require(list(rootfs.iterdir()) == [staged] and not staged.is_symlink() and staged.is_file(),
                "Unexpected contents in the native TypeScript scan input")
        return file_sha256(staged)

    files = {}
    for path in sorted(rootfs.rglob("*")):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()),
                "Unexpected file in the JavaScript TypeScript scan input")
        if path.is_file():
            files[path.relative_to(rootfs).as_posix()] = [path.stat().st_mode, file_sha256(path)]
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def stage_typescript_compiler(web, inputs, resolved):
    web = web.resolve()
    lock_data = (web / "pnpm-lock.yaml").read_bytes()
    evidence = typescript_package(web_inventory(web, lock_data))

    def installed_package(path, name, version):
        path = Path(path).resolve(strict=True)
        require(path.is_relative_to(web / "node_modules"), "Resolved TypeScript package escaped the frozen install")
        installed = json.loads(path.read_bytes())
        require((installed["name"], installed["version"]) == (name, version),
                f"Installed {name} differs from pnpm-lock.yaml")
        return path.parent, installed

    wrapper, installed = installed_package(resolved[0], "typescript", evidence["typescript_version"])
    rootfs = inputs / "typescript-rootfs"
    format_ = evidence["format"]
    if format_ == "elf":
        require(resolved[1], "Missing locked native TypeScript package")
        native, _ = installed_package(resolved[1], evidence["package"], evidence["version"])
        compiler = (native / "lib/tsc").resolve(strict=True)
        require(compiler.is_relative_to(native) and compiler.is_file() and compiler.stat().st_mode & 0o111,
                "Missing executable in the resolved TypeScript native package")
        with compiler.open("rb") as binary:
            header = binary.read(20)
        require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00",
                "Expected the Linux amd64 TypeScript ELF")
        rootfs.mkdir()
        staged = rootfs / "tsc"
        shutil.copyfile(compiler, staged)
        staged.chmod(0o755)
    else:
        require(resolved[1] is None and not any(installed.get(scope) for scope in EDGES),
                "Unexpected dependency in installed JavaScript TypeScript")
        require(installed["bin"]["tsc"] in ("bin/tsc", "./bin/tsc"), "Unexpected JavaScript tsc entry point")
        compiler = wrapper / "bin/tsc"
        launcher = compiler.read_text()
        bootstrap = (wrapper / "lib/tsc.js").read_text()
        implementation = (wrapper / "lib/_tsc.js").read_text()
        require(launcher.startswith("#!/usr/bin/env node\n") and "../lib/tsc.js" in launcher
                and "./_tsc.js" in bootstrap and bool(implementation.strip())
                and not implementation.startswith("\x7fELF") and "\x00" not in implementation,
                "Expected the JavaScript TypeScript compiler")
        shutil.copytree(wrapper, rootfs / "node_modules/typescript", symlinks=True)

    evidence.update({
        "path": compiler.relative_to(web).as_posix(),
        "sha256": compiler_sha256(rootfs, format_),
        "lock_sha256": hashlib.sha256(lock_data).hexdigest(),
    })
    (inputs / "typescript-compiler.json").write_text(json.dumps(evidence) + "\n")


def validate_typescript_compiler(inputs, results):
    evidence = json.loads((inputs / "typescript-compiler.json").read_bytes())
    lock_data = (inputs / "pnpm-lock.yaml").read_bytes()
    expected = typescript_package(Lock(lock_data, inventory=True))
    require(all(evidence.get(key) == value for key, value in expected.items()),
            "TypeScript compiler package differs from the assessed lock")
    format_ = expected["format"]
    go_rows = [row for row in results if row["Type"] == "gobinary"]
    if format_ == "elf":
        require(any(row.get("Packages") for row in go_rows), "TypeScript compiler assessment contains no Go packages")
    else:
        require(not go_rows and any(
            item["Name"] == "typescript" and item["Version"] == expected["version"]
            for row in results if row["Type"] == "node-pkg" for item in row.get("Packages", [])
        ), "Expected the installed JavaScript TypeScript inventory without Go packages")
    require(evidence["lock_sha256"] == hashlib.sha256(lock_data).hexdigest()
            and evidence["sha256"] == compiler_sha256(inputs / "typescript-rootfs", format_),
            "TypeScript compiler evidence differs from the assessed inputs")
    return evidence


if __name__ == "__main__":
    try:
        if sys.argv[1] == "typescript-compiler":
            from effective_build import verify_compiler_input

            web, inputs = Path(sys.argv[2]), Path(sys.argv[3])
            stage_typescript_compiler(web, inputs, json.load(sys.stdin))
            verify_compiler_input(json.loads((inputs / "typescript-compiler.json").read_bytes()),
                                  json.loads((web / "package.json").read_bytes())["devDependencies"]["typescript"],
                                  (web / "pnpm-lock.yaml").read_bytes())
        else:
            validate_trivy(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(f"pnpm source inventory failed: {exc}")
