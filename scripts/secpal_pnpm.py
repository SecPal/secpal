#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Read the registry-only, single-importer pnpm v9 lock owned by this project."""

import base64
from collections import defaultdict
import json
from pathlib import Path
import re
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


if __name__ == "__main__":
    try:
        validate_trivy(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        sys.exit(f"pnpm source inventory failed: {exc}")
