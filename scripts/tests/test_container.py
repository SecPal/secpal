# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

from datetime import datetime, timezone
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]
BUILD = runpy.run_path(str(ROOT / "scripts/effective_build.py"))


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.dockerfile = (ROOT / "Dockerfile").read_text()
        self.bake = (ROOT / "docker-bake.hcl").read_text()
        self.sdk = (ROOT / "global.json").read_text()

    def test_graph(self):
        bases = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)
        self.assertEqual(len(set(bases)), 4)
        for old, new in (
                ("AS guard-validator", "AS other"),
                ("FROM docker.io/library/ubuntu:26.04", "FROM runtime"),
                ("--from=backend /etc", "--from=runtime /etc"),
                ("--from=guard-validator /ship/", "--from=web /ship/"),
                ("--from=web /src/web/dist", "--from=web /src/web"),
                ("--from=backend /out", "--from=0 /out"),
                ("--locked-mode", ""), ("UseAppHost=false", "UseAppHost=true"),
                ("USER 1654", "USER root"), ("alpine3.25", "alpine3.24"),
                ("@sha256:", "@md5:"), ("11.0.101-", "11.0.102-")):
            with self.subTest(old=old):
                self.assertIn(old, self.dockerfile)
                with self.assertRaises(ValueError):
                    BUILD["recipe"](self.dockerfile.replace(old, new), self.bake, self.sdk)
        for extra in ("FROM runtime", "COPY --from=web / /", "COPY LICENSE /usr/bin/foo", "ADD foo /", "RUN --mount=from=web true",
                      "RUN true", "ONBUILD COPY x y", "coPY --from=0 / /"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                BUILD["recipe"](self.dockerfile + extra, self.bake, self.sdk)
        for bake in (self.bake.replace("linux/amd64", "linux/arm64"), self.bake.replace("backend", "web"),
                     self.bake + 'target "extra" {}'):
            with self.assertRaises(ValueError):
                BUILD["recipe"](self.dockerfile, bake, self.sdk)
        with self.assertRaises(ValueError):
            BUILD["recipe"](self.dockerfile, self.bake, self.sdk.replace("disable", "latestPatch"))

    def test_revision_selects_contract(self):
        previous = "71a58e3d7edc940b277ae13ceb50a3ea872bf363"
        current = "a" * 40
        self.assertEqual(BUILD["base_count"](previous), 3)
        self.assertEqual(BUILD["base_count"](current), 4)
        self.assertNotIn("global.json", BUILD["checked_inputs"](previous))
        self.assertIn("global.json", BUILD["checked_inputs"](current))
        for revision, count in ((previous, 4), (current, 3), (current, 5)):
            with self.assertRaises(ValueError):
                BUILD["validate_bases"](revision, ["base@sha256:" + str(i) * 64 for i in range(count)])

    def test_inventory_cannot_omit_packages(self):
        identity = "sha256:" + "1" * 64
        sbom = {"components": [{"name": "musl", "version": "1", "purl": "pkg:apk/alpine/musl@1"},
                               {"name": "Npgsql", "version": "2", "purl": "pkg:nuget/Npgsql@2"}]}
        packages = [{"Name": "musl", "Version": "1"}, {"Name": "Npgsql", "Version": "2"}]
        data = {"Metadata": {"ImageID": identity, "OS": {"Family": "alpine"}},
                "Results": [{"Class": "os-pkgs", "Type": "alpine", "Packages": packages}]}
        BUILD["package_scan"](data, identity, "backend", sbom)
        packages.pop()
        with self.assertRaises(ValueError):
            BUILD["package_scan"](data, identity, "backend", sbom)

    def test_linux_x64(self):
        framework = ".NETCoreApp,Version=v11.0"
        target = framework + "/linux-x64"
        native = BUILD["NATIVE"]
        sodium = native["SODIUM"]
        asset = {"runtimes/linux-x64/native/libsodium.so": {"localPath": "libsodium.so"}}
        packages = {sodium: {"native": asset}}
        deps = {"runtimeTarget": {"name": target}, "targets": {framework: {}, target: packages},
                "libraries": {sodium: {"sha512": "sha512-" + native["CONTENT_HASH"]}}}
        paths = {"SecPal.dll", "libsodium.so"}
        BUILD["linux_x64"](deps, paths)
        with self.assertRaises(ValueError):
            BUILD["linux_x64"](deps, paths - {"libsodium.so"})
        for extra in ("SecPal", "SecPal.exe", "runtimes/linux-musl-x64/native/tool", "libfoo.so.8"):
            with self.assertRaises(ValueError):
                BUILD["linux_x64"](deps, paths | {extra})
        for rid in (framework + "/linux-musl-x64", framework):
            with self.assertRaises(ValueError):
                BUILD["linux_x64"](deps | {"runtimeTarget": {"name": rid}}, paths)
        packages["example"] = {"runtimeTargets": {"foo": {"assetType": "native"}}}
        with self.assertRaises(ValueError):
            BUILD["linux_x64"](deps, paths)

    def test_snapshot_window(self):
        now = datetime(2026, 12, 17, tzinfo=timezone.utc)
        BUILD["fresh_snapshot"]("snapshot=20261216T080000Z", now)
        for stamp in ("20261218T080000Z", "20261209T080000Z", "latest"):
            with self.assertRaises(ValueError):
                BUILD["fresh_snapshot"]("snapshot=" + stamp, now)

    def test_reject_omitted_validator_file(self):
        native = BUILD["NATIVE"]
        files = native["VALIDATOR_FILES"] | native["SECRETS"]
        for path in files:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "Incomplete validator payload"):
                native["inspect_runtime"](None, dict.fromkeys(files - {path}, "0" * 64), None)

    def test_current_contract_never_uses_archived_stage_count(self):
        from hashlib import sha256
        revision = "f" * 40
        bases = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)
        paths = BUILD["checked_inputs"](revision)
        contents = {"inputs/" + name: (ROOT / source).read_bytes() for source, name in paths.items()}
        inputs = {source: sha256(contents["inputs/" + name]).hexdigest() for source, name in paths.items()}
        inputs[BUILD["PNPM_ARCHIVE"]] = "a" * 64
        contents["inputs/effective-build-pnpm.sha256"] = b"a" * 64
        evidence = {"bases": bases, "inputs": inputs}
        BUILD["verify_recipe"](revision, evidence, contents.__getitem__)
        for key in inputs:
            reduced = {name: value for name, value in inputs.items() if name != key}
            with self.subTest(key=key), self.assertRaises(ValueError):
                BUILD["verify_recipe"](revision, evidence | {"inputs": reduced}, contents.__getitem__)
        for wrong in (bases[:3], bases[::-1], bases + bases[:1]):
            with self.assertRaises(ValueError):
                BUILD["verify_recipe"](revision, evidence | {"bases": wrong}, contents.__getitem__)
