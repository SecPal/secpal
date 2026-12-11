# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the Dependabot qualification and App decisions without GitHub writes."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "dependabot-automerge"
sys.path.insert(0, str(SCRIPT.parent))
POLICY = runpy.run_path(str(SCRIPT))
BASE, HEAD, NEXT_BASE = "a" * 40, "b" * 40, "c" * 40
PR = 42
REPO_ID = 1484729628
DEPENDABOT = {"id": 49699333, "login": "dependabot[bot]"}
MARKER = "Eligible dependency update"


def metadata(name, old, new, ecosystem):
    # Shape of updated-dependencies-json from pinned fetch-metadata v3.1.0.
    return {
        "dependencyName": name,
        "dependencyType": "direct:development" if ecosystem == "npm" else "direct:production",
        "updateType": "version-update:semver-patch",
        "directory": "/web" if ecosystem == "npm" else "/",
        "packageEcosystem": "npm_and_yarn" if ecosystem == "npm" else "nuget",
        "targetBranch": "main",
        "prevVersion": old,
        "newVersion": new,
        "maintainerChanges": False,
        "dependencyGroup": "",
        "alertState": "",
        "ghsaId": "",
        "cvss": 0,
        "compatScore": 0,
    }


def graph_update(name, old, new, ecosystem, manifest, source):
    # Shape of dependency-changes from pinned Dependency Review v5.0.1.
    # It emits the Dependency Graph compare rows as a JSON array.
    return [
        {
            "change_type": change,
            "ecosystem": ecosystem,
            "manifest": manifest,
            "name": name,
            "license": "MIT",
            "scope": "development" if ecosystem == "npm" else "runtime",
            "source_repository_url": source,
            "version": version,
            "vulnerabilities": [],
        }
        for change, version in (("removed", old), ("added", new))
    ]


def npm_fixture():
    manifest, lock = POLICY["PATHS"]["npm"]
    name, indirect = "@types/node", "undici-types"
    versions = ("26.6.10", "26.6.11")
    indirect_versions = ("8.8.0", "8.9.0")

    entry = {"resolution": {"integrity": "sha512-" + "A" * 86 + "=="}}
    files = {(".node-version", BASE): b"26.15.0\n"}
    for ref, version, indirect_version in zip((BASE, HEAD), versions, indirect_versions):
        root = {"devDependencies": {name: version}, "scripts": {"typecheck": "tsc --noEmit"}}
        files[manifest, ref] = json.dumps(root).encode()
        files[lock, ref] = json.dumps(
            {
                "lockfileVersion": "9.0",
                "settings": {"autoInstallPeers": True},
                "importers": {".": {"devDependencies": {name: {"specifier": version, "version": version}}}},
                "packages": {
                    f"{name}@{version}": entry,
                    f"{indirect}@{indirect_version}": entry,
                },
                "snapshots": {f"{name}@{version}": {"dependencies": {indirect: indirect_version}},
                              f"{indirect}@{indirect_version}": {}},
            }
        ).encode()
    graph = graph_update(name, *versions, "npm", lock, "https://github.com/DefinitelyTyped/DefinitelyTyped")
    graph += graph_update(indirect, *indirect_versions, "npm", lock, "https://github.com/nodejs/undici")
    return files, [metadata(name, *versions, "npm")], graph


def nuget_fixture(indirect_name="Microsoft.OpenApi"):
    manifest, lock = POLICY["PATHS"]["nuget"]
    name = "Microsoft.AspNetCore.OpenApi"
    versions = ("10.0.0", "10.0.1")
    indirect_version = "2.3.0"
    files = {}
    for ref, version in zip((BASE, HEAD), versions):
        files[manifest, ref] = (
            '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup>'
            f'<PackageReference Include="{name}" Version="[{version}]" />'
            "</ItemGroup></Project>"
        ).encode()
        packages = {
            name: {
                "type": "Direct",
                "requested": f"[{version}]",
                "resolved": version,
                "contentHash": "fixed-test-hash",
                "dependencies": {indirect_name: indirect_version},
            },
            indirect_name: {"type": "Transitive", "resolved": indirect_version, "contentHash": "test-hash"},
        }
        files[lock, ref] = json.dumps({"version": 1, "dependencies": {"net10.0": packages}}).encode()
    graph = graph_update(name, *versions, "nuget", manifest, "https://github.com/dotnet/aspnetcore")
    return files, [metadata(name, *versions, "nuget")], graph


def change_locked_nuget_package(files, name, version):
    lock = POLICY["PATHS"]["nuget"][1]
    result = json.loads(files[lock, HEAD])
    result["dependencies"]["net10.0"][name]["resolved"] = version
    files[lock, HEAD] = json.dumps(result).encode()


class QualificationTests(unittest.TestCase):
    def qualify(self, fixture, ecosystem, live_head=HEAD, parent=BASE, registry_scripts=None):
        files, meta, graph = fixture
        manifest, lock = POLICY["PATHS"][ecosystem]
        responses = {
            f"pulls/{PR}": {
                "state": "open",
                "draft": False,
                "user": DEPENDABOT,
                "head": {"repo": {"id": REPO_ID}, "sha": live_head},
                "base": {"repo": {"id": REPO_ID}, "ref": "main"},
                "commits": 1,
                "changed_files": 2,
            },
            f"pulls/{PR}/commits": [
                {
                    "sha": HEAD,
                    "author": DEPENDABOT,
                    "commit": {"verification": {"verified": True}},
                    "parents": [{"sha": parent}],
                }
            ],
            f"pulls/{PR}/files": [
                {"filename": path, "status": "modified"} for path in (manifest, lock)
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            event, output = (Path(directory) / name for name in ("event.json", "output"))
            event.write_text(json.dumps({"number": PR, "pull_request": {
                "head": {"sha": HEAD}, "base": {"sha": BASE},
            }}))
            environment = {
                "GITHUB_EVENT_PATH": str(event),
                "GITHUB_OUTPUT": str(output),
                "DEPENDABOT_METADATA": json.dumps(meta),
                "DEPENDENCY_CHANGES": json.dumps(graph),
            }
            def registry(name, version):
                archive = name.rsplit("/", 1)[-1]
                return {"name": name, "version": version, "scripts": registry_scripts or {}, "dist": {
                    "tarball": f"https://registry.npmjs.org/{name}/-/{archive}-{version}.tgz",
                    "integrity": "sha512-" + "A" * 86 + "==",
                }}

            with patch.dict(os.environ, environment), patch.dict(
                POLICY["qualify"].__globals__,
                {"api": lambda _gh, path: responses[path], "read": lambda path, ref: files[path, ref], "registry_metadata": registry},
            ):
                POLICY["qualify"]()
            self.assertEqual(output.read_text(), "eligible=true\n")

    def test_npm_qualifies_direct_patch_and_compatible_transitive_minor(self):
        self.qualify(npm_fixture(), "npm")

    def test_pnpm_registry_hooks_and_unsigned_tarball_sources_require_review(self):
        with self.assertRaisesRegex(POLICY["ManualReview"], "install hook"):
            self.qualify(npm_fixture(), "npm", registry_scripts={"postinstall": "fixture"})
        files, meta, graph = npm_fixture()
        lock = POLICY["PATHS"]["npm"][1]
        candidate = json.loads(files[lock, HEAD])
        next(iter(candidate["packages"].values()))["resolution"]["tarball"] = "https://example.invalid/package.tgz"
        files[lock, HEAD] = json.dumps(candidate).encode()
        with self.assertRaisesRegex(POLICY["ManualReview"], "registry or resolution"):
            self.qualify((files, meta, graph), "npm")

    def test_pnpm_snapshot_change_or_scope_transition_requires_review(self):
        files, meta, graph = npm_fixture()
        lock = POLICY["PATHS"]["npm"][1]
        candidate = json.loads(files[lock, HEAD])
        direct = candidate["snapshots"]["@types/node@26.6.11"]
        direct["optionalDependencies"] = direct.pop("dependencies")
        files[lock, HEAD] = json.dumps(candidate).encode()
        with self.assertRaisesRegex(POLICY["ManualReview"], "topology changed"):
            self.qualify((files, meta, graph), "npm")
        files, meta, graph = npm_fixture()
        graph[0]["scope"] = "runtime"
        with self.assertRaises(POLICY["ManualReview"]):
            self.qualify((files, meta, graph), "npm")

    def test_nuget_qualifies_patch_with_unchanged_transitive_packages(self):
        self.qualify(nuget_fixture(), "nuget")

    def test_android_bridge_updates_require_individual_qualification(self):
        for package in ("@capacitor/core", "@capacitor/android"):
            self.assertIsNotNone(POLICY["CRITICAL"].search(package))

    def test_critical_transitive_update_needs_review_even_with_graph_coverage(self):
        files, meta, graph = nuget_fixture("Fido2.Models")
        change_locked_nuget_package(files, "Fido2.Models", "2.3.1")
        graph += graph_update(
            "Fido2.Models", "2.3.0", "2.3.1", "nuget", POLICY["PATHS"]["nuget"][1],
            "https://github.com/passwordless-lib/fido2-net-lib",
        )
        with self.assertRaisesRegex(POLICY["ManualReview"], "critical"):
            self.qualify((files, meta, graph), "nuget")

    def test_missing_transitive_graph_coverage_needs_review(self):
        for ecosystem in ("npm", "nuget"):
            with self.subTest(ecosystem=ecosystem):
                if ecosystem == "npm":
                    files, meta, graph = npm_fixture()
                    graph = graph[:2]
                else:
                    files, meta, graph = nuget_fixture()
                    change_locked_nuget_package(files, "Microsoft.OpenApi", "2.3.1")
                with self.assertRaisesRegex(POLICY["ManualReview"], "lockfile coverage"):
                    self.qualify((files, meta, graph), ecosystem)

    def test_live_head_and_signed_parent_must_match_event(self):
        with self.assertRaisesRegex(POLICY["ManualReview"], "live pull request"):
            self.qualify(npm_fixture(), "npm", live_head="d" * 40)
        with self.assertRaisesRegex(POLICY["ManualReview"], "not based on this main revision"):
            self.qualify(npm_fixture(), "npm", parent=NEXT_BASE)


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.base_revisions = [BASE, BASE]
        self.pull = {
            "number": PR,
            "headRefOid": HEAD,
            "isDraft": False,
            "isCrossRepository": False,
            "mergeStateStatus": "CLEAN",
        }
        self.run = {
            "display_title": f"Dependabot PR {PR} at {HEAD} on {BASE}",
            "id": 18,
            "run_attempt": 1,
            "conclusion": "success",
            "actor": DEPENDABOT,
            "head_repository": {"id": REPO_ID},
        }
        self.runs = [self.run]
        self.comparison = {
            "status": "ahead",
            "total_commits": 1,
            "commits": [{
                "sha": HEAD,
                "author": DEPENDABOT,
                "commit": {"verification": {"verified": True}},
            }],
            "files": [{"status": "modified", "filename": "web/pnpm-lock.yaml"}],
        }
        self.step = {"name": MARKER, "conclusion": "success"}
        self.expected_merge = [
            POLICY["APP_GH"], "pr", "merge", str(PR), "--repo", POLICY["REPO"],
            "--merge", "--match-head-commit", HEAD,
        ]
        self.enterContext(patch.dict(POLICY["merge"].__globals__, {"api": self.api}))
        self.enterContext(patch.object(subprocess, "check_output", return_value=json.dumps([self.pull])))
        self.command = self.enterContext(patch.object(subprocess, "run"))

    def invoke_merge(self):
        subprocess.check_output.return_value = json.dumps([self.pull])
        POLICY["merge"]()

    def api(self, _gh, path):
        if path == "branches/main":
            return {"commit": {"sha": self.base_revisions.pop(0)}}
        if path.startswith("actions/workflows/"):
            return {"workflow_runs": self.runs}
        if path == f"compare/{BASE}...{HEAD}":
            return self.comparison
        self.assertEqual(path, "actions/runs/18/attempts/1/jobs")
        return {"jobs": [{"conclusion": "success", "steps": [self.step]}]}

    def test_current_qualification_submits_only_the_expected_head(self):
        self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)

    def test_latest_failed_qualification_supersedes_older_success(self):
        self.runs.insert(0, self.run | {"id": 19, "conclusion": "failure"})
        self.invoke_merge()
        self.command.assert_not_called()

    def test_skipped_eligibility_marker_cannot_merge(self):
        self.step["conclusion"] = "skipped"
        self.invoke_merge()
        self.command.assert_not_called()

    def test_older_head_qualification_cannot_merge(self):
        self.pull["headRefOid"] = "d" * 40
        self.invoke_merge()
        self.command.assert_not_called()

    def test_older_base_qualification_cannot_merge(self):
        self.base_revisions[:] = [NEXT_BASE, NEXT_BASE]
        self.invoke_merge()
        self.command.assert_not_called()

    def test_main_change_after_qualification_cannot_merge(self):
        self.base_revisions[-1] = NEXT_BASE
        self.invoke_merge()
        self.command.assert_not_called()

    def test_blocked_native_rules_cannot_merge(self):
        self.pull["mergeStateStatus"] = "BLOCKED"
        self.invoke_merge()
        self.command.assert_not_called()

    def test_workflow_changes_cannot_qualify_themselves(self):
        self.comparison["files"].append({"status": "modified", "filename": ".github/workflows/product.yml"})
        self.invoke_merge()
        self.command.assert_not_called()

    def test_run_must_come_from_dependabot(self):
        self.run["actor"] = {"id": 123}
        self.invoke_merge()
        self.command.assert_not_called()

    def test_native_merge_failure_is_reported_as_a_failed_job(self):
        self.command.side_effect = subprocess.CalledProcessError(1, self.expected_merge)
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)


if __name__ == "__main__":
    unittest.main()
