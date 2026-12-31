# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the Dependabot qualification and App decisions without GitHub writes."""

from contextlib import nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError


SCRIPT = Path(__file__).resolve().parents[1] / "dependabot-automerge"
sys.path.insert(0, str(SCRIPT.parent))
POLICY = runpy.run_path(str(SCRIPT))
BASE, HEAD, NEXT_BASE = "a" * 40, "b" * 40, "c" * 40
PR = 42
REPO_ID = 1484729628
DEPENDABOT = {"id": 49699333, "login": "dependabot[bot]"}
MARKER = "Eligible dependency update"
GRADLE_SOURCE = b"""buildscript {
    dependencies {
        constraints {
            classpath('org.apache.commons:commons-lang3:3.18.0') {
            }
            classpath('org.bitbucket.b_c:jose4j:0.9.6') {
            }
            classpath('com.google.guava:guava:33.7.2-jre') {
            }
        }
    }
}
"""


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
        paths = (POLICY["GRADLE_MANIFEST"],) if ecosystem == "gradle" else POLICY["PATHS"][ecosystem]
        responses = {
            f"pulls/{PR}": {
                "state": "open",
                "draft": False,
                "user": DEPENDABOT,
                "head": {"repo": {"id": REPO_ID}, "sha": live_head},
                "base": {"repo": {"id": REPO_ID}, "ref": "main", "sha": BASE},
                "commits": 1,
                "changed_files": len(paths),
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
                {"filename": path, "status": "modified"} for path in paths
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
            expected = "qualification=gradle_candidate\n" if ecosystem == "gradle" else "eligible=true\n"
            self.assertEqual(output.read_text(), expected)

    def test_npm_qualifies_direct_patch_and_compatible_transitive_minor(self):
        self.qualify(npm_fixture(), "npm")

    def test_pnpm_only_accepts_the_reviewed_orval_yaml_patch(self):
        from secpal_pnpm import Lock, parse_yaml

        web = SCRIPT.parent.parent / "web"
        data = (web / "pnpm-lock.yaml").read_bytes()
        lock = Lock(data)
        current = parse_yaml(data)
        expected = {"orval@8.54.0>js-yaml": "4.3.3"}
        self.assertEqual(parse_yaml((web / "pnpm-workspace.yaml").read_bytes())["overrides"], expected)
        self.assertEqual(current["overrides"], expected)
        self.assertNotIn(("js-yaml", "4.3.3"), lock.reachable(("dependencies", "optionalDependencies")))
        parent = lock.root["devDependencies"]["orval"]["version"]
        self.assertEqual(lock.snapshots[f"orval@{parent}"]["dependencies"]["js-yaml"], "4.3.3")
        for overrides in ({}, {"js-yaml": "4.3.3"}, {"orval@8.54.0>js-yaml": "4.3.4"},
                          {**expected, "other": "4.3.3"}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                Lock(json.dumps({**current, "overrides": overrides}).encode())
        for package in ("js-yaml@4.3.3", "orval@8.54.0"):
            digest = current["packages"][package]["resolution"]["integrity"].encode()
            with self.subTest(package=package), self.assertRaises(ValueError):
                Lock(data.replace(digest, b"sha512-" + b"A" * 86 + b"=="))
        for changed in (data.replace(b"orval@8.54.0", b"orval@8.54.1").replace(b"8.54.1>", b"8.54.0>"),
                        data.replace(b"js-yaml: 4.3.3\n      json5", b"js-yaml: 4.3.2\n      json5"),
                        data.replace(b"js-yaml@4.3.3", b"js-yaml@4.3.2").replace(b"      js-yaml: 4.3.3", b"      js-yaml: 4.3.2")):
            self.assertNotEqual(data, changed)
            with self.assertRaises(ValueError):
                Lock(changed)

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

    def test_nuget_missing_graph_source_uses_both_exact_official_manifests(self):
        files, meta, graph = nuget_fixture()
        for row in graph:
            row["source_repository_url"] = None

        def registry(url, *, timeout):
            name, version, _ = url.split("/")[-3:]
            response = Mock()
            response.geturl.return_value = url
            response.read.return_value = f"""
                <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
                  <metadata>
                    <id>{name}</id><version>{version}</version>
                    <repository type="git" url="https://github.com/dotnet/dotnet" />
                  </metadata>
                </package>""".strip().encode()
            self.assertEqual(timeout, 15)
            return nullcontext(response)

        lookup = Mock(side_effect=registry)
        with patch.dict(POLICY["qualify"].__globals__, {"urlopen": lookup}):
            self.qualify((files, meta, graph), "nuget")
        name = "microsoft.aspnetcore.openapi"
        self.assertEqual([call.args[0] for call in lookup.call_args_list], [
            f"https://api.nuget.org/v3-flatcontainer/{name}/{version}/{name}.nuspec"
            for version in ("10.0.0", "10.0.1")
        ])

    def test_nuget_source_fallback_requires_matching_identity_and_repository(self):
        files, meta, graph = nuget_fixture()
        graph[1]["source_repository_url"] = None
        url = "https://api.nuget.org/v3-flatcontainer/microsoft.aspnetcore.openapi/10.0.1/microsoft.aspnetcore.openapi.nuspec"
        manifest = b"""<package><metadata>
          <id>Microsoft.AspNetCore.OpenApi</id><version>10.0.1</version>
          <repository type="git" url="https://github.com/dotnet/aspnetcore"/>
        </metadata></package>"""
        cases = (
            (manifest.replace(b"OpenApi", b"Other"), url, "locked coordinate"),
            (manifest.replace(b"10.0.1", b"10.0.2"), url, "locked coordinate"),
            (manifest.replace(b'type="git"', b'type="svn"'), url, "Git source repository"),
            (manifest.replace(b"github.com", b"example.invalid"), url, "supported source"),
            (manifest.replace(b"/aspnetcore", b"/other"), url, "package source changed"),
            (manifest, url + "/redirect", "manifest redirect"),
            (b"<package>", url, "manifest unavailable"),
        )
        for content, final_url, error in cases:
            with self.subTest(error=error):
                response = Mock()
                response.geturl.return_value = final_url
                response.read.return_value = content
                with patch.dict(POLICY["qualify"].__globals__, {"urlopen": Mock(return_value=nullcontext(response))}):
                    with self.assertRaisesRegex(POLICY["ManualReview"], error):
                        self.qualify((files, meta, graph), "nuget")

        with patch.dict(POLICY["qualify"].__globals__, {"urlopen": Mock(side_effect=URLError("unavailable"))}):
            with self.assertRaisesRegex(POLICY["ManualReview"], "manifest unavailable"):
                self.qualify((files, meta, graph), "nuget")

    def test_nuget_source_fallback_cannot_supply_scope_license_or_vulnerability_evidence(self):
        for field, value, error in (
            ("scope", "development", "scope changed"),
            ("license", None, "unresolved finding"),
            ("vulnerabilities", None, "unresolved finding"),
            ("vulnerabilities", [{"severity": "high"}], "unresolved finding"),
        ):
            with self.subTest(field=field, value=value):
                files, meta, graph = nuget_fixture()
                graph[1].update({"source_repository_url": None, field: value})
                lookup = Mock()
                with patch.dict(POLICY["qualify"].__globals__, {"urlopen": lookup}):
                    with self.assertRaisesRegex(POLICY["ManualReview"], error):
                        self.qualify((files, meta, graph), "nuget")
                lookup.assert_not_called()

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

    def test_signed_gradle_pin_is_a_candidate_and_other_ecosystems_need_review(self):
        path = POLICY["GRADLE_MANIFEST"]
        meta = metadata("org.bitbucket.b_c:jose4j", "0.9.6", "0.9.7", "gradle") | {
            "directory": "/work/android", "packageEcosystem": "gradle",
        }
        files = {(path, BASE): GRADLE_SOURCE, (path, HEAD): GRADLE_SOURCE.replace(b"jose4j:0.9.6", b"jose4j:0.9.7")}
        self.qualify((files, [meta], []), "gradle")
        with self.assertRaisesRegex(POLICY["ManualReview"], "ecosystem"):
            self.qualify((files, [meta | {"packageEcosystem": "docker"}], []), "gradle")
        with self.assertRaisesRegex(POLICY["ManualReview"], "version-only"):
            self.qualify((files | {(path, HEAD): files[path, HEAD] + b"\nrepositories{}\n"}, [meta], []), "gradle")


class GradleEvidenceTests(unittest.TestCase):
    def test_gradle_graph_proves_guava_and_annotation_delta_only(self):
        name, annotations = "com.google.guava:guava", POLICY["GUAVA_ANNOTATIONS"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base, head, candidate = (root / part for part in ("base", "head", "candidate"))
            manifest = Path(POLICY["GRADLE_MANIFEST"])
            (base / manifest.parent).mkdir(parents=True)
            (base / manifest).write_bytes(GRADLE_SOURCE)
            (head / manifest.parent).mkdir(parents=True)
            (head / manifest).write_bytes(GRADLE_SOURCE.replace(b"guava:33.7.2-jre", b"guava:33.8.0-jre"))
            for path, version, annotation_version in ((base / "inventory", "33.7.2-jre", "2.50.0"),
                                                      (candidate, "33.8.0-jre", "2.52.0")):
                path.mkdir()
                (path / "app.gradle.lockfile").write_text("appauth:example:1=releaseRuntimeClasspath\n")
                (path / "app-build.gradle.lockfile").write_text(f"{name}:{version}=root\n{annotations}:{annotation_version}=root\n")
                (path / "app-coverage.json").write_text(json.dumps({"graphs": {"app-build": {
                    "dependency_edges": {"root": [[f"{name}:{version}", f"{annotations}:{annotation_version}"]]},
                }}}))

            def recorded(file):
                return {"file": file, "sha256": hashlib.sha256((candidate / file).read_bytes()).hexdigest()}

            graphs = {graph: dict(inventory=recorded(f"{graph}.gradle.lockfile"), manifest=recorded("app-coverage.json"))
                      for graph in ("app", "app-build")}
            assessment = {"findings": [], "targets": {"gradle": {"gradle_graphs": graphs}}}
            with patch.dict(POLICY["check_gradle_evidence"].__globals__, {"maven_license": lambda *_: None}):
                POLICY["check_gradle_evidence"](base, head, candidate, assessment)
                for graph in graphs:
                    for key in ("inventory", "manifest"):
                        for field in ("file", "sha256"):
                            with self.subTest(graph=graph, key=key, field=field), patch.dict(
                                    graphs[graph][key], {field: "0" * 64}):
                                with self.assertRaisesRegex(POLICY["ManualReview"], "differs from the assessed"):
                                    POLICY["check_gradle_evidence"](base, head, candidate, assessment)
                assessment["findings"].append({"input": "gradle", "package": annotations, "installed": "2.52.0"})
                with self.assertRaisesRegex(POLICY["ManualReview"], "Trivy reported"):
                    POLICY["check_gradle_evidence"](base, head, candidate, assessment)
                (candidate / "app.gradle.lockfile").write_text("changed:runtime:2=releaseRuntimeClasspath\n")
                with self.assertRaisesRegex(POLICY["ManualReview"], "app dependency configurations changed"):
                    POLICY["check_gradle_evidence"](base, head, candidate, assessment)

    def test_native_ci_evidence_matches_pr_base_head_and_latest_attempt(self):
        on_main = {"sha": BASE, "ref": "main", "repo": {"id": REPO_ID}}
        pr = {"number": PR, "head": {"sha": HEAD, "repo": {"id": REPO_ID}}, "base": on_main}
        workflow = "vulnerabilities.yml"
        run = {"workflow_id": 446668169, "created_at": "2026-12-16T10:00:00Z", "run_started_at": "2026-12-16T10:15:00Z",
               "id": 71, "run_attempt": 2, "head_sha": HEAD, "actor": DEPENDABOT, "event": "pull_request",
               "path": f".github/workflows/{workflow}", "head_repository": {"id": REPO_ID},
               "repository": {"id": REPO_ID}, "pull_requests": [pr], "status": "completed", "conclusion": "success"}
        marker = "Android buildscript classpath qualified"
        job = {"started_at": run["run_started_at"], "status": "completed", "run_id": 71, "run_attempt": 2, "head_sha": HEAD, "name": "assess", "conclusion": "success", "steps": [{"name": marker, "status": "completed", "conclusion": "success"}]}
        endpoint = f"actions/workflows/{workflow}/runs?event=pull_request&head_sha={HEAD}&per_page=100"
        responses = {endpoint: {"total_count": 1, "workflow_runs": [run]}, "actions/runs/71/attempts/2/jobs?per_page=100": {"total_count": 1, "jobs": [job]}}
        check = POLICY["exact_workflow_jobs"]
        with patch.dict(check.__globals__, {"api": lambda _gh, path: responses[path]}):
            self.assertEqual(check(workflow, PR, BASE, HEAD, {"assess": {marker}}), "qualified")
            self.assertEqual(check(workflow, PR, NEXT_BASE, HEAD, {"assess": {marker}}), "waiting for current CI")
            job["steps"][0]["conclusion"] = "skipped"
            self.assertIn("individual qualification", check(workflow, PR, BASE, HEAD, {"assess": {marker}}))
            job["steps"][0]["conclusion"] = "success"
            page = responses["actions/runs/71/attempts/2/jobs?per_page=100"]
            for count in (None, True, 0, 2):
                page["total_count"] = count
                self.assertNotEqual(check(workflow, PR, BASE, HEAD, {"assess": {marker}}), "qualified")
            page["total_count"] = 1
            responses[endpoint]["total_count"] = 2
            self.assertNotEqual(check(workflow, PR, BASE, HEAD, {"assess": {marker}}), "qualified")
            responses[endpoint]["workflow_runs"].insert(0, run | {"id": 72, "conclusion": "failure",
                "created_at": "2026-12-16T10:16:00Z", "run_started_at": "2026-12-16T10:16:00Z"})
            self.assertEqual(check(workflow, PR, BASE, HEAD, {"assess": {marker}}), "CI failure")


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
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = {
            "workflow_id": 442355314, "created_at": "2026-12-16T10:00:00Z", "run_started_at": "2026-12-16T10:00:00Z",
            "display_title": f"Dependabot PR {PR} at {HEAD} on {BASE}",
            "event": "pull_request", "status": "completed", "head_sha": HEAD,
            "repository": {"id": REPO_ID}, "path": ".github/workflows/dependabot-qualification.yml",
            "pull_requests": [{"number": PR, "head": {"sha": HEAD, "repo": {"id": REPO_ID}},
                               "base": {"sha": BASE, "ref": "main", "repo": {"id": REPO_ID}}}],
            "id": 18,
            "run_attempt": 1,
            "conclusion": "success",
            "actor": DEPENDABOT,
            "head_repository": {"id": REPO_ID},
        }
        self.runs = [self.run]
        self.workflow_runs = {}
        self.workflow_jobs = {}
        self.has_queue = False
        self.comparison = {
            "status": "ahead",
            "total_commits": 1,
            "commits": [{
                "sha": HEAD, "parents": [{"sha": BASE}],
                "author": DEPENDABOT,
                "commit": {"verification": {"verified": True}},
            }],
            "files": [{"status": "modified", "filename": "web/pnpm-lock.yaml"}],
        }
        self.step = {"status": "completed", "name": MARKER, "conclusion": "success"}
        self.set_workflow_evidence()
        self.expected_merge = [
            POLICY["APP_GH"], "pr", "merge", str(PR), "--repo", POLICY["REPO"],
            "--merge", "--match-head-commit", HEAD,
        ]
        self.enterContext(patch.dict(POLICY["merge"].__globals__, {
            "STATE": self.state, "api": self.api, "main_has_merge_queue": lambda: self.has_queue,
        }))
        self.enterContext(patch.object(subprocess, "check_output", return_value=json.dumps([self.pull])))
        self.command = self.enterContext(patch.object(subprocess, "run"))

    def invoke_merge(self):
        subprocess.check_output.return_value = json.dumps([self.pull])
        POLICY["merge"]()

    def api(self, _gh, path):
        path = path.removesuffix("?per_page=100")
        if path == "branches/main":
            return {"commit": {"sha": self.base_revisions.pop(0)}}
        if path.startswith("actions/workflows/"):
            workflow = path.split("/")[2]
            runs = self.runs if workflow == POLICY["WORKFLOW"] else self.workflow_runs[workflow]
            return {"total_count": len(runs), "workflow_runs": runs}
        if path.startswith("compare/"):
            return self.comparison
        if path in self.workflow_jobs:
            return {"total_count": len(self.workflow_jobs[path]), "jobs": self.workflow_jobs[path]}
        self.assertEqual(path, "actions/runs/18/attempts/1/jobs")
        return {"total_count": 1, "jobs": [{"started_at": self.run["run_started_at"], "status": "completed", "name": "Qualify dependency update", "run_id": 18, "run_attempt": 1, "head_sha": HEAD,
                          "conclusion": "success", "steps": [self.step, {"status": "completed", "name": "Qualify the exact signed change",
                                                                      "conclusion": "success"}]}]}

    def paired(self):
        self.runs = []
        for i, action in enumerate(("edited", "synchronize")):
            run = self.run | {"id": 20 + i, "check_suite_id": 301 + i, "triggering_actor": DEPENDABOT}
            self.runs.append(run)
            steps = [self.step | {"name": name} for name in (
                f"Fetch verified Dependabot metadata ({action})",
                "Review dependency advisories and licenses", "Install system YAML reader for the pnpm lockfile",
                "Qualify the exact signed change", MARKER)]
            steps.extend(self.step | {"name": name, "conclusion": "skipped"} for name in (
                "Android buildscript candidate identified", "Individual qualification required"))
            self.workflow_jobs[f"actions/runs/{run['id']}/attempts/1/jobs"] = [{
                "id": 800 + i, "started_at": run["run_started_at"], "status": "completed",
                "name": "Qualify dependency update", "run_id": run["id"], "run_attempt": 1,
                "head_sha": HEAD, "conclusion": "success", "steps": steps,
            }]

    def test_paired_evidence_matches_the_live_qualification_workflow(self):
        import yaml

        path = SCRIPT.parent.parent / ".github/workflows" / POLICY["WORKFLOW"]
        workflow = yaml.safe_load(path.read_text())
        # YAML 1.1 readers can resolve the unquoted key 'on' as True.
        trigger = workflow.get("on", workflow.get(True))["pull_request"]
        self.assertIn("main", trigger["branches"])
        job = workflow["jobs"]["qualify"]
        steps = job["steps"]
        metadata, = [step for step in steps if step.get("id") == "metadata"]
        self.assertTrue(metadata["uses"].startswith("dependabot/fetch-metadata@"))
        self.assertIn("${{ github.event.action }}", metadata["name"])
        self.paired()
        for action, run in zip(("edited", "synchronize"), self.runs, strict=True):
            with self.subTest(action=action):
                self.assertIn(action, trigger["types"])
                fixture, = self.workflow_jobs[f"actions/runs/{run['id']}/attempts/1/jobs"]
                self.assertEqual(job["name"], fixture["name"])
                self.assertEqual(
                    [step["name"].replace("${{ github.event.action }}", action) for step in steps],
                    [step["name"] for step in fixture["steps"]],
                )
        for name, condition in (
            (MARKER, "steps.policy.outputs.eligible == 'true'"),
            ("Android buildscript candidate identified", "steps.policy.outputs.qualification == 'gradle_candidate'"),
            ("Individual qualification required", "steps.policy.outputs.qualification == 'manual_review'"),
        ):
            marker, = [step for step in steps if step["name"] == name]
            self.assertEqual(marker["if"], condition)

    def test_paired_qualification_requires_both_events_in_either_order(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.paired()
                if reverse:
                    self.runs.reverse()
                self.base_revisions = [BASE, BASE, BASE]
                self.invoke_merge()
                self.command.assert_called_once_with(self.expected_merge, check=True)
                self.invoke_merge()
                self.command.assert_called_once()
                self.command.reset_mock()
                (self.state / f"merge-{BASE}-{HEAD}").unlink()

    def test_paired_qualification_cannot_borrow_evidence(self):
        for index in (0, 1):
            for fault in ("legacy", "same-action", "extra-action", "unknown", "job-id", "suite", "run",
                          "workflow", "base", "actor", "trigger", "pr", "failed", "pending", "retry", "third",
                          "attempt", "stale", "partial", "wrong-job", "conflict", "manual", "ambiguous",
                          "missing", "later-retry", "duplicate", "android", "assessment", "product",
                          "missing-date", "mixed-action", "partial-jobs", "wrong-parent", "wrong-pr", "yaml",
                          "job-attempt-type", "job-run-type"):
                with self.subTest(index=index, fault=fault):
                    self.base_revisions = [BASE, BASE]
                    self.set_workflow_evidence()
                    self.paired()
                    run, other = self.runs[index], self.runs[1-index]
                    jobs = self.workflow_jobs[f"actions/runs/{run['id']}/attempts/1/jobs"]
                    job, = jobs
                    steps = job["steps"]
                    if fault == "legacy":
                        steps[0]["name"] = "Fetch verified Dependabot metadata"
                    elif fault == "same-action":
                        sibling, = self.workflow_jobs[f"actions/runs/{other['id']}/attempts/1/jobs"]
                        steps[0]["name"] = sibling["steps"][0]["name"]
                    elif fault == "extra-action":
                        steps.append(steps[0])
                    elif fault == "unknown":
                        steps[0]["name"] = "Fetch verified Dependabot metadata (reopened)"
                    elif fault == "job-id":
                        job["id"] = 801 - index
                    elif fault == "suite":
                        run["check_suite_id"] = other["check_suite_id"]
                    elif fault == "run":
                        run["id"] = other["id"]
                    elif fault == "workflow":
                        run["workflow_id"] = 442071482
                    elif fault == "base":
                        run["display_title"] = run["display_title"].replace(BASE, NEXT_BASE)
                    elif fault in ("actor", "trigger"):
                        run["actor" if fault == "actor" else "triggering_actor"] = {"id": 1}
                    elif fault == "pr":
                        run["pull_requests"] = []
                    elif fault == "failed":
                        run["conclusion"] = "failure"
                    elif fault == "pending":
                        run["status"] = "in_progress"
                    elif fault == "retry":
                        run["run_attempt"] = 2
                    elif fault == "third":
                        self.runs.append(run | {"id": 22})
                    elif fault == "attempt":
                        job["run_attempt"] = 2
                    elif fault == "stale":
                        job["head_sha"] = NEXT_BASE
                    elif fault == "partial":
                        job["started_at"] = "2026-12-16T09:00:00Z"
                    elif fault == "wrong-job":
                        job["run_id"] = other["id"]
                    elif fault == "job-attempt-type":
                        job["run_attempt"] = True
                    elif fault == "job-run-type":
                        job["run_id"] = float(run["id"])
                    elif fault == "conflict":
                        gradle, = [s for s in steps if s["name"] == "Android buildscript candidate identified"]
                        gradle["conclusion"] = "success"
                    elif fault == "manual":
                        manual, = [s for s in steps if s["name"] == "Individual qualification required"]
                        steps[4]["conclusion"], manual["conclusion"] = "skipped", "success"
                    elif fault == "ambiguous":
                        steps.append(steps[4])
                    elif fault == "missing":
                        del steps[1]
                    elif fault == "later-retry":
                        run["run_started_at"] = "2026-12-16T10:01:00Z"
                    elif fault == "duplicate":
                        jobs.append(job)
                    elif fault == "missing-date":
                        run["created_at"] = other["created_at"] = None
                    elif fault == "mixed-action":
                        steps.append(self.step | {"name": "Fetch verified Dependabot metadata"})
                    elif fault == "partial-jobs":
                        jobs.clear()
                    elif fault in ("wrong-parent", "wrong-pr"):
                        pr, = run["pull_requests"]
                        change = {"number": PR + 1} if fault == "wrong-pr" else {"base": pr["base"] | {"sha": NEXT_BASE}}
                        run["pull_requests"] = [pr | change]
                    elif fault == "yaml":
                        steps[2]["conclusion"] = "skipped"
                    else:
                        workflow = {"product": "product.yml", "android": "android-work.yml",
                                    "assessment": "vulnerabilities.yml"}[fault]
                        self.workflow_runs[workflow][0]["conclusion"] = "failure"
                    self.invoke_merge()
                    self.command.assert_not_called()
                    self.assertEqual(list(self.state.iterdir()), [])

    def test_paired_history_can_change_order_but_not_evidence_between_reads(self):
        for fault in ("replacement", "retry", "failure", "repeat", "count-type", "attempt-type",
                      "order-only", "reverse-order-only"):
            with self.subTest(fault=fault):
                self.paired()
                if fault == "reverse-order-only":
                    self.runs.reverse()
                self.base_revisions = [BASE, BASE]
                reads = 0

                def reordered(gh, path):
                    nonlocal reads
                    data = self.api(gh, path)
                    if path.startswith(f"actions/workflows/{POLICY['WORKFLOW']}/"):
                        reads += 1
                        if reads == 2:
                            first, second = reversed(data["workflow_runs"])
                            if fault == "replacement":
                                first = first | {"id": 29}
                            elif fault == "retry":
                                first = first | {"run_attempt": 2}
                            elif fault == "failure":
                                first = first | {"conclusion": "failure"}
                            elif fault == "repeat":
                                first = second
                            elif fault == "count-type":
                                data["total_count"] = 2.0
                            elif fault == "attempt-type":
                                first = first | {"run_attempt": True}
                            return data | {"workflow_runs": [first, second]}
                    return data

                with patch.dict(POLICY["merge"].__globals__, {"api": reordered}):
                    self.invoke_merge()
                self.assertEqual(reads, 2)
                if fault in ("order-only", "reverse-order-only"):
                    self.command.assert_called_once_with(self.expected_merge, check=True)
                    self.command.reset_mock()
                    (self.state / f"merge-{BASE}-{HEAD}").unlink()
                else:
                    self.command.assert_not_called()
                    self.assertEqual(list(self.state.iterdir()), [])

    def test_paired_qualification_rechecks_history_and_rejects_non_npm(self):
        self.paired()
        workflow = POLICY["WORKFLOW"]
        check = POLICY["exact_workflow_jobs"]
        required = {"Qualify dependency update": {"Qualify the exact signed change", MARKER}}
        self.assertNotEqual(check(workflow, PR, BASE, HEAD, required), "qualified")
        reads = 0

        def changed(gh, path):
            nonlocal reads
            data = self.api(gh, path)
            if path.startswith(f"actions/workflows/{workflow}/"):
                reads += 1
                if reads == 2:
                    return data | {"total_count": 3}
            return data

        with patch.dict(check.__globals__, {"api": changed}):
            self.invoke_merge()
        self.assertEqual(reads, 2)
        self.command.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])

    def test_npm_rechecks_complete_history_after_ordinary_job_success(self):
        for change in ("manual-second", "eligible-second", "replacement", "type", "older", "unchanged"):
            with self.subTest(change=change):
                self.command.reset_mock()
                (self.state / f"merge-{BASE}-{HEAD}").unlink(missing_ok=True)
                self.paired()
                first, second = self.runs
                self.runs = [first]
                if change == "manual-second":
                    steps = self.workflow_jobs["actions/runs/21/attempts/1/jobs"][0]["steps"]
                    for step in steps:
                        if step["name"] == MARKER:
                            step["conclusion"] = "skipped"
                        elif step["name"] == "Individual qualification required":
                            step["conclusion"] = "success"
                if change == "older":
                    self.runs.append(second | {"created_at": "2026-12-16T09:00:00Z",
                                               "run_started_at": "2026-12-16T09:00:00Z"})
                self.base_revisions = [BASE, BASE]
                calls = []

                def during_jobs(gh, path):
                    if path.startswith(f"actions/workflows/{POLICY['WORKFLOW']}/"):
                        calls.append("list")
                    if path.startswith("actions/runs/20/attempts/1/jobs"):
                        calls.append("jobs")
                        if change in ("manual-second", "eligible-second"):
                            self.runs = [first, second]
                        elif change == "replacement":
                            self.runs = [first | {"id": 29}]
                        elif change == "type":
                            self.runs = [first | {"run_attempt": True}]
                        elif change == "older":
                            self.runs = [first, self.runs[1] | {"conclusion": "failure"}]
                    return self.api(gh, path)

                with patch.dict(POLICY["merge"].__globals__, {"api": during_jobs}):
                    self.invoke_merge()
                if change == "unchanged":
                    self.command.assert_called_once_with(self.expected_merge, check=True)
                else:
                    self.command.assert_not_called()
                    self.assertEqual(list(self.state.iterdir()), [])
                self.assertEqual(calls, ["list", "jobs", "list"])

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

        self.base_revisions = [BASE, BASE]
        self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)

    def test_only_submission_consumes_a_pair_even_after_timeout(self):
        self.pull["mergeStateStatus"] = "BLOCKED"
        self.invoke_merge()
        self.assertEqual(list(self.state.iterdir()), [])
        self.pull["mergeStateStatus"] = "CLEAN"
        self.base_revisions = [BASE, BASE, BASE]
        (self.state / f"merge-{NEXT_BASE}-{HEAD}").touch()
        (self.state / f"merge-{BASE}-{NEXT_BASE}").touch()
        self.command.side_effect = subprocess.TimeoutExpired(self.expected_merge, 90)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.invoke_merge()
        self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)

    def test_workflow_identity_retry_and_duplicate_steps_stop_submission(self):
        for fault in ("workflow", "retry", "skipped", "success", "failure"):
            with self.subTest(fault=fault):
                self.set_workflow_evidence()
                self.base_revisions = [BASE, BASE]
                runs = self.workflow_runs["product.yml"]
                if fault == "workflow":
                    runs[0]["workflow_id"] = 446668169
                elif fault == "retry":
                    runs.append(runs[0] | {"id": 69, "created_at": "2026-12-16T09:00:00Z",
                                           "run_started_at": "2026-12-16T10:01:00Z", "conclusion": "failure"})
                else:
                    steps = self.workflow_jobs["actions/runs/70/attempts/2/jobs"][0]["steps"]
                    steps.append(steps[0] | {"conclusion": fault})
                self.invoke_merge()
                self.command.assert_not_called()

    def test_unrelated_parent_mixed_diff_and_stale_product_checks_cannot_merge(self):
        for fault in ("parent", "mixed", "product", "old-attempt", "duplicate", "replacement", "signature"):
            with self.subTest(fault=fault):
                self.setUp()
                jobs = self.workflow_jobs["actions/runs/70/attempts/2/jobs"]
                if fault == "parent":
                    self.comparison["commits"][0]["parents"] = [{"sha": NEXT_BASE}]
                elif fault == "mixed":
                    self.comparison["files"].append({"filename": POLICY["PATHS"]["nuget"][1], "status": "modified"})
                elif fault == "product":
                    jobs[0]["steps"][1]["conclusion"] = "skipped"
                elif fault == "old-attempt":
                    jobs[0]["run_attempt"] = 1
                elif fault == "duplicate":
                    jobs.append(jobs[0])
                elif fault == "replacement":
                    self.runs.insert(0, self.run | {"status": "in_progress", "display_title": "different base"})
                else:
                    self.comparison["commits"][0]["commit"]["verification"]["verified"] = False
                self.invoke_merge()
                self.command.assert_not_called()

    def test_existing_service_cannot_enqueue_a_future_merge(self):
        self.has_queue = True
        with self.assertRaisesRegex(RuntimeError, "merge queue"):
            self.invoke_merge()
        self.command.assert_not_called()

    def test_gradle_current_and_complete_checks_are_required(self):
        self.step["name"] = "Android buildscript candidate identified"
        self.comparison["files"] = [{"status": "modified", "filename": POLICY["GRADLE_MANIFEST"]}]
        import yaml

        workflow = yaml.safe_load((SCRIPT.parent.parent / ".github/workflows/vulnerabilities.yml").read_text())
        declared = [step.get("name") for step in workflow["jobs"]["assess"]["steps"]]
        names = ("Resolve Android and verifier dependencies without building", "Scan resolved Gradle graphs",
                 "Verify the Android and verifier dependency snapshots", "Record complete assessment",
                 "Compare the Android buildscript classpath with the exact base", "Android buildscript classpath qualified")
        for name in names:
            self.assertEqual(declared.count(name), 1)
        job, = self.workflow_jobs["actions/runs/72/attempts/2/jobs"]
        steps = [dict(name=name, status="completed", conclusion="success") for name in names]
        job["steps"] = [steps[-1]]
        self.invoke_merge()
        self.command.assert_not_called()
        for index, name in enumerate(names):
            with self.subTest(skipped=name):
                self.base_revisions = [BASE, BASE]
                job["steps"] = steps.copy()
                job["steps"][index] = steps[index] | {"conclusion": "skipped"}
                self.invoke_merge()
                self.command.assert_not_called()
        job["steps"] = steps
        self.base_revisions = [BASE, BASE]
        self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)

    def set_nuget_workflow_evidence(self):
        self.comparison["files"] = [{"status": "modified", "filename": file} for file in POLICY["PATHS"]["nuget"]]
        self.set_workflow_evidence()

    def set_workflow_evidence(self):
        pr = {"number": PR, "head": {"sha": HEAD, "repo": {"id": REPO_ID}},
              "base": {"sha": BASE, "ref": "main", "repo": {"id": REPO_ID}}}
        for workflow, run_id, job, steps in (
            ("product.yml", 70, "Product verification", ["Test with PostgreSQL and Chromium", "Build and inspect reference image"]),
            ("android-work.yml", 71, "work-server", ["Build qualification server and web assets"]),
            ("vulnerabilities.yml", 72, "assess", ["Scan pnpm, NuGet and hashed Python source dependency graphs",
                                                    "Record complete assessment"]),
        ):
            self.workflow_runs[workflow] = [self.run | {
                "workflow_id": POLICY["WORKFLOW_IDS"][workflow], "id": run_id, "run_attempt": 2, "head_sha": HEAD, "event": "pull_request", "status": "completed",
                "repository": {"id": REPO_ID}, "path": f".github/workflows/{workflow}", "pull_requests": [pr],
            }]
            self.workflow_jobs[f"actions/runs/{run_id}/attempts/2/jobs"] = [
                {"status": "completed", "started_at": self.run["run_started_at"], "name": job,
                 "run_id": run_id, "run_attempt": 2, "head_sha": HEAD, "conclusion": "success",
                 "steps": [{"status": "completed", "name": step, "conclusion": "success"} for step in steps]},
            ]
        if self.comparison["files"][0]["filename"] == "web/pnpm-lock.yaml":
            jobs = self.workflow_jobs["actions/runs/71/attempts/2/jobs"]
            for name, step in (("work-android", "Build instrumentation and verify the merged release App Link"),
                               ("work-attestation-verifier", "Build upstream-backed verifier")):
                jobs.append(jobs[0] | dict(name=name, steps=[dict(name=step, status="completed", conclusion="success")]))

    def test_npm_partial_work_retry_cannot_reuse_previous_attempt_jobs(self):
        jobs = self.workflow_jobs["actions/runs/71/attempts/2/jobs"]
        for job in jobs:
            if job["name"] != "work-android":
                job["started_at"] = "2026-12-16T09:55:00Z"
        self.invoke_merge()
        self.command.assert_not_called()
        self.base_revisions = [BASE, BASE]
        jobs[:] = [job for job in jobs if job["name"] == "work-android"]
        self.invoke_merge()
        self.command.assert_not_called()

    def test_nuget_requires_current_work_server_and_assessment(self):
        for case, reason in (
            ("missing", "waiting for current CI"),
            ("stale-head", "waiting for current CI"),
            ("stale-base", "waiting for current CI"),
            ("wrong-workflow", "waiting for current CI"),
            ("skipped-job", "work-server job skipped"),
            ("failed-job", "work-server job failure"),
            ("skipped-restore", "work-server missing successful steps: Build qualification server and web assets"),
            ("failed-assessment", "vulnerabilities.yml (assess): CI failure"),
            ("skipped-source-scan", "assess missing successful steps: Scan pnpm, NuGet and hashed Python source dependency graphs"),
        ):
            with self.subTest(case=case):
                self.base_revisions = [BASE, BASE]
                self.set_nuget_workflow_evidence()
                [work_run] = self.workflow_runs["android-work.yml"]
                [work_job] = self.workflow_jobs["actions/runs/71/attempts/2/jobs"]
                if case == "missing":
                    self.workflow_runs["android-work.yml"] = []
                elif case == "stale-head":
                    work_run["head_sha"] = NEXT_BASE
                elif case == "stale-base":
                    work_run["pull_requests"] = [work_run["pull_requests"][0] | {"base": {"sha": NEXT_BASE}}]
                elif case == "wrong-workflow":
                    work_run["path"] = ".github/workflows/other.yml"
                elif case == "skipped-job":
                    work_job["conclusion"] = "skipped"
                elif case == "failed-job":
                    work_run["conclusion"] = work_job["conclusion"] = "failure"
                elif case == "skipped-restore":
                    work_job["steps"][0]["conclusion"] = "skipped"
                elif case == "failed-assessment":
                    self.workflow_runs["vulnerabilities.yml"][0]["conclusion"] = "failure"
                else:
                    self.workflow_jobs["actions/runs/72/attempts/2/jobs"][0]["steps"][0]["conclusion"] = "skipped"
                with patch.object(sys, "stdout", new_callable=io.StringIO) as stdout:
                    self.invoke_merge()
                self.assertIn(reason, stdout.getvalue())
                self.command.assert_not_called()

    def test_nuget_can_submit_after_required_jobs_pass_even_if_unrelated_android_job_fails(self):
        self.set_nuget_workflow_evidence()
        self.workflow_runs["android-work.yml"][0]["conclusion"] = "failure"
        self.workflow_jobs["actions/runs/71/attempts/2/jobs"].append({
            "status": "completed", "name": "work-attestation-verifier", "run_id": 71, "run_attempt": 2, "head_sha": HEAD, "conclusion": "failure", "steps": [],
        })
        self.invoke_merge()
        self.command.assert_called_once_with(self.expected_merge, check=True)

    def test_nuget_cannot_add_qualification_lockfile_to_automatic_scope(self):
        self.set_nuget_workflow_evidence()
        self.comparison["files"].append({"status": "modified", "filename": "src/SecPal/packages.work-qualification.lock.json"})
        self.invoke_merge()
        self.command.assert_not_called()

    def test_required_nuget_evidence_matches_the_live_workflow_definitions(self):
        import yaml

        workflows = SCRIPT.parent.parent / ".github/workflows"
        android = yaml.safe_load((workflows / "android-work.yml").read_text())
        [step] = [step for step in android["jobs"]["work-server"]["steps"] if step.get("name") == "Build qualification server and web assets"]
        self.assertIn("dotnet restore src/SecPal --locked-mode -p:SecPalAndroidWork=Qualification", step["run"])
        assess = yaml.safe_load((workflows / "vulnerabilities.yml").read_text())
        steps = {step.get("name"): step for step in assess["jobs"]["assess"]["steps"]}
        self.assertIn('source "$PWD"', steps["Scan pnpm, NuGet and hashed Python source dependency graphs"]["run"])
        complete = steps["Record complete assessment"]["run"]
        self.assertIn('revision="$(git rev-parse HEAD)"', complete)
        self.assertIn('[[ "$GITHUB_EVENT_NAME" == workflow_dispatch || "$revision" == "$GITHUB_SHA" ]]', complete)
        self.assertIn('complete "$revision"', complete)


if __name__ == "__main__":
    unittest.main()
