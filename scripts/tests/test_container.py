# SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import gzip
import io
import json
import os
import runpy
import shlex
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
BUILD = runpy.run_path(str(ROOT / "scripts/effective_build.py"))


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.dockerfile = (ROOT / "Dockerfile").read_text()
        self.bake = (ROOT / "docker-bake.hcl").read_text()
        self.previous_bake = self.bake.split('\ntarget "ocr-builder"')[0]
        self.sdk = (ROOT / "global.json").read_text()

    def test_web_builder_matches_exact_node_pins(self):
        web = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)[0]
        node = (ROOT / ".node-version").read_text().strip()
        self.assertEqual(json.loads((ROOT / "web/package.json").read_text())["engines"]["node"], node)
        self.assertEqual(web.partition("@")[0], f"docker.io/library/node:{node}-alpine3.25")

    def test_ocr_is_an_explicit_product_only_leaf(self):
        self.assertIn("FROM product AS runtime-ocr", self.dockerfile)
        self.assertTrue(self.dockerfile.rstrip().endswith("FROM product AS runtime"))
        self.assertNotIn("ocr", self.bake.split('group "default" {')[1].split("}")[0])
        for old, new in (("FROM product AS runtime-ocr", "FROM document-tools AS runtime-ocr"),
                         ("FROM product AS runtime\n", "FROM runtime-ocr AS runtime\n"),
                         ("FROM guard-validator AS ocr-builder", "FROM backend AS ocr-builder"),
                         ("--network=none bash /ocr/scripts/build-document-ocr", "bash /ocr/scripts/build-document-ocr"),
                         ("--from=ocr-builder /stage/app/", "--from=ocr-builder /stage/"),
                         ("tesseract-lang/", "other/"), ("DanBloomberg/", "other/")):
            with self.subTest(old=old):
                self.assertIn(old, self.dockerfile)
                with self.assertRaises(ValueError):
                    BUILD["recipe"](self.dockerfile.replace(old, new), self.bake, self.sdk)

    def test_saved_ocr_qualification_requires_user_browser_after_both_probes(self):
        workflow = (ROOT / ".github/workflows/product.yml").read_text()
        self.assertIn("          bash tests/DocumentOutput/qualify-image\n", workflow)
        commands = (ROOT / "tests/DocumentOutput/qualify-image").read_text().splitlines()
        browser = commands.index('scripts/integration-test --document-browser "$id"')
        for command in (
            'docker load -i "$out/image.tar"',
            'python3 -B tests/DocumentOutput/saved_image.py "${reference%/*}/image.tar" "$out/image.tar"',
            'jq -e --arg id "$id" \'.runtime.image.id == $id\' "$out/effective-build.json"',
            '/usr/bin/python3 -s -P tests/DocumentOutput/check.py --image "$(jq -er .runtime.image.id "$reference")" --without-ocr',
            '/usr/bin/python3 -s -P tests/DocumentOutput/check.py --image "$id"',
        ):
            self.assertLess(commands.index(command), browser)
        integration = (ROOT / "scripts/integration-test").read_text()
        self.assertIn('for source in text image camera review; do', integration)
        self.assertIn('document_test browser "$source"', integration)
        self.assertNotRegex(integration, r"(?m)^\s*dotnet publish ")
        self.assertNotIn("SecPalSyntheticDocuments", (ROOT / "src/SecPal/SecPal.csproj").read_text())

    def test_document_browser_launches_the_saved_image(self):
        # Exercise the real loop, both launchers and the shared container helper.
        # Stop at the first successful inspect, before HTTP or a browser can run.
        image = "sha256:" + "a" * 64
        container = "1" * 64
        harness = r"""
            engine() {
              case $1 in
                run)
                  printf '%q ' "$@" >> "$log"
                  echo >> "$log"
                  if [[ -n ${SECPAL_TEST_FIXTURE:-} ]]; then
                    local role=migration
                    if [[ $2 == -d ]]; then role=runtime; fi
                    grep -Fq ";Port=5432;Database=secpal_documents;Username=secpal_$role;" \
                      "$SECPAL_TEST_FIXTURE/container-$role" || return 2
                  fi
                  if [[ $2 == -d ]]; then echo "$cid"; fi ;;
                port) echo 127.0.0.1:12345 ;;
                exec)
                  case ${!#} in
                    'SHOW server_version_num') echo 190000 ;;
                    *password*) cat >/dev/null ;;
                  esac ;;
                inspect) echo "$inspection" ;;
                ps) ;;
                *) return 2 ;;
              esac
            }
            openssl() { if [[ $1 == rand && $2 == -hex ]]; then printf '%032d\n' 1; fi; }
            python3() { :; }  # No browser samples needed.
            jq() { command jq "$@" || return $?; return 77; }
            source "$0"
        """
        inspect = dict(Image=image, Path="dotnet", Args=["SecPal.dll", "--urls", "https://+:8080"],
                       Config=dict(WorkingDir="/app"), HostConfig=dict(ReadonlyRootfs=True),
                       Mounts=[dict(Destination="/tmp"), dict(Destination="/test/runtime")])
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "runs"

            def launch(**changes):
                log.write_text("")
                return subprocess.run(
                    ["bash", "-c", harness, "scripts/integration-test", "--document-browser", image],
                    cwd=ROOT, timeout=10, stdout=subprocess.DEVNULL,
                    env=dict(PATH=os.environ["PATH"], CONTAINER_ENGINE="engine", log=str(log), cid=container,
                             SECPAL_TEST_TMPDIR=directory, inspection=json.dumps([inspect | changes]))).returncode

            self.assertEqual(launch(), 77)
            db, first, second, server = map(shlex.split, log.read_text().splitlines())
            self.assertIn("POSTGRES_DB=secpal", db)
            flags = ["--network", "container:" + container, "--read-only", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=1g", "--cpus=2",
                     "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m", "--user", f"{os.getuid()}:{os.getgid()}"]
            root = Path(first[first.index("-v") + 1].split(":")[0]).parent
            self.assertEqual(root.parent.parent, Path(directory))
            self.assertEqual(root.name, "documents-browser-text")
            migration = ["run", "--rm", *flags, "-v", f"{root}/container-migration:/test/migration:ro",
                         "-e", "SECPAL_MIGRATION_CONNECTION_FILE=/test/migration", image, "--migrate"]
            self.assertEqual(first, migration)
            self.assertEqual(second, migration)
            expected = ["run", "-d", "--label", "app.secpal.integration=reference-" + "0" * 31 + "1", *flags]
            for source, target, mode, setting in (
                (root / "container-runtime", "runtime", "ro", "SECPAL_RUNTIME_CONNECTION_FILE"),
                (root.parent / "tls.pfx", "tls.pfx", "ro", "ASPNETCORE_Kestrel__Certificates__Default__Path"),
                (root.parent / "protection.pfx", "protection.pfx", "ro", "SECPAL_IDENTITY_KEY_CERTIFICATE_FILE"),
                (root / "wrapping-key", "wrapping-key", "ro", "SECPAL_DOCUMENT_KEY_FILE"),
                (root / "key-ring", "key-ring", "rw", "SECPAL_IDENTITY_KEY_DIRECTORY"),
                (root / "guard", "guard", "rw", "SECPAL_GUARD_ATTACHMENT_DIRECTORY"),
                (root / "docs", "docs", "rw", "SECPAL_DOCUMENT_DIRECTORY"),
            ):
                expected.extend(["-v", f"{source}:/test/{target}:{mode}", "-e", f"{setting}=/test/{target}"])
            self.assertEqual(server, [*expected, "-e", "SECPAL_IDENTITY_ORIGIN", "-e", "SECPAL_IDENTITY_RP_ID",
                                      image, "--urls", "https://+:8080"])
            for change in (dict(Image="sha256:" + "b" * 64), dict(Path="other"),
                           dict(Args=["SecPal.dll", "--migrate"]), dict(Args=[*inspect["Args"], "extra"]),
                           dict(Mounts=[dict(Destination="/app")]), dict(Mounts=[dict(Destination="/app/SecPal.dll")])):
                with self.subTest(change=change):
                    self.assertEqual(launch(**change), 1)

    def test_saved_ocr_image_only_adds_the_staged_files(self):
        verify = runpy.run_path(str(ROOT / "tests/DocumentOutput/saved_image.py"))["verify"]
        product = {"app/SecPal.dll": b"assembly", "app/wwwroot/index.html": b"html",
                   "app/wwwroot/assets/app.js": b"web"}
        ocr = {name: name.encode() for name in BUILD["NATIVE"]["OCR_FILES"]}
        hashes = {name: sha256(data).hexdigest() for name, data in ocr.items()}

        def archive(files):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as tar:
                for name, content in files.items():
                    entry = tarfile.TarInfo(name)
                    if name.endswith("/"):
                        entry.type = tarfile.DIRTYPE
                        entry.mode = 0o755
                    elif content is None:
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "SecPal.dll"
                    else:
                        entry.size = len(content)
                        entry.mode = 0o755 if name == "app/document-ocr" else 0o644
                    tar.addfile(entry, io.BytesIO(content))
            return data.getvalue()

        def save(path, layers, *, entrypoint=None, substitute=None):
            ids = ["sha256:" + sha256(layer).hexdigest() for layer in layers]
            config = json.dumps(dict(rootfs=dict(diff_ids=ids), config=dict(
                WorkingDir="/app", Entrypoint=entrypoint or ["dotnet", "SecPal.dll"]))).encode()
            blobs = {str(i): layer for i, layer in enumerate(layers)}
            if substitute:
                blobs.update(substitute)
            manifest = [dict(Config="config.json", Layers=list(blobs))]
            path.write_bytes(archive({"manifest.json": json.dumps(manifest).encode(), "config.json": config,
                                      **{k: gzip.compress(v) if len(ids) > 1 else v for k, v in blobs.items()}}))
            return dict(id="sha256:" + sha256(config).hexdigest(), layers=ids)

        with tempfile.TemporaryDirectory() as directory:
            reference, variant = (Path(directory) / name for name in ("reference.tar", "ocr.tar"))
            base = archive(product)
            parent = save(reference, [base])
            directories = {"app/": b"", "app/document-ocr-data/": b"", "app/document-ocr-licenses/": b""}

            def check(extra=ocr, **changes):
                image = save(variant, [base, archive(directories | extra)], **changes)
                verify(reference, variant, dict(reference=parent, runtime=dict(image=image), native=dict(files=hashes)))

            check()
            with self.assertRaisesRegex(ValueError, "start"):
                check(entrypoint=["dotnet", "probe.dll"])
            for name in product:
                with self.subTest(replaced=name), self.assertRaises(ValueError):
                    check(substitute={"0": archive(product | {name: b"other"})})
            for name in (*product, "app/.wh.wwwroot", "app/probe.dll", "etc/extra", "app/document-ocr", "app/wwwroot/"):
                with self.subTest(extra=name), self.assertRaises(ValueError):
                    check(ocr | {name: b"unexpected"})
            with self.assertRaises(ValueError):
                check(ocr | {"app/document-ocr": None})
            with self.assertRaises(ValueError):
                check({k: v for k, v in ocr.items() if k != "app/document-ocr"})
            with self.assertRaisesRegex(ValueError, "identity"):
                parent["id"] = "sha256:" + "0" * 64
                check()
            for missing in product:
                with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "published"):
                    base = archive({k: v for k, v in product.items() if k != missing})
                    parent = save(reference, [base])
                    check()

    def test_ocr_inventory_rejects_partial_and_foreign_payloads(self):
        import tarfile
        import tempfile
        native = BUILD["NATIVE"]
        shipped = dict.fromkeys(native["VALIDATOR_FILES"] | native["SECRETS"], "0" * 64)
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "runtime.tar"
            with tarfile.open(output, mode="w") as archive:
                archive.addfile(tarfile.TarInfo("app/document-ocr-data/deu.traineddata"))
            for payload in (None, {"app/document-ocr-data/deu.traineddata": "0" * 64}):
                with self.assertRaisesRegex(ValueError, "OCR"):
                    native["inspect_runtime"](output, shipped, None, ocr_files=payload)

    def test_archived_evidence_cannot_enable_ocr(self):
        native = BUILD["NATIVE"]
        build = {"qualification": "document-ocr", "inputs": {}, "native": {"ocr": {}},
                 "stages": {"ocr-builder": {}}}
        with self.assertRaisesRegex(ValueError, "Unexpected archived OCR profile"):
            native["bindings"](build, None, {"retired/path": "retired"})

    def test_ocr_layer_identity(self):
        verify = BUILD["verify_ocr_layers"]
        layers = ["sha256:" + digit * 64 for digit in "123456"]
        reference = {"id": layers[0], "layers": layers[1:3]}
        runtime = {"id": layers[4], "layers": layers[1:4]}
        build = {"reference": reference, "runtime": {"image": runtime}, "stages": {
            "guard-validator": {"image": {"layers": layers[:2]}},
            "ocr-builder": {"image": {"layers": layers[:3]}},
        }}
        verify(build)
        for wrong in (layers[:3], layers[1:3], layers[1:5]):
            with self.assertRaises(ValueError):
                verify(build | {"runtime": {"image": runtime | {"layers": wrong}}})
        build["stages"]["ocr-builder"]["image"]["layers"].reverse()
        with self.assertRaises(ValueError):
            verify(build)
        with self.assertRaises(ValueError):
            BUILD["record"](None, "f" * 40, work=True, ocr=True)

    def test_ocr_static_model_and_license_evidence(self):
        import hashlib
        native = BUILD["NATIVE"]
        inputs = {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
                  for path in (*native["OCR_INPUTS"], "LICENSES/Apache-2.0.txt")}
        lock = native["OCR_LOCK"]
        evidence = dict(inputs=inputs, archives={"tb/libtesseract.a": "a" * 64, "prefix/lib/libleptonica.a": "b" * 64},
                        needed=native["OCR_NEEDED"], models={k: v for k, v in lock.items() if not k.endswith("leptonica")},
                        sources=[[name, version, native["LICENSES"][name], sha, url]
                                 for name, (version, sha, url) in native["OCR_SOURCES"].items()])
        build = dict(inputs=inputs, revision="a" * 40, native=dict(ocr=evidence, files=lock))
        sources = native["ocr_sources"](build)
        self.assertEqual(set(sources), {"document-ocr", "tesseract", "leptonica", "tesseract-ocr-deu", "tesseract-ocr-eng"})
        for key in evidence:
            value = evidence[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                native["ocr_sources"](build | {"native": dict(ocr=evidence | {key: type(value)()}, files=lock)})
        for path in lock:
            with self.subTest(path=path), self.assertRaises(ValueError):
                native["ocr_sources"](build | {"native": dict(ocr=evidence, files=lock | {path: "0" * 64})})

    def test_graph(self):
        bases = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)
        self.assertEqual(len(set(bases)), 4)
        version = json.loads(self.sdk)["sdk"]["version"]
        patch_number = int(version.rsplit(".", 1)[1])
        other = f"11.0.{patch_number + 1 if patch_number < 999 else 100}"
        changed = self.dockerfile.replace(f"sdk:{version}-", f"sdk:{other}-")
        BUILD["recipe"](changed, self.bake, self.sdk.replace(version, other))
        for old, new in (
                ("AS guard-validator", "AS other"),
                ("FROM scratch AS document-tools", "FROM dotnet AS document-tools"),
                ("FROM sdk AS backend", "FROM web AS backend"),
                ("FROM document-tools AS product", "FROM backend AS product"),
                ("--mount=from=dotnet,target=/mcr", "--mount=from=backend,target=/mcr"),
                ("--from=guard-validator /runtime/ /", "--from=dotnet / /"),
                ("--from=guard-validator /managed/", "--from=guard-validator /runtime/"),
                ("--from=guard-validator /licenses/", "--from=guard-validator /license/"),
                ("DOTNET_VERSION=11.0.", "DOTNET_VERSION=11.1."),
                ("RUN bash /usr/local/src/install-validator-dependencies", "RUN true"),
                ("RUN --network=none bash /usr/local/src/stage-validator", "RUN bash /usr/local/src/stage-validator"),
                ("RUN --network=none bash /usr/local/src/build-guard-page", "RUN bash /usr/local/src/build-guard-page"),
                ("ADD --checksum=sha256:", "ADD --checksum=sha256:0"),
                ("https://codeload.github.com/ArtifexSoftware/", "https://example.invalid/"),
                ("mupdf.tgz", "other.tar.gz"),
                ("--network=none ", ""),
                ("USER node\nWORKDIR /src/web", "WORKDIR /src/web\nUSER node"),
                ("FROM docker.io/library/ubuntu:26.04", "FROM runtime"),
                ("--from=sdk /etc", "--from=runtime /etc"),
                ("--from=guard-validator /ship/", "--from=web /ship/"),
                ("--from=web /src/web/dist", "--from=web /src/web"),
                ("--from=backend /out", "--from=0 /out"),
                ("--locked-mode", ""), ("UseAppHost=false", "UseAppHost=true"),
                ("USER 1654", "USER root"), ("alpine3.25", "alpine3.24"),
                ("@sha256:", "@md5:"), (f"sdk:{version}-", f"sdk:{other}-")):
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

    def test_only_the_first_four_base_revision_can_omit_the_refresh(self):
        refresh = BUILD["REFRESH"] + "\n"
        self.assertEqual(self.dockerfile.count(refresh), 2)
        old = self.dockerfile.replace(refresh, "")
        previous = self.previous_bake.replace('  no-cache-filter = ["web", "backend"]\n', "")
        historical = BUILD["BEFORE_REFRESH"]
        for dockerfile, bake, revision in (
                (old, previous, None), (old, previous, "0" * 40), (old, self.bake, None),
                (self.dockerfile, previous, None), (self.dockerfile, self.bake, historical),
                (old + "RUN true", previous, historical),
                (self.dockerfile.replace(refresh, "", 1), self.bake, None),
                ("".join(self.dockerfile.rsplit(refresh, 1)), self.bake, None),
                (self.dockerfile.replace("ssl_client", ""), self.bake, None),
                (self.dockerfile.replace("--no-cache", "--allow-untrusted"), self.bake, None),
                (self.dockerfile.replace("v3.25/main", "edge/main"), self.bake, None),
                (self.dockerfile.replace("upgrade busybox", "upgrade"), self.bake, None)):
            with self.assertRaises(ValueError):
                BUILD["recipe"](dockerfile, bake, self.sdk, revision=revision)

    def test_archived_recipes_are_not_current(self):
        for revision in BUILD["BEFORE_PAGE"]:
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                BUILD["recipe"](self.dockerfile, self.bake, self.sdk, revision=revision)
        for marker in ("COPY scripts/guard-validator.c", "RUN --network=none bash /usr/local/src/stage-validator"):
            with self.assertRaises(ValueError):
                BUILD["recipe"](self.dockerfile.replace(marker, "RUN true\n" + marker), self.bake, self.sdk)

    def test_archived_four_base_recipes(self):
        # Stage metadata only. No historical commands, source retrieval or
        # executable fixture. Check the real pins before substituting the
        # checksum of each synthetic graph for its own profile only.
        web = "docker.io/library/node:26.15.1-alpine3.25@sha256:" + "1" * 64
        sdk = "mcr.microsoft.com/dotnet/sdk:11.0.101-alpine3.25@sha256:" + "2" * 64
        validator = "docker.io/library/ubuntu:26.04@sha256:" + "3" * 64
        runtime = "mcr.microsoft.com/dotnet/aspnet:11.0.1-resolute-chiseled-extra@sha256:" + "4" * 64
        common = [(web, "web"), (sdk, "backend")]
        for revision, profile, expected, stages in (
                ("269941eb4b4adb2e573a68d8e4f58ddf11e409a5", "INHERITED",
                 "8773c120d6253cf6e7fbf1b8a0217876780eef10640f5b67bec6def988681374",
                 [(validator, "guard-validator"), (runtime, "runtime")]),
                ("98cc5800830e0812699905da81742a46c0b62c6d", "SCRATCH",
                 "11a91c06858736cd0503b58431699cd4a75d3be4d735eb7b25731d6239b02ff5",
                 [(runtime, "dotnet"), (validator, "guard-validator"), ("scratch", "runtime")])):
            with self.subTest(revision=revision):
                pin = f"PRE_RENDERER_{profile}_SHA256"
                self.assertEqual(expected, BUILD[pin])
                graph = "".join(f"FROM {base} AS {name}\n" for base, name in common + stages)
                with self.assertRaisesRegex(ValueError, "Unexpected pre-renderer Dockerfile"):
                    BUILD["recipe"](graph, self.previous_bake, self.sdk, revision=revision)
                with patch.dict(BUILD["recipe"].__globals__, {pin: sha256(graph.encode()).hexdigest()}):
                    self.check_archived_recipe(revision, graph)
                    with self.assertRaisesRegex(ValueError, "Unreviewed Bake graph"):
                        BUILD["recipe"](graph, self.bake, self.sdk, revision=revision)
        with self.assertRaisesRegex(ValueError, "Unreviewed Bake graph"):
            BUILD["recipe"](self.dockerfile, self.previous_bake, self.sdk)

    def check_archived_recipe(self, revision, dockerfile):
        # Exercise byte binding with inert data, not a copy of the retired builder.
        extra = "scripts/build-guard-pdf-validator"
        paths = BUILD["checked_inputs"](revision) | {extra: "recipe/build-guard-pdf-validator"}
        contents = {"inputs/" + name: source.encode() for source, name in paths.items()}
        sdk = {"sdk": {"version": "11.0.101", "rollForward": "disable", "allowPrerelease": False}}
        contents.update({"inputs/Dockerfile": dockerfile.encode(), "inputs/docker-bake.hcl": self.previous_bake.encode(),
                         "inputs/recipe/global.json": json.dumps(sdk).encode(),
                         "inputs/effective-build-pnpm.sha256": b"a" * 64})
        inputs = {source: sha256(contents["inputs/" + name]).hexdigest() for source, name in paths.items()}
        inputs[BUILD["PNPM_ARCHIVE"]] = "a" * 64
        bases = [line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ") and "@" in line]

        def verify():
            BUILD["verify_recipe"](revision, {"inputs": inputs, "bases": bases}, contents.__getitem__)

        verify()
        with self.assertRaisesRegex(ValueError, "Unexpected stage or unpinned base"):
            BUILD["recipe"](dockerfile, self.bake, json.dumps(sdk), revision="f" * 40)
        with patch.dict(inputs), self.assertRaisesRegex(ValueError, "Unexpected archived recipe member"):
            inputs["other/" + Path(extra).name] = inputs.pop(extra)
            verify()
        with patch.dict(contents), self.assertRaisesRegex(ValueError, "Effective-stage inputs differ"):
            contents["inputs/" + paths[extra]] += b"!"
            verify()
        with patch.dict(inputs, {"scripts/guard-page.c": "b" * 64}), self.assertRaisesRegex(
                ValueError, "Unexpected archived recipe member"):
            verify()
        with patch.dict(contents), patch.dict(inputs), self.assertRaisesRegex(ValueError, "Unexpected pre-renderer Dockerfile"):
            contents["inputs/Dockerfile"] += b"# changed\n"
            inputs["Dockerfile"] = sha256(contents["inputs/Dockerfile"]).hexdigest()
            verify()

    def test_renderer_checks_both_ijg_headers_and_the_archive_definition(self):
        # Run the production checks between compilation and the Linux header
        # checks with actual compiler dependencies and an actual static archive.
        script = (ROOT / "scripts/build-guard-page").read_text()
        checks = script.split('-o "$scratch/page.o"\n', 1)[1].split("# Check the actual compiler dependencies", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build/small").mkdir(parents=True)
            for path in ("thirdparty/libjpeg", "scripts/libjpeg", "system"):
                (root / path).mkdir(parents=True)
            headers = {"jpeglib": "thirdparty/libjpeg", "jconfig": "scripts/libjpeg"}
            for header, path in headers.items():
                (root / path / f"{header}.h").touch()
                (root / "system" / f"{header}.h").touch()

            for wrong in (None, "jpeglib", "jconfig", "symbol"):
                with self.subTest(wrong=wrong):
                    paths = headers | {wrong: "system"}
                    source = "".join(f'#include "{paths[name]}/{name}.h"\n' for name in headers)
                    source += ("extern void jpeg_std_error(void); void call(void) { jpeg_std_error(); }"
                               if wrong == "symbol" else "void jpeg_std_error(void) {}")
                    subprocess.run(["cc", "-MD", "-x", "c", "-c", "-o", "page.o", "-"],
                                   cwd=root, input=source, text=True, check=True)
                    subprocess.run(["ar", "rcs", "build/small/libmupdf-third.a", "page.o"], cwd=root, check=True)
                    result = subprocess.run(["bash", "-eo", "pipefail", "-c", 'scratch=$PWD\n' + checks], cwd=root)
                    self.assertEqual(result.returncode, 1 if wrong else 0)

    def test_renderer_pins(self):
        native = BUILD["NATIVE"]
        script = (ROOT / "scripts/build-guard-page").read_text()
        sources = native["page_sources"](script)
        self.assertEqual(len(sources), 6)
        self.assertNotIn("zlib", sources)
        self.assertNotIn("thirdparty-zlib", self.dockerfile)
        self.assertIn("USE_SYSTEM_ZLIB=yes", script)
        for name, (_, digest, url) in sources.items():
            add = f"ADD --checksum=sha256:{digest} {url} /usr/local/src/{name}.tgz"
            self.assertIn(add, self.dockerfile)
            with self.assertRaises(ValueError):
                BUILD["recipe"](self.dockerfile.replace(add, ""), self.bake, self.sdk)
            with self.assertRaises(ValueError):
                native["page_sources"](script.replace(digest, "0" * 64))

    def test_only_archived_revisions_inherit_the_mcr_os(self):
        previous = "269941eb4b4adb2e573a68d8e4f58ddf11e409a5"
        self.assertIn(previous, BUILD["INHERITED_RUNTIME"])
        self.assertNotIn("scripts/stage-runtime", BUILD["checked_inputs"](previous))
        first_scratch = "98cc5800830e0812699905da81742a46c0b62c6d"
        self.assertNotIn(first_scratch, BUILD["INHERITED_RUNTIME"])
        inputs = BUILD["checked_inputs"](first_scratch)
        self.assertEqual(inputs, BUILD["checked_inputs"](previous) | {"scripts/stage-runtime": "recipe/stage-runtime"})
        self.assertFalse(inputs.keys() & BUILD["PAGE_INPUTS"].keys())
        self.assertEqual(BUILD["checked_inputs"]("a" * 40), inputs | BUILD["PAGE_INPUTS"])

    def test_attested_recipe_profiles_are_disjoint(self):
        current = "a" * 40
        previous = "98cc5800830e0812699905da81742a46c0b62c6d"
        inputs = BUILD["checked_inputs"](current)
        checked = BUILD["attested_inputs"]
        names = {*inputs, BUILD["PNPM_ARCHIVE"]}
        self.assertEqual(inputs, checked(current, names))
        archived = {*BUILD["checked_inputs"](previous), BUILD["PNPM_ARCHIVE"]}
        for revision, invalid in ((current, names | {"extra"}), (previous, archived),
                                  (previous, archived | {"scripts/unknown"}), (previous, names)):
            with self.assertRaises(ValueError):
                checked(revision, invalid)

    def test_runtime_packages_match_the_signed_archives(self):
        native = BUILD["NATIVE"]
        verify = native["verify_runtime_root"]
        components = []
        debs = {}
        for name in sorted(native["RUNTIME_PACKAGES"] | set(native["JPEG"])):
            version = "2.43-2ubuntu2.9" if name == "libc6" else "1"
            arch = "all" if name in {"tzdata", "tzdata-legacy", "ca-certificates"} else "amd64"
            components.append(dict(name=name, version=version, purl=f"pkg:deb/ubuntu/{name}@{version}"))
            if name not in native["JPEG"]:
                debs[f"{name}_{version}_{arch}.deb"] = "1" * 64
        libraries = {"usr/lib/x86_64-linux-gnu/" + name: "2" * 64 for name in ("libc.so.6", "ld-linux-x86-64.so.2")}
        proof = dict(runtime_debs=debs, runtime_libraries=libraries,
                     archives={"/var/cache/apt/archives/libc6_2.43-2ubuntu2.9_amd64.deb": "1" * 64})
        verify(proof, dict(components=components))
        with self.assertRaisesRegex(ValueError, "Different Chiseled package set"):
            verify(proof, dict(components=components), vendor=True)
        for wrong in (components[1:], components * 2,
                      [c | {"version": "2.43-2ubuntu2.8"} if c["name"] == "libc6" else c for c in components]):
            with self.assertRaises(ValueError):
                verify(proof, dict(components=wrong))
        for wrong in (dict(runtime_debs={}), dict(archives={}), dict(runtime_libraries={})):
            with self.assertRaises(ValueError):
                verify(proof | wrong, dict(components=components))

    def test_busybox_requires_all_three_refreshed_alpine_packages(self):
        bases = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)
        updated = "sha256:" + "1" * 64
        other = "sha256:" + "2" * 64
        foreign = "sha256:" + "3" * 64

        def verify(packages, stage="web", *, layers=None, inventory=None, base=None, revision=None):
            index = ("web", "backend").index(stage)
            if layers is None:
                layers = BUILD["BUILDER_ROOTFS"][stage][1] + [updated, other]
            if inventory is None:
                inventory = sorted(layers)
            properties = [dict(name="aquasecurity:trivy:DiffID", value=layer) for layer in inventory]
            entry = {"image": {"layers": layers},
                     "sbom": {"components": packages, "metadata": {"component": {"properties": properties}}}}
            return BUILD["verify_busybox"](stage, base or bases[index], entry, revision=revision)

        def component(name, version="1.38.0-r13", **changes):
            fields = dict(LayerDiffID=updated, PkgType="alpine", SrcName="busybox",
                          SrcVersion=version) | changes
            return dict(name=name, version=version, licenses=[{"license": {"id": "GPL-2.0-only"}}],
                        properties=[dict(name="aquasecurity:trivy:" + k, value=v) for k, v in fields.items()],
                        purl=f"pkg:apk/alpine/{name}@{version}?arch=x86_64&distro=3.25.1")

        packages = [component(name) for name in ("busybox", "busybox-binsh", "ssl_client")]
        old_digest, old_prefix = BUILD["NODE_26_15_0_ROOTFS"]
        old_web = "docker.io/library/node:26.15.0-alpine3.25@" + old_digest
        old_layers = old_prefix + [updated, other]
        for revision in ("1a8e095a47ebe8669cab62a93d74e8b62cbd120c", "8e94dc9c53ed6604b20f8946e9e142053855d946",
                         "9b535cc96adcc94edf61cdf317944674e052b7bf", "abcb6983528880c898dee8f353831a959f84ced9"):
            self.assertEqual(verify(packages, base=old_web, layers=old_layers, revision=revision), "1.38.0-r13")
            self.assertEqual(verify(packages, "backend", revision=revision), "1.38.0-r13")
            for base, layers in ((bases[0], None), (old_web, None), (bases[0], old_layers)):
                with self.assertRaisesRegex(ValueError, "Unverified web root filesystem"):
                    verify(packages, base=base, layers=layers, revision=revision)
        for revision in (None, "f" * 40, "269941eb4b4adb2e573a68d8e4f58ddf11e409a5"):
            self.assertEqual(verify(packages, revision=revision), "1.38.0-r13")
            for base, layers in ((old_web, old_layers), (old_web, None), (bases[0], old_layers)):
                with self.assertRaisesRegex(ValueError, "Unverified web root filesystem"):
                    verify(packages, base=base, layers=layers, revision=revision)
        for index, stage in enumerate(("web", "backend")):
            prefix = BUILD["BUILDER_ROOTFS"][stage][1]
            layers = prefix + [updated, other]
            self.assertEqual(verify(packages, stage), "1.38.0-r13")
            for inventory in ([], [foreign], prefix, layers[:-1], layers + [updated], layers + [foreign]):
                with self.subTest(stage=stage, inventory=inventory), self.assertRaises(ValueError):
                    verify(packages, stage, inventory=inventory)
            for changed in ([], prefix, layers[1:], prefix[::-1] + [updated, other], layers + [updated],
                            [foreign] + layers[1:], prefix + [other, updated], layers + ["invalid"]):
                with self.subTest(stage=stage, layers=changed), self.assertRaises(ValueError):
                    verify(packages, stage, layers=changed)
            with self.assertRaises(ValueError):
                verify(packages, stage, base=bases[1 - index])
            for layer in (*prefix, other, foreign):
                with self.subTest(stage=stage, layer=layer), self.assertRaises(ValueError):
                    verify([component(c["name"], LayerDiffID=layer) for c in packages], stage)
        for version in ("1.38.0-r12", "1.38.0-r100", "1.38.1-r0", "1.39.0-r1"):
            self.assertEqual(verify([component(c["name"], version) for c in packages]), version)
        for version in ("1.37.1-r100", "1.38.0-r9", "1.38.0-r11", "1.38.0-r12_rc1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                verify([component(c["name"], version) for c in packages])
        for index, package in enumerate(packages):
            rest = packages[:index] + packages[index + 1:]
            for change in ([], [package, package], [package | {"licenses": []}],
                           [package | {"purl": package["purl"].replace("x86_64", "aarch64")}],
                           [component(package["name"], version="1.38.0-r14")],
                           [component(package["name"], PkgType="ubuntu")],
                           [component(package["name"], SrcVersion="1.38.0-r0")],
                           [component(package["name"], SrcName="other")],
                           [component(package["name"], LayerDiffID=other)],
                           [package | {"properties": package["properties"][1:]}],
                           [package | {"properties": package["properties"] + package["properties"][:1]}]):
                with self.subTest(index=index, change=change), self.assertRaises(ValueError):
                    verify(rest + change)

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
        for stage, family, packages in [
                ("backend", "alpine", [
                    ("alpine", "musl", "pkg:apk/alpine/musl@1", 0),
                    ("nuget", "Npgsql", "pkg:nuget/Npgsql@1", 0),
                    ("dotnet-core", "Npgsql", "pkg:nuget/Npgsql@1", 0),
                    ("dotnet-core", "Npgsql", "pkg:nuget/Npgsql@1", 0)]),
                ("guard-validator", "ubuntu", [
                    ("ubuntu", "linux-libc-dev", "pkg:deb/ubuntu/linux-libc-dev@1", 0),
                    ("ubuntu", "libjpeg-turbo-progs", "pkg:deb/ubuntu/libjpeg-turbo-progs@1", 0),
                    ("ubuntu", "libjpeg-turbo8", "pkg:deb/ubuntu/libjpeg-turbo8@1", 0),
                    ("ubuntu", "g++", "pkg:deb/ubuntu/g%2B%2B@1?epoch=4", 4)])]:
            sbom = {"components": []}
            data = {"Metadata": {"ImageID": identity, "OS": {"Family": family}}, "Results": []}
            for kind, name, purl, epoch in packages:
                sbom["components"].append(dict(name=name, version="4:1" if epoch else "1", purl=purl,
                                               properties=[dict(name="aquasecurity:trivy:PkgType", value=kind)]))
                reference = str(len(sbom["components"]))
                sbom["components"][-1]["bom-ref"] = reference
                package = dict(Name=name, Version="1", Identifier=dict(PURL=purl, BOMRef=reference), Epoch=epoch)
                data["Results"].append({"Class": "os-pkgs" if kind == family else "lang-pkgs",
                                        "Type": kind, "Packages": [package]})

            if stage == "backend":
                sbom["dependencies"] = []
                for i, row in enumerate(data["Results"]):
                    row["Target"] = f"tool-{i}/SecPal.deps.json"
                    if i:
                        sbom["components"].append({"name": row["Target"], "type": "application", "bom-ref": f"app{i}"})
                        sbom["dependencies"].append({"ref": f"app{i}", "dependsOn": [str(i + 1)]})

            def check():
                return BUILD["package_scan"](data, identity, stage, sbom)

            actual = check()
            for index in range(len(data["Results"])):
                row = data["Results"].pop(index)
                with self.subTest(stage=stage, index=index), self.assertRaises(ValueError):
                    check()
                data["Results"].insert(index, row)
            if stage == "backend":
                moved = data["Results"].pop()
                data["Results"][-1]["Packages"].extend(moved["Packages"])
                with self.assertRaises(ValueError):
                    check()
                data["Results"][-1]["Packages"].pop()
                data["Results"].append(moved)
                data["Results"][-1]["Packages"][0]["Identifier"]["BOMRef"] = "3"
                with self.assertRaises(ValueError):
                    check()
            if stage == "guard-validator":
                self.assertIn(("ubuntu", "g++", "4:1"), actual)
                for override in ({"Epoch": 1}, {"Epoch": 0}, {"Identifier": {"PURL": "pkg:deb/ubuntu/g%2B%2B@1", "BOMRef": reference}}):
                    data["Results"][-1]["Packages"] = [package | override]
                    with self.assertRaises(ValueError):
                        check()

    def test_direct_runtime_scan_requires_release_and_epoch(self):
        names = ("libc6", "tzdata", "libjpeg-turbo-progs", "libjpeg-turbo8", "libsodium", "Npgsql")
        identity = "sha256:" + "1" * 64
        sbom = {"components": []}
        data = {"Metadata": {"ImageID": identity, "OS": {"Family": "ubuntu"}}, "Results": []}
        for name in names:
            deb = name not in ("libsodium", "Npgsql")
            kind = "ubuntu" if deb else "dotnet-core"
            purl = f"pkg:deb/ubuntu/{name}@2-3?epoch=1" if deb else f"pkg:nuget/{name}@2"
            sbom["components"].append(dict(name=name, version="1:2-3" if deb else "2", purl=purl,
                                           properties=[dict(name="aquasecurity:trivy:PkgType", value=kind)]))
            package = dict(Name=name, Version="2", Identifier=dict(PURL=purl))
            if deb:
                package.update(Epoch=1, Release="3")
            data["Results"].append({"Class": "os-pkgs" if deb else "lang-pkgs",
                                    "Type": kind, "Packages": [package]})
        sbom["dependencies"] = []
        for i, row in enumerate(data["Results"]):
            row["Target"] = f"group-{i}"
            sbom["components"][i]["bom-ref"] = str(i)
            if row["Class"] == "lang-pkgs":
                sbom["components"].append({"name": row["Target"], "type": "application", "bom-ref": f"app{i}"})
                sbom["dependencies"].append({"ref": f"app{i}", "dependsOn": [str(i)]})
        actual = BUILD["package_scan"](data, identity, "runtime", sbom)
        self.assertIn(("ubuntu", "libc6", "1:2-3"), actual)
        original = data["Results"][0]["Packages"][0]
        for override in ({"Epoch": 0}, {"Release": ""}, {"Release": "4"}, {"Version": "2-3"}):
            data["Results"][0]["Packages"] = [original | override]
            with self.assertRaises(ValueError):
                BUILD["package_scan"](data, identity, "runtime", sbom)
        data["Results"][0]["Packages"] = [original]
        self.assertIn(("ubuntu", "libc6", "1:2-3"), BUILD["resolved_packages"](data))
        self.assertIn(("ubuntu", "libc6", "1:2-3"), BUILD["package_scan"](data, identity, "runtime"))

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
        for extra in ("SecPal", "SecPal.exe", "packages.work-qualification.lock.json",
                      "runtimes/linux-musl-x64/native/tool", "libfoo.so.8"):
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

    def test_snapshot_binds_both_installed_packages_and_archives(self):
        installed = "base-files\t1\tamd64\nlibc6\t2\tamd64\n"
        archive = "/var/cache/apt/archives/libc6_2_amd64.deb"
        digest = "a" * 64
        line = f"{digest}  {archive}\n"
        recipe = (f"installed_sha256={sha256(installed.encode()).hexdigest()}\n"
                  f"archives_sha256={sha256(line.encode()).hexdigest()}\n")
        verify = BUILD["NATIVE"]["verify_snapshot"]
        evidence = {"installed": installed, "archives": {archive: digest}}
        verify(evidence, recipe)
        for change in ({"installed": installed.splitlines(keepends=True)[1]},
                       {"archives": {}}, {"archives": {archive: "b" * 64}}):
            with self.assertRaises(ValueError):
                verify(evidence | change, recipe)

    def test_work_server_requires_head_and_qualification_payload(self):
        from io import BytesIO
        from unittest.mock import Mock
        revision = "a" * 40
        check = BUILD["NATIVE"]["verify_work_server"]
        files = {"app/source-revision.txt": (revision + "\n").encode()}
        image = Mock()
        image.extractfile.side_effect = BytesIO
        with self.assertRaises(ValueError):
            check(image, files, revision)
        files["app/OpenIddict.Server.AspNetCore.dll"] = b"work"
        check(image, files, revision)
        with self.assertRaises(ValueError):
            check(image, files, "b" * 40)

    def test_reject_omitted_validator_file(self):
        native = BUILD["NATIVE"]
        files = native["VALIDATOR_FILES"] | native["SECRETS"]
        for path in files:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "Incomplete validator payload"):
                native["inspect_runtime"](None, dict.fromkeys(files - {path}, "0" * 64), None)

    def test_reject_surplus_staging_and_export_files(self):
        native = BUILD["NATIVE"]
        retired = "opt/secpal/retired/bin/tool"
        payload = {name: b"binary" for name in native["VALIDATOR_FILES"]}
        payload[native["PAGE"]] = b"Copyright Artifex Software; Thomas G. Lane"
        payload.update(dict.fromkeys(native["SECRETS"], b""))
        shipped = {name: sha256(data).hexdigest() for name, data in payload.items()}
        inspect = native["inspect_runtime"]
        with self.assertRaisesRegex(ValueError, "Incomplete validator payload"):
            inspect(None, shipped | {"app/extra": "0" * 64}, None)

        # Use synthetic sodium files too; only the extra export entry changes.
        sodium = dict.fromkeys(native["SODIUM_FILES"], sha256(b"binary").hexdigest())
        payload.update(dict.fromkeys(sodium, b"binary"))
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "runtime.tar"
            with tarfile.open(archive, "w") as image:
                for name, data in (payload | {"app/SecPal.deps.json": b"{}"}).items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    if name in (native["PAGE"], "app/guard-validator", "usr/bin/djpeg"):
                        entry.mode = 0o755
                    image.addfile(entry, io.BytesIO(data))
            with patch.dict(inspect.__globals__, SODIUM_FILES=sodium):
                inspect(archive, shipped, lambda *_: None)
                with tarfile.open(archive, "a") as image:
                    image.addfile(tarfile.TarInfo(retired))
                with self.assertRaisesRegex(ValueError, "Unexpected runtime file " + retired):
                    inspect(archive, shipped, lambda *_: None)

    def test_static_zlib_matches_the_snapshot_and_shared_library(self):
        native = BUILD["NATIVE"]
        version = "1:1.3.dfsg+really1.3.1-1ubuntu3.2"
        installed = dict.fromkeys(("zlib1g-dev", "zlib1g"), version)
        runtime = {"components": [{"name": "zlib1g", "version": version}]}
        archive = "/var/cache/apt/archives/zlib1g-dev_1%3a1.3.dfsg+really1.3.1-1ubuntu3.2_amd64.deb"
        evidence = {"archives": {archive: "a" * 64}, "static_archives": {native["LIBZ"]: native["LIBZ_SHA256"]}}
        recipe = "snapshot=20261224T200000Z"
        check = native["static_zlib"]
        self.assertEqual(check(evidence, installed, runtime, recipe), (version, "a" * 64,
            "https://snapshot.ubuntu.com/ubuntu/20261224T200000Z/pool/main/z/zlib/"
            "zlib1g-dev_1.3.dfsg+really1.3.1-1ubuntu3.2_amd64.deb"))
        self.assertEqual(native["source_purl"]("zlib", version),
                         "pkg:generic/zlib@1%3A1.3.dfsg%2Breally1.3.1-1ubuntu3.2")
        for change in ({}, {native["LIBZ"]: "b" * 64}, {"/tmp/libz.a": native["LIBZ_SHA256"]}):
            with self.assertRaises(ValueError):
                check(evidence | {"static_archives": change}, installed, runtime, recipe)
        with self.assertRaises(ValueError):
            check(evidence, installed | {"zlib1g": "other"}, runtime, recipe)
        with self.assertRaises(ValueError):
            check(evidence, installed, {"components": [{"name": "zlib1g", "version": "other"}]}, recipe)
        with self.assertRaises(KeyError):
            check(evidence | {"archives": {}}, installed, runtime, recipe)

    def test_headers_require_the_exact_archive_and_measured_payload(self):
        native = BUILD["NATIVE"]
        verify = native["verify_headers"]
        for (version, digest), payload in native["HEADER_PAYLOADS"].items():
            path = f"/var/cache/apt/archives/linux-libc-dev_{version}_amd64.deb"
            headers = dict(version=version, payload_sha256=payload)
            verify({path: digest}, headers)
            for wrong in ({}, {path: "0" * 64}, {path.replace("amd64", "arm64"): digest}):
                with self.assertRaises(ValueError):
                    verify(wrong, headers)
            for other in set(native["HEADER_PAYLOADS"].values()) - {payload} | {"0" * 64}:
                with self.assertRaises(ValueError):
                    verify({path: digest}, headers | {"payload_sha256": other})

    def test_current_contract_never_uses_archived_stage_count(self):
        revision = "f" * 40
        bases = BUILD["recipe"](self.dockerfile, self.bake, self.sdk)
        paths = BUILD["checked_inputs"](revision)
        contents = {"inputs/" + name: (ROOT / source).read_bytes() for source, name in paths.items()}
        inputs = {source: sha256(contents["inputs/" + name]).hexdigest() for source, name in paths.items()}
        inputs[BUILD["PNPM_ARCHIVE"]] = "a" * 64
        contents["inputs/effective-build-pnpm.sha256"] = b"a" * 64
        evidence = {"bases": bases, "inputs": inputs}
        BUILD["verify_recipe"](revision, evidence, contents.__getitem__)
        with patch.dict(inputs, {"scripts/build-guard-pdf-validator": "b" * 64}), \
                self.assertRaisesRegex(ValueError, "Unexpected effective build inputs"):
            BUILD["verify_recipe"](revision, evidence, contents.__getitem__)
        for key in inputs:
            reduced = {name: value for name, value in inputs.items() if name != key}
            with self.subTest(key=key), self.assertRaises(ValueError):
                BUILD["verify_recipe"](revision, evidence | {"inputs": reduced}, contents.__getitem__)
        for wrong in (bases[:3], bases[::-1], bases + bases[:1]):
            with self.assertRaises(ValueError):
                BUILD["verify_recipe"](revision, evidence | {"bases": wrong}, contents.__getitem__)

    def test_runtime_packages_must_reach_spdx_and_scanner(self):
        verify = BUILD["NATIVE"]["verify_runtime_packages"]
        sbom = {"components": []}
        packages, scan = [], []
        for kind, name, version, purl in [
                ("dotnet-core", "Fido2", "4.3.3", "pkg:nuget/Fido2@4.3.3"),
                ("ubuntu", "libc6", "2.43", "pkg:deb/ubuntu/libc6@2.43"),
                ("ubuntu", "libicu78", "78.2", "pkg:deb/ubuntu/libicu78@78.2")]:
            sbom["components"].append(dict(name=name, version=version, purl=purl,
                                           properties=[dict(name="aquasecurity:trivy:PkgType", value=kind)]))
            packages.append(dict(name=name, versionInfo=version,
                                 externalRefs=[dict(referenceType="purl", referenceLocator=purl)]))
            scan.append(dict(Type=kind, Packages=[dict(Name=name, Version=version, Identifier=dict(PURL=purl))]))
        verify(sbom, {"packages": packages}, {"Results": scan})
        for field in ("versionInfo", "name"):
            with self.assertRaises(ValueError):
                verify(sbom, {"packages": [packages[0] | {field: "wrong"}, *packages[1:]]})
        for field in ("Name", "Version"):
            first = scan[0] | {"Packages": [scan[0]["Packages"][0] | {field: "wrong"}]}
            with self.assertRaises(ValueError):
                verify(sbom, {"packages": packages}, {"Results": [first, *scan[1:]]})
        with self.assertRaises(ValueError):
            verify(sbom, {"packages": packages}, {"Results": [scan[0] | {"Type": "wrong"}, *scan[1:]]})
        for i in range(len(packages)):
            short = {"Results": scan[:i] + scan[i+1:]}
            with self.assertRaises(ValueError):
                verify(sbom, {"packages": packages[:i] + packages[i+1:]}, short)
            with self.assertRaises(ValueError):
                verify(sbom, {"packages": packages}, short)

    def test_source_build_verification_codes_and_archive_origins(self):
        import hashlib
        native = BUILD["NATIVE"]
        files = native["OWNERS"]
        sources = {owner: ("1", "f" * 64, "archive") for owner in set(files.values())}
        sha1 = {path: hashlib.sha1(path.encode(), usedforsecurity=False).hexdigest() for path in files}
        build = {"revision": "1" * 40, "inputs": {"scripts/stage-validator": "2" * 64},
                 "native": {"sha1": sha1, "files": dict.fromkeys(files, "3" * 64)}}
        build["inputs"]["scripts/build-guard-page"] = "4" * 64
        packages = [dict(name=name, SPDXID=name, versionInfo="1", filesAnalyzed=False)
                    for name in (*native["JPEG"], "libsodium")]
        records = native["spdx_records"]
        with patch.dict(records.__globals__, bindings=lambda *_: sources):
            result = records(build, {"packages": packages}, None)
            info = {item["fileName"]: item["licenseInfoInFiles"] for item in result["files"]}
            self.assertEqual(info["./app/guard-validator"], ["NONE"])
            self.assertEqual(info["./app/libsodium.LICENSE"], ["ISC"])
            for package in result["packages"]:
                self.assertTrue(package["filesAnalyzed"])
                if package["name"] in native["PAGE_FILES"].values():
                    self.assertEqual(package["licenseConcluded"], native["LICENSES"][package["name"]])
                else:
                    self.assertEqual(package["licenseConcluded"], "AGPL-3.0-or-later")
                    self.assertEqual(package["licenseInfoFromFiles"], ["NONE"])
                digests = sorted(sha1[path] for path, owner in files.items() if owner == package["name"])
                code = hashlib.sha1("".join(digests).encode(), usedforsecurity=False).hexdigest()
                self.assertEqual(package["packageVerificationCode"]["packageVerificationCodeValue"], code)
            contains = [link for link in result["relationships"] if link["relationshipType"] == "CONTAINS"]
            self.assertEqual(len(contains), 1 + len(native["PAGE_FILES"]))
            linked = {link["relatedSpdxElement"] for link in result["relationships"]
                      if link["relationshipType"] == "STATIC_LINK" and link["spdxElementId"] == "SPDXRef-SourceBuild-guard-page"}
            self.assertEqual(linked, {"SPDXRef-SourceBuild-" + name for name in (*native["PAGE_SOURCES"], "zlib")})
            zlib, = [pkg for pkg in result["packages"] if pkg["name"] == "zlib"]
            self.assertIn(native["LIBZ_SHA256"], zlib["sourceInfo"])
            self.assertTrue(all(link["spdxElementId"].startswith("SPDXRef-SourceBuild-") for link in contains))
            for package in packages:
                package["filesAnalyzed"] = True
                with self.assertRaises(ValueError):
                    records(build, {"packages": packages}, None)
                package["filesAnalyzed"] = False

    def test_static_links_checked_against_vendor_lock(self):
        self.check_static_links(ocr=False)
        self.check_static_links(ocr=True)

    def check_static_links(self, *, ocr):
        native = BUILD["NATIVE"]
        files = native["OWNERS"] | (native["OCR_FILES"] if ocr else {})
        sources = {owner: ("1", "f" * 64, "archive") for owner in set(files.values())}
        sources.update(native["page_sources"]((ROOT / "scripts/build-guard-page").read_text()))
        build = {"revision": "1" * 40, "inputs": dict.fromkeys(BUILD["PAGE_INPUTS"] | BUILD["EXTRA_INPUTS"], "2" * 64),
                 "native": {"sha1": dict.fromkeys(files, "3" * 40), "files": dict.fromkeys(files, "4" * 64)},
                 "runtime": {"sbom": {"components": []}}}
        if ocr:
            build["qualification"] = "document-ocr"
            build["inputs"].update(dict.fromkeys(native["OCR_INPUTS"], "5" * 64))
            build["native"]["ocr"] = {"archives": dict.fromkeys(native["OCR_STATIC"].values(), "6" * 64)}
            sources.update(native["OCR_SOURCES"])
        packages = []
        for name in (*native["JPEG"], "libsodium"):
            purl = f"pkg:nuget/{name}@1" if name == "libsodium" else f"pkg:deb/ubuntu/{name}@1"
            packages.append(dict(name=name, SPDXID=name, versionInfo="1", filesAnalyzed=False,
                                 externalRefs=[dict(referenceType="purl", referenceLocator=purl)]))
            build["runtime"]["sbom"]["components"].append(dict(name=name, version="1", purl=purl,
                properties=[dict(name="aquasecurity:trivy:PkgType", value="ubuntu")]))
        with patch.dict(native["spdx_records"].__globals__, bindings=lambda *_: sources):
            doc = native["spdx_records"](build, {"packages": packages}, None)
            doc["packages"].extend(packages)
            native["verify"](build, doc, None)
            if ocr:
                worker = "SPDXRef-SourceBuild-document-ocr"
                links = [row for row in doc["relationships"] if row["spdxElementId"] == worker]
                self.assertEqual({row["relatedSpdxElement"] for row in links if row["relationshipType"] == "STATIC_LINK"},
                                 {"SPDXRef-SourceBuild-leptonica", "SPDXRef-SourceBuild-tesseract"})
                self.assertEqual(sum(row["relationshipType"] == "DEPENDS_ON" for row in links), 2)
                for link in links:
                    with self.assertRaises(ValueError):
                        native["verify"](build, doc | {"relationships": [r for r in doc["relationships"] if r != link]}, None)
                with self.assertRaises(ValueError):
                    native["verify"](build, doc | {"relationships": doc["relationships"] + [
                        dict(spdxElementId=worker, relationshipType="STATIC_LINK", relatedSpdxElement="unexpected")]}, None)
            extra = dict(name="retired", versionInfo="1", SPDXID="SPDXRef-SourceBuild-retired",
                         externalRefs=[dict(referenceType="purl", referenceLocator="pkg:generic/retired@1")])
            with self.assertRaisesRegex(ValueError, "Runtime and SPDX package inventories differ"):
                native["verify"](build, doc | {"packages": [*doc["packages"], extra]}, None)
            for key, predicate in (
                    ("relationships", lambda row: row["relationshipType"] == "STATIC_LINK"),
                    ("relationships", lambda row: row["relatedSpdxElement"] == "SPDXRef-SourceBuild-zlib"
                     and row["relationshipType"] == "STATIC_LINK"),
                    ("packages", lambda row: row["name"] == "mupdf"),
                    ("files", lambda row: row["fileName"] == "./app/guard-page")):
                missing = [row for row in doc[key] if not predicate(row)]
                with self.assertRaises(ValueError):
                    native["verify"](build, doc | {key: missing}, None)

    def test_changed_binary_notices_require_review(self):
        check = BUILD["NATIVE"]["check_binary_notices"]
        check("app/guard-validator", b"binary")
        with self.assertRaises(ValueError):
            check("app/guard-validator", b"new license")
        with self.assertRaises(ValueError):
            check("app/guard-page", b"missing renderer credits")

    def test_jpeg_file_origin_and_license(self):
        native = BUILD["NATIVE"]
        build = {"revision": "1" * 40, "inputs": {"scripts/stage-validator": "2" * 64}}
        source = ("1", "3" * 64, "jpeg.deb")
        notice = native["file_origin"](build, "app/JPEG-NOTICE", source)
        self.assertIn("scripts/stage-validator", notice)
        self.assertIn("2" * 64, notice)
        self.assertNotIn("jpeg.deb", notice)
        self.assertIn("jpeg.deb", native["file_origin"](build, "usr/bin/djpeg", source))
        self.assertIn("NTP", native["FILE_LICENSES"]["usr/bin/djpeg"])

    def test_native_spdx_coverage_includes_source_builds_and_requires_package_scans(self):
        self.check_native_inventory(ocr=False)
        self.check_native_inventory(ocr=True)

    def check_native_inventory(self, *, ocr):
        native = BUILD["NATIVE"]
        document = {"packages": [], "relationships": [], "files": []}
        packages = []
        scan = {"Results": packages}
        files = native["OWNERS"] | (native["OCR_FILES"] if ocr else {})
        for name in sorted(set(files.values())):
            purl = f"pkg:generic/{name}@1"
            if name in native["JPEG"]:
                purl = f"pkg:deb/ubuntu/{name}@1?arch=amd64&distro=ubuntu-26.04"
            if name == "libsodium":
                purl = "pkg:nuget/libsodium@1"
            if name in (*native["JPEG"], "libsodium"):
                packages.append(dict(Type="ubuntu" if name in native["JPEG"] else "dotnet-core",
                                     Packages=[dict(Name=name, Version="1", Identifier=dict(PURL=purl))]))
            document["packages"].append(dict(name=name, SPDXID=name, versionInfo="1",
                                              externalRefs=[dict(referenceType="purl", referenceLocator=purl)]))
        for index, (path, owner) in enumerate(files.items()):
            file_id = f"SPDXRef-File-{index}"
            document["files"].append(dict(SPDXID=file_id, fileName="./" + path,
                                          checksums=[dict(algorithm="SHA256", checksumValue="f" * 64)]))
            document["relationships"].append(native["file_relationship"](path, owner, file_id, files))
        result = native["inventory"](document, scan, ocr=ocr)
        self.assertEqual(set(result), set(files.values()))
        if ocr:
            for path, name in native["OCR_FILES"].items():
                self.assertIn(path, result[name]["files"])
                self.assertFalse(result[name]["in_scanner_inventory"])
        self.assertIn("app/guard-page", result["guard-page"]["files"])
        for name in native["PAGE_LINKS"]:
            self.assertIn("app/guard-page-licenses/" + name, result[name]["files"])
            self.assertFalse(result[name]["in_scanner_inventory"])
        with self.assertRaises(ValueError):
            native["inventory"](document, scan, page=False)
        self.assertFalse(result["guard-validator"]["in_scanner_inventory"])
        self.assertTrue(result["libjpeg-turbo8"]["in_scanner_inventory"])
        for index in range(len(packages)):
            with self.assertRaises(ValueError):
                native["inventory"](document, {"Results": packages[:index] + packages[index+1:]})
        with self.assertRaises(ValueError):
            native["inventory"](document, {"Results": [packages[0] | {"Type": "wrong"}, *packages[1:]]})
        for key in document:
            for index in range(len(document[key])):
                short = document[key][:index] + document[key][index+1:]
                with self.subTest(key=key, index=index), self.assertRaises(ValueError):
                    native["inventory"](document | {key: short}, scan, ocr=ocr)
