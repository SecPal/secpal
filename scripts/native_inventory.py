# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Reconcile the validator stage, exported runtime and final SPDX files."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
from urllib.parse import quote

PAGE = "app/guard-page"
NOTICES = PAGE + "-licenses/"
# Exact vendor forks, not interchangeable with upstream releases of the same version.
# The commit is part of every download location; the version is the vendor source baseline.
PAGE_SOURCES = {
    "mupdf": ("1.28.7", "mupdf", "7f219ad862f17bb33eb1f4f716a8c03c1b588d9e",
               "1e2434609bd7eef4c9c180ef67b68d8b37b6b46657e569d9acc0bb9bf9345922"),
    "freetype": ("2.14.3", "thirdparty-freetype2", "0a0221a1347e2f1e07c395263540026e9a0aa7c7",
                  "81d7bc51d37f5f2f48027ce1d50d504e5364ac96355597935c33a22a55eda41a"),
    "libjpeg": ("10", "thirdparty-libjpeg", "627faae398468d5d11e3d694dc325432f734b5c4",
                 "9885edde3913b7988bea6c46a8325090db5d342cb5a3c2ae7e7493c80bdd03f1"),
    "jbig2dec": ("0.20", "jbig2dec", "dc15c39bbbddc90f79c14563d2eb5a794106be8f",
                  "ac4b8c16c863ad6ba15cc82934f6ea33ea56934e83297d1ebca28cf03334a3cb"),
    "openjpeg": ("2.5.3", "thirdparty-openjpeg", "957029eb875eee1118743f200cb86da9d8289de2",
                  "8017302566f54b8bc47bb2f38daf5b4bfd6ba0522cf07837db14ca49fab7de93"),
    "lcms2": ("2.19", "thirdparty-lcms2", "d69c64417c4a33a4629957fc0e08f4f4c5abcc3d",
               "617b5545e4853c630242647eeba0fb849acd407a5ad6446d765ed160e07fed41"),
}
# Separate the embedded zlib component from the installed shared zlib1g.
# The static input is an archive from the builder's existing zlib1g-dev.
PAGE_LINKS = (*PAGE_SOURCES, "zlib")
LIBZ = "/usr/lib/x86_64-linux-gnu/libz.a"
LIBZ_SHA256 = "ea721fe100082db930078ad02e2e5e76825a05b71206f32c70cc3c00fee75c80"
PAGE_NOTICES = {NOTICES + name: checksum for name, checksum in {
    "freetype": "5a5ee54c5001bbad1cdc1a57cc3dd4c42199b2da09d39c7ee41fab002d02967f",
    "jbig2dec": "1bf5258afe453934484fd0cea97508b72301633a6a78b0ae8a9ee44ac78f26d9",
    "lcms2": "74fe8934cee0e63e8368d4a6b3a703b603e753a62b75b75273572e98a57ebf75",
    "libjpeg": "913af09f785683accdf660b85dcf27fdd567d4ad649daa95cb8771b040db79d1",
    "mupdf": "57c8ff33c9c0cfc3ef00e650a1cc910d7ee479a8bc509f6c9209a7c2a11399d6",
    "openjpeg": "a6af136f3e15038a666b61f376612a07d9a4e48cb7c01adbf3e33b3f14ab49b6",
    "urw": "3b709798a0943cbf824ed21b6b2c735e482cf6cb8fa11441e57381c2650253ca",
    "zlib": "9e5b96d63773a5d177ba264254390f792be07e41748ebd94730981c6cac31cc6",
    "NOTICE": "af3000d52eb036009b6917c469513de8224b1c31853cb28799a32036d14449ba",
}.items()}
PAGE_FILES = {PAGE: "guard-page", NOTICES + "NOTICE": "guard-page", NOTICES + "urw": "mupdf",
              **{NOTICES + name: name for name in PAGE_LINKS}}


def page_url(repo, revision):
    return f"https://codeload.github.com/ArtifexSoftware/{repo}/legacy.tar.gz/{revision}"


def page_sources(script):
    pins = re.findall(r"^(\w+) ([\w-]+) ([0-9a-f]{40}) ([0-9a-f]{64})$", script, re.M)
    if pins != [(name, *values[1:]) for name, values in PAGE_SOURCES.items()]:
        raise ValueError("Unexpected guard-page source lock")
    return {name: (version, digest, page_url(repo, commit))
            for name, (version, repo, commit, digest) in PAGE_SOURCES.items()}


OCR = "app/document-ocr"
OCR_INPUTS = ("scripts/build-document-ocr", "scripts/stage-ocr-models", "scripts/document-ocr.c",
              "scripts/document-ocr-policy.c", "scripts/document-ocr-formats.c", "scripts/guard-confinement.h")
OCR_URL = "https://snapshot.ubuntu.com/ubuntu/20261219T120000Z/pool/universe/t/tesseract-lang/"
OCR_SOURCES = {
    "leptonica": ("1.87.0", "bf61d070dd84511d34b84c279fe4c473e62a58b71724476efa1a736171755ebb",
                   "https://codeload.github.com/DanBloomberg/leptonica/legacy.tar.gz/13275a278eb55b5746e33f95fbf5a2c8f604b3ab"),
    "tesseract": ("5.5.6", "0511a17da9a740eab4fe90ddf8836c3660669303e4250550015ad9d3ead36922",
                   "https://codeload.github.com/tesseract-ocr/tesseract/legacy.tar.gz/fd17c671c51d6f752f5497345b8cd789297042a6"),
    "tesseract-ocr-deu": ("4.1.0-2build1", "9fefa09dfe8fdde390a17259b9df3e2fe1fd6294d1ccad9f25a06371f3fc4501",
                           OCR_URL + "tesseract-ocr-deu_4.1.0-2build1_all.deb"),
    "tesseract-ocr-eng": ("4.1.0-2build1", "cfd4055be0740a651c80b82dcddee67d4635510a092a2a4dc86eff54589a557e",
                           OCR_URL + "tesseract-ocr-eng_4.1.0-2build1_all.deb"),
}
OCR_LINKS = ("leptonica", "tesseract")
OCR_MODELS = ("tesseract-ocr-deu", "tesseract-ocr-eng")
OCR_NOTICE = OCR + "-licenses/"
OCR_FILES = {
    OCR: "document-ocr",
    OCR_NOTICE + "leptonica": "leptonica",
    OCR_NOTICE + "Apache-2.0.txt": "tesseract",
    OCR_NOTICE + "tessdata_fast": "tesseract-ocr-deu",  # Identical notice for both models.
    **{OCR + "-data/" + name[-3:] + ".traineddata": name for name in OCR_MODELS},
}
OCR_LOCK = {
    OCR + "-data/deu.traineddata": "19d219bbb6672c869d20a9636c6816a81eb9a71796cb93ebe0cb1530e2cdb22d",
    OCR + "-data/eng.traineddata": "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2",
    OCR_NOTICE + "leptonica": "87829abb5bbb00b55a107365da89e9a33f86c4250169e5a1e5588505be7d5806",
    OCR_NOTICE + "tessdata_fast": "33fb8161898e34fcf5c6b8585d6be97642d7e8f34a922e783c6c5c970d0b09ad",
    OCR_NOTICE + "Apache-2.0.txt": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
}
OCR_STATIC = {"leptonica": "prefix/lib/libleptonica.a", "tesseract": "tb/libtesseract.a"}
OCR_NEEDED = ["[ld-linux-x86-64.so.2]", "[libc.so.6]", "[libgcc_s.so.1]", "[libm.so.6]", "[libstdc++.so.6]"]


JPEG = ("libjpeg-turbo-progs", "libjpeg-turbo8")
OWNERS = {
    "app/guard-validator": "guard-validator",
    "app/JPEG-NOTICE": JPEG[0],
    "usr/bin/djpeg": JPEG[0],
    "usr/lib/x86_64-linux-gnu/libjpeg.so.8": JPEG[1],
    **{f"usr/share/doc/{pkg}/copyright": pkg for pkg in JPEG},
    **{f"var/lib/dpkg/status.d/{pkg}": pkg for pkg in JPEG},
}
# The reviewed NuGet package supplies both musl and glibc binaries.
SODIUM = "libsodium/1.0.20.1"
CONTENT_HASH = "pkiceEqJDQFHjbga3k/oPfTVX9g+GKJZ1VrkuiLhaymt9YNw1Dr7cX9hNuZuNaWcr9WD0moW55k4pMwzQ7JaZQ=="
NUPKG_SHA256 = "c1dff3df51516dc6951aba2048d56379f1185a33714c6cd0774e033a56353c51"
ASSETS = {"libsodium.so": "f874411fe112f303037e97bc8377d7ec565e79fe09c53e85d114b577a81d108b"}
SODIUM_FILES = {"app/" + path: value for path, value in ASSETS.items()}
SODIUM_FILES["app/libsodium.LICENSE"] = "43964d976a6db3fb986af689d05f8ca0e9971878bccae709750dac8fdc4a99cf"
LEGACY_OWNERS = OWNERS | dict.fromkeys(SODIUM_FILES, "libsodium")
OWNERS.update(PAGE_FILES)
VALIDATOR_FILES = set(OWNERS)
OWNERS.update(dict.fromkeys(SODIUM_FILES, "libsodium"))
SECRETS = {"secrets/runtime", "secrets/migration"}
LICENSES = {"libsodium": "ISC", "guard-validator": "AGPL-3.0-or-later",
            JPEG[0]: "IJG AND BSD-3-Clause AND Zlib", JPEG[1]: "IJG AND BSD-3-Clause AND Zlib"}
LICENSES.update({"guard-page": "AGPL-3.0-or-later", "mupdf": "AGPL-3.0-or-later", "jbig2dec": "AGPL-3.0-or-later",
                 "libjpeg": "IJG", "openjpeg": "BSD-2-Clause", "lcms2": "MIT", "zlib": "Zlib", "freetype": "FTL"})
LICENSES.update({"document-ocr": "AGPL-3.0-or-later", "leptonica": "BSD-2-Clause", "tesseract": "Apache-2.0",
                 **dict.fromkeys(OCR_MODELS, "Apache-2.0")})
FILE_LICENSES = {
    OCR: "AGPL-3.0-or-later AND Apache-2.0 AND BSD-2-Clause",
    NOTICES + "urw": "OFL-1.1",
    PAGE: "AGPL-3.0-or-later AND OFL-1.1 AND IJG AND BSD-2-Clause AND MIT AND Zlib AND FTL",
    # djpeg includes the NTP-licensed rdcolmap.c color map reader.
    "usr/bin/djpeg": LICENSES[JPEG[0]] + " AND NTP",
    "app/JPEG-NOTICE": "IJG",
    **{f"usr/share/doc/{pkg}/copyright": "NOASSERTION" for pkg in JPEG},
    **{f"var/lib/dpkg/status.d/{pkg}": "NOASSERTION" for pkg in JPEG},
}
# License notices observed in the delivered bytes, independent of the selected
# redistribution license. The other upstream files have no per-file assertion.
FILE_NOTICES = {
    **{path: [LICENSES[name]] if path.startswith(OCR_NOTICE) else ["NONE"] for path, name in OCR_FILES.items()},
    PAGE: ["NONE"],  # Embedded copyrights, but no per-file license statement.
    NOTICES + "NOTICE": ["AGPL-3.0-or-later"],
    NOTICES + "urw": ["OFL-1.1"],
    **{NOTICES + name: [LICENSES[name]] for name in PAGE_LINKS},
    "app/guard-validator": ["NONE"],
    "app/libsodium.LICENSE": ["ISC"],
}
SHA = r"[0-9a-f]{64}"


def checksums(text):
    result = {}
    for entry in text.splitlines():
        checksum, path = entry.split("  ")
        if not re.fullmatch(SHA, checksum) or path in result:
            raise ValueError("Invalid or duplicate file hash")
        result[path] = checksum
    if not result:
        raise ValueError("Empty file list")
    return result


def check_binary_notices(path, content):
    if path == PAGE:
        if b"Copyright Artifex Software" not in content or b"Thomas G. Lane" not in content:
            raise ValueError("Review changed renderer copyrights")
    elif FILE_NOTICES.get(path) == ["NONE"] and re.search(
            rb"license|copyright|permission is hereby granted|SPDX-License-Identifier", content, re.I):
        raise ValueError(f"Review new license information in {path}")


def package_notices(owner, paths=OWNERS, notices=FILE_NOTICES):
    found = {license_id for path, name in paths.items() if name == owner
             for license_id in notices[path] if license_id != "NONE"}
    return sorted(found) or ["NONE"]


def verify_work_server(image, files, revision):
    # A test merge or a production publish must never stand in for the PR head.
    if image.extractfile(files["app/source-revision.txt"]).read() != (revision + "\n").encode():
        raise ValueError("Wrong WORK server revision")
    if "app/OpenIddict.Server.AspNetCore.dll" not in files:
        raise ValueError("Missing WORK qualification server")


def inspect_runtime(archive, shipped, linux_x64, libraries=None, *, work_revision=None, ocr_files=None):
    if set(shipped) != VALIDATOR_FILES | SECRETS:
        raise ValueError("Incomplete validator payload")
    if ocr_files is not None and (work_revision or set(ocr_files) != set(OCR_FILES)):
        raise ValueError("Incomplete or misplaced OCR payload")
    ocr_files = ocr_files or {}
    sha1 = {}
    with tarfile.open(archive) as image:
        files = {f.name.removeprefix("./"): f for f in image if not f.isdir()}
        extras = [f.name.removeprefix("./") for f in image if not f.isdir() and
                  (f.name.removeprefix("./").startswith(OCR) or f.name.endswith(".traineddata"))]
        if sorted(extras) != sorted(ocr_files):
            raise ValueError("Unexpected OCR files in runtime")
        if work_revision:
            verify_work_server(image, files, work_revision)
        elif {"app/source-revision.txt", "app/OpenIddict.Server.AspNetCore.dll"} & files.keys():
            raise ValueError("Qualification output in reference image")
        for name, checksum in ((libraries or {}) | shipped | SODIUM_FILES | ocr_files).items():
            entry = files.get(name)
            if (not entry or not entry.isfile() or not entry.size and name not in SECRETS
                    or name in SECRETS and entry.size
                    or hashlib.file_digest(image.extractfile(entry), "sha256").hexdigest() != checksum):
                raise ValueError(f"Different or missing delivered file {name}")
            if name in VALIDATOR_FILES or name in ocr_files:
                executable = name in {PAGE, OCR, "app/guard-validator", "usr/bin/djpeg"}
                if entry.uid or entry.gid or entry.mode & 0o7777 != (0o755 if executable else 0o644):
                    raise ValueError(f"Unexpected ownership or mode for {name}")
            if name in FILE_NOTICES and name not in PAGE_NOTICES and name not in SODIUM_FILES:
                check_binary_notices(name, image.extractfile(entry).read())
            # SPDX 2.3 requires SHA1 in addition to the verified SHA256.
            if name in OWNERS or name in ocr_files:
                sha1[name] = hashlib.file_digest(image.extractfile(entry), lambda: hashlib.sha1(usedforsecurity=False)).hexdigest()
        for path, entry in files.items():
            if path in OWNERS or path in ocr_files:
                continue
            if (path.startswith(("opt/", "usr/include/", "usr/share/dotnet/sdk/", "secrets/")) and path not in SECRETS
                    or path.startswith(("bin/", "sbin/", "usr/bin/", "usr/sbin/")) and
                    Path(path).name in {"sh", "ash", "bash", "dash", "busybox", "apt", "apt-get", "dpkg",
                                        "apk", "gcc", "cc", "g++", "clang", "make", "cjpeg", "perl", "python3"}):
                raise ValueError(f"Unexpected runtime file {path}")
            if path.startswith("app/") and (not entry.isfile() or image.extractfile(entry).read(4) == b"\x7fELF"):
                raise ValueError(f"Unexpected application binary or link {path}")
        deps = json.load(image.extractfile(files["app/SecPal.deps.json"]))
        linux_x64(deps, {f[4:] for f in files if f.startswith("app/") and f not in VALIDATOR_FILES})
    return sha1


def ocr_evidence(stage):
    return {"inputs": checksums((stage / "inputs.sha256").read_text()),
            "archives": checksums((stage / "static.sha256").read_text()),
            "models": checksums((stage / "models.sha256").read_text()),
            "sources": [line.split("\t") for kind in ("static", "model")
                        for line in (stage / f"{kind}-sources.tsv").read_text().splitlines()],
            "needed": (stage / "needed").read_text().splitlines()}


def ocr_sources(build):
    native = build["native"]
    evidence = native["ocr"]
    inputs = {path: build["inputs"][path] for path in (*OCR_INPUTS, "LICENSES/Apache-2.0.txt")}
    if (evidence["inputs"] != inputs or any(not re.fullmatch(SHA, sha) for sha in inputs.values())
            or inputs["LICENSES/Apache-2.0.txt"] != OCR_LOCK[OCR_NOTICE + "Apache-2.0.txt"]
            or evidence["sources"] != [[name, version, LICENSES[name], sha, url]
                                       for name, (version, sha, url) in OCR_SOURCES.items()]
            or evidence["needed"] != OCR_NEEDED or set(evidence["archives"]) != set(OCR_STATIC.values())
            or any(not re.fullmatch(SHA, sha) for sha in evidence["archives"].values())
            or evidence["models"] != {k: v for k, v in OCR_LOCK.items() if k != OCR_NOTICE + "leptonica"}
            or any(native["files"].get(path) != sha for path, sha in OCR_LOCK.items())):
        raise ValueError("Different OCR inputs, static links, models or notices")
    source = "scripts/document-ocr.c"
    return OCR_SOURCES | {"document-ocr": (build["revision"], inputs[source],
                                           f'https://github.com/SecPal/secpal/blob/{build["revision"]}/{source}')}


def capture(directory, linux_x64, *, work_revision=None, ocr=False):
    root = directory / "evidence"
    shipped = {key.removeprefix("./"): value for key, value in
               checksums((root / "shipped.sha256").read_text()).items()}
    libraries = checksums((root / "runtime-libs.sha256").read_text())
    stage = directory / "ocr"
    extra = checksums((stage / "shipped.sha256").read_text()) if ocr else None
    sha1 = inspect_runtime(directory / "runtime.tar", shipped, linux_x64, libraries,
                           work_revision=work_revision, ocr_files=extra)
    return {**({"ocr": ocr_evidence(stage)} if ocr else {}),
            "runtime_debs": checksums((root / "runtime-debs.sha256").read_text()),
            "runtime_libraries": libraries,
            "static_archives": checksums((root / "static.sha256").read_text()),
            "sha1": sha1, "files": {path: shipped[path] for path in VALIDATOR_FILES} | SODIUM_FILES | (extra or {}),
            "archives": checksums((root / "packages.sha256").read_text()),
            "installed": (root / "installed").read_text(),
            "indexes": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in root.glob("*.InRelease")}}


RUNTIME_PACKAGES = {
    "base-files", "ca-certificates", "gcc-16-base", "libc6", "libgcc-s1", "libicu78", "libssl3t64",
    "libstdc++6", "libzstd1", "openssl", "openssl-provider-legacy", "tzdata", "tzdata-legacy", "zlib1g",
}


def verify_runtime_root(native, sbom, *, vendor=False):
    # The Debian controls must cover exactly the new OS and the separately
    # staged JPEG packages. The snapshot's locked builder used the same libc.
    packages = [(c["name"], c["version"]) for c in sbom["components"]
                if c.get("purl", "").startswith("pkg:deb/ubuntu/")]
    if Counter(name for name, _ in packages) != Counter(RUNTIME_PACKAGES | set(JPEG)):
        raise ValueError("Unexpected Ubuntu runtime inventory")
    versions = dict(packages)
    expected = {f"{name}_{versions[name]}_{'all' if name in ('ca-certificates', 'tzdata', 'tzdata-legacy') else 'amd64'}.deb"
                for name in RUNTIME_PACKAGES}
    debs = native["runtime_debs"]
    if set(debs) != expected or not all(re.fullmatch(SHA, sha) for sha in debs.values()):
        raise ValueError("Incomplete Ubuntu runtime archives")
    libc = f"libc6_{versions['libc6']}_amd64.deb"
    if native["archives"].get("/var/cache/apt/archives/" + libc) != debs[libc]:
        raise ValueError("Different libc6 archive in builder and runtime")
    if vendor:
        # Unmodified archive identities from the reviewed Chisel manifest.
        stock = "".join(sorted(f"{sha}  {name}\n" for name, sha in debs.items() if name != libc))
        if hashlib.sha256(stock.encode()).hexdigest() != "2f005a01f4dfab9d46965eaca46b7fce802bc0cfc76ad7d5ad92c9d56c667ba0":
            raise ValueError("Different Chiseled package set")
    libraries = native["runtime_libraries"]
    required = {"usr/lib/x86_64-linux-gnu/" + name for name in ("libc.so.6", "ld-linux-x86-64.so.2")}
    if not required <= libraries.keys() or not all(
            path.startswith(("usr/lib/", "usr/lib64/")) and path not in OWNERS and re.fullmatch(SHA, sha)
            for path, sha in libraries.items()):
        raise ValueError("Incomplete runtime library evidence")


def verify_snapshot(native, recipe):
    archives = "".join(sorted(f"{value}  {path}\n" for path, value in native["archives"].items()))
    for key, payload in (("installed", native["installed"]), ("archives", archives)):
        expected, = re.findall(rf"^{key}_sha256=([0-9a-f]{{64}})$", recipe, re.M)
        if hashlib.sha256(payload.encode()).hexdigest() != expected:
            raise ValueError(f"Different validator {key} inventory")


# Record-effective-build measures the sorted sha256sum lines for every
# regular file installed by linux-libc-dev. Bind that measurement to the
# exact amd64 archive, including when replaying the previous snapshot.
HEADER_PAYLOADS = {
    ("7.0.0-48.48", "64efe5fc30d7de3e67d9cd84d93a892c1b50cd2deeba68801043a2019f463d80"):
        "579d104ddb5365ae40e7f13a3279ea9f1f4f36c39fbdb4250acf07773bee4f62",
    ("7.0.0-56.56", "5faba1c2c01d397b6cd1bf274827f2061bf8e2053c77f0c7858c5f9b331a4141"):
        "f7fbe18e7dd9a14191496a84887c714769f5a3dc9a1f383506ff39d44db3da8a",
}


def verify_headers(archives, headers):
    version = headers["version"]
    archive = archives.get(f"/var/cache/apt/archives/linux-libc-dev_{version}_amd64.deb")
    expected = HEADER_PAYLOADS.get((version, archive))
    if not expected or headers["payload_sha256"] != expected:
        raise ValueError("Unverified Linux header archive or payload")


def static_zlib(native, installed, runtime, recipe):
    version = installed["zlib1g-dev"]
    shared, = [c["version"] for c in runtime["components"] if c["name"] == "zlib1g"]
    if (version != installed["zlib1g"] or version != shared
            or native["static_archives"] != {LIBZ: LIBZ_SHA256}):
        raise ValueError("Different static and shared zlib inputs")
    snapshot, = re.findall(r"^snapshot=(\d{8}T\d{6}Z)$", recipe, re.M)
    archive = "zlib1g-dev_" + version.replace(":", "%3a") + "_amd64.deb"
    digest = native["archives"]["/var/cache/apt/archives/" + archive]
    filename = "zlib1g-dev_" + version.split(":")[-1] + "_amd64.deb"
    return version, digest, f"https://snapshot.ubuntu.com/ubuntu/{snapshot}/pool/main/z/zlib/{filename}"


def bindings(build, read, archived=None):
    native = build["native"]
    if ("scripts/guard-page.c" in build["inputs"]) != (archived is None):
        raise ValueError("Unexpected native build profile")
    owners = OWNERS if archived is None else LEGACY_OWNERS | archived
    ocr = build.get("qualification") == "document-ocr"
    if ocr and archived is not None:
        raise ValueError("Unexpected archived OCR profile")
    if ocr != ("ocr" in native) or ocr != ("ocr-builder" in build["stages"]):
        raise ValueError("Wrong OCR build profile")
    if ocr:
        owners = owners | OCR_FILES
    if set(native["files"]) != set(owners) or any(not re.fullmatch(SHA, value) for value in native["files"].values()):
        raise ValueError("Incomplete native file evidence")
    if set(native["sha1"]) != set(owners) or any(not re.fullmatch("[0-9a-f]{40}", h) for h in native["sha1"].values()):
        raise ValueError("Missing SPDX file checksum")
    recipe = read("scripts/install-validator-dependencies")
    verify_snapshot(native, recipe)
    indexes = {suite + ".InRelease": sha for suite, sha in
               re.findall(r"^  \[(resolute(?:-updates|-security)?)\]=([0-9a-f]{64})$", recipe, re.M)}
    if len(indexes) != 3 or native["indexes"] != indexes:
        raise ValueError("Unexpected Ubuntu release evidence")
    installed = {}
    for line in native["installed"].splitlines():
        name, version, arch = line.split("\t")
        if arch not in {"amd64", "all"} or name in installed or not version:
            raise ValueError("Invalid package architecture or version")
        installed[name] = version
    validator = build["stages"]["guard-validator"]
    packages = {c["name"]: c["version"] for c in validator["sbom"]["components"]
                if c.get("purl", "").startswith("pkg:deb/ubuntu/")}
    if installed != packages or installed["linux-libc-dev"] != validator["linux_headers"]["version"]:
        raise ValueError("Validator inventory does not match installed packages")
    archives = native["archives"]
    if not archives or any(not re.fullmatch(SHA, sha) or not path.endswith(".deb")
                           for path, sha in archives.items()):
        raise ValueError("Invalid Ubuntu package checksums")
    verify_headers(archives, validator["linux_headers"])
    sources = {"guard-validator": (build["revision"], build["inputs"]["scripts/guard-validator.c"],
                                    f'https://github.com/SecPal/secpal/blob/{build["revision"]}/scripts/guard-validator.c')}
    if archived is None:
        if not installed.get("make"):
            raise ValueError("Missing renderer build tool")
        if any(native["files"][path] != value for path, value in PAGE_NOTICES.items()):
            raise ValueError("Review changed renderer notices")
        sources["guard-page"] = (build["revision"], build["inputs"]["scripts/guard-page.c"],
                                 f'https://github.com/SecPal/secpal/blob/{build["revision"]}/scripts/guard-page.c')
        sources.update(page_sources(read("scripts/build-guard-page")))
        sources["zlib"] = static_zlib(native, installed, build["runtime"]["sbom"], recipe)
    if ocr:
        builder = build["stages"]["ocr-builder"]
        packages = [(c["name"], c["version"]) for c in builder["sbom"]["components"]
                    if c.get("purl", "").startswith("pkg:deb/ubuntu/")]
        if Counter(packages) != Counter(installed.items()) or not {"cmake", "make", "g++", "binutils"} <= installed.keys():
            raise ValueError("Different OCR toolchain")
        sources.update(ocr_sources(build))
    for pkg in JPEG:
        archive, = [name for name in archives if Path(name).name == f"{pkg}_{installed[pkg]}_amd64.deb"]
        sources[pkg] = (installed[pkg], archives[archive], archive)
    lock = ("packages.work-qualification.lock.json" if "src/SecPal/packages.work-qualification.lock.json" in build["inputs"]
            else "packages.lock.json")
    dependency = json.loads(read("src/SecPal/" + lock))["dependencies"]["net11.0"]["libsodium"]
    if ("libsodium/" + dependency["resolved"] != SODIUM or dependency["contentHash"] != CONTENT_HASH
            or any(native["files"][path] != value for path, value in SODIUM_FILES.items())):
        raise ValueError("Different libsodium package or payload")
    sources["libsodium"] = (dependency["resolved"], NUPKG_SHA256,
                            "https://api.nuget.org/v3-flatcontainer/" + SODIUM + "/libsodium." +
                            dependency["resolved"] + ".nupkg")
    return sources


def file_origin(build, path, source):
    _, checksum, location = source
    origin = f"Source {location} SHA256 {checksum}"
    if path in {PAGE, "app/guard-validator"} and "scripts/guard-confinement.h" in build["inputs"]:
        headers = ["guard-confinement.h"] + (["guard-png.h"] if path == PAGE else [])
        return origin + "".join(f'; scripts/{name} SHA256 {build["inputs"]["scripts/" + name]}' for name in headers)
    if path == OCR:
        return origin + "".join(f'; {name} SHA256 {build["inputs"][name]}' for name in OCR_INPUTS
                                if name != "scripts/document-ocr.c")
    if path == NOTICES + "NOTICE":
        return f'Generated by scripts/build-guard-page SHA256 {build["inputs"]["scripts/build-guard-page"]}'
    if path == "app/JPEG-NOTICE" or path.startswith("var/lib/dpkg/status.d/"):
        script = "scripts/stage-validator"
        generated = (f'Generated by https://github.com/SecPal/secpal/blob/{build["revision"]}/{script} '
                     f'SHA256 {build["inputs"][script]}')
        return generated if path == "app/JPEG-NOTICE" else f"{generated} from {origin}"
    return origin


def verification_code(hashes):
    # SPDX 2.3 section 7.9 uses the sorted SHA1 values of the delivered files.
    return hashlib.sha1("".join(sorted(hashes)).encode("ascii"), usedforsecurity=False).hexdigest()


def file_relationship(path, package, file_id, paths=OWNERS):
    # Only the source builds are completely represented here. The other
    # packages are the origin of a subset of files selected from their archives.
    if paths[path] not in (*JPEG, "libsodium"):
        return dict(spdxElementId=package, relationshipType="CONTAINS", relatedSpdxElement=file_id)
    if path == "app/JPEG-NOTICE":
        kind = "DOCUMENTATION_OF"
    elif path.startswith("var/lib/dpkg/status.d/"):
        kind = "GENERATED_FROM"
    else:
        kind = "EXPANDED_FROM_ARCHIVE"
    return dict(spdxElementId=file_id, relationshipType=kind, relatedSpdxElement=package)


def source_purl(name, version):
    return f"pkg:generic/{name}@{quote(version, safe='')}"


ARCHIVED_RECIPE = "f97b03481b49bb5ca411a642ed778942f2c2a1c353c3853ce8a3a413bc9dad43"


def archived_component(build, document, archived):
    # Frozen metadata only. Bind each recipe checksum to its source identity
    # without loading an obsolete builder. The caller checks every SPDX field.
    name, = set(archived.values())
    pkg, = [p for p in document["packages"] if p["name"] == name]
    recipe, = [sha for path, sha in build["inputs"].items()
               if hashlib.sha256(path.encode()).hexdigest() == ARCHIVED_RECIPE]
    facts = [recipe, pkg["versionInfo"], pkg["sourceInfo"], pkg["downloadLocation"]]
    if any("\n" in fact for fact in facts) or hashlib.sha256(("\n".join(facts) + "\n").encode()).hexdigest() not in {
            "729717240115a4483814d50b26823a9f77ebe1ae17d7675b97d9e7f49781a0be",
            "cb6749b21d14adc060904da7ddabe54f81e02ecca2f72064cfc73d9b086982bc",
            "9dc2b02f2b83c7ec6c210eca759724efcd0b6bdd6f03981048c8c01e98bb4fb3",
            "04115f7569b3151c533ef26fcd02e18e9a05bc736a54555bd898a0933aad1df0"}:
        raise ValueError("Unexpected archived source binding")
    notices = {f["fileName"][2:]: f["licenseInfoInFiles"] for f in document["files"]
               if f["fileName"][2:] in archived}
    texts = {path: build["native"]["files"][path] for path in archived if "/share/" in path}
    if hashlib.sha256(json.dumps([notices, texts], sort_keys=True).encode()).hexdigest() != (
            "4a4b01c2f4bb607d5450b1e44af32ab9a8df407bdcaf149f291d7b6ad43a8043"):
        raise ValueError("Different archived notices")
    return name, (facts[1], facts[2].removeprefix("Source SHA256 "), facts[3]), notices


def spdx_records(build, document, read, *, page=True):
    paths, licenses, notices = OWNERS, LICENSES, FILE_NOTICES
    if page:
        sources = bindings(build, read)
        if "document-ocr" in sources:
            paths = paths | OCR_FILES
    else:
        archived = archived_sources(document)
        sources = bindings(build, read, archived)
        name, source, extra = archived_component(build, document, archived)
        sources[name] = source
        paths, licenses, notices = LEGACY_OWNERS | archived, LICENSES | {name: "Apache-2.0"}, FILE_NOTICES | extra
    owners = {}
    additions = []
    links = []
    for name, (version, checksum, location) in sources.items():
        if name in (*JPEG, "libsodium"):
            package, = [p for p in document["packages"] if p["name"] == name and p["versionInfo"] == version]
            if package.get("filesAnalyzed") is not False or "packageVerificationCode" in package:
                raise ValueError("Unexpected file analysis for an upstream archive")
            identifier = package["SPDXID"]
        else:
            identifier = "SPDXRef-SourceBuild-" + name
            code = verification_code(build["native"]["sha1"][path] for path, owner in paths.items() if owner == name)
            source_info = f"Source SHA256 {checksum}"
            if name == "zlib":
                source_info = f"Ubuntu zlib1g-dev SHA256 {checksum}; {LIBZ} SHA256 {LIBZ_SHA256}"
            elif name in OCR_STATIC:
                path = OCR_STATIC[name]
                source_info += f'; {path} SHA256 {build["native"]["ocr"]["archives"][path]}'
            additions.append(dict(SPDXID=identifier, name=name, versionInfo=version, filesAnalyzed=True,
                                  packageVerificationCode=dict(packageVerificationCodeValue=code),
                                  licenseInfoFromFiles=package_notices(name, paths, notices), licenseConcluded=licenses[name],
                                  copyrightText=("2026 SecPal Contributors" if name in ("guard-validator", "guard-page", "document-ocr")
                                                 else "NOASSERTION"),
                                  downloadLocation=location, licenseDeclared=licenses[name],
                                  sourceInfo=source_info,
                                  externalRefs=[dict(referenceCategory="PACKAGE-MANAGER", referenceType="purl",
                                                     referenceLocator=source_purl(name, version))]))
            links.append(dict(spdxElementId="SPDXRef-DOCUMENT", relationshipType="DESCRIBES",
                              relatedSpdxElement=identifier))
        owners[name] = identifier
    if "guard-page" in owners:
        for name in PAGE_LINKS:
            links.append(dict(spdxElementId=owners["guard-page"], relationshipType="STATIC_LINK",
                              relatedSpdxElement=owners[name]))
    if "document-ocr" in owners:
        for name in OCR_SOURCES:
            links.append(dict(spdxElementId=owners["document-ocr"], relatedSpdxElement=owners[name],
                              relationshipType="STATIC_LINK" if name in OCR_LINKS else "DEPENDS_ON"))
    files = []
    for path, owner in paths.items():
        file_id = "SPDXRef-Delivered-" + hashlib.sha256(path.encode()).hexdigest()
        files.append(dict(SPDXID=file_id, fileName="./" + path,
                          checksums=[dict(algorithm="SHA1", checksumValue=build["native"]["sha1"][path]),
                                     dict(algorithm="SHA256", checksumValue=build["native"]["files"][path])],
                          licenseInfoInFiles=notices.get(path, ["NOASSERTION"]),
                          licenseConcluded=FILE_LICENSES.get(path, licenses[owner]),
                          copyrightText=("2026 SecPal Contributors" if path == "app/guard-validator" else "NOASSERTION"),
                          comment=file_origin(build, path, sources[owner])))
        links.append(file_relationship(path, owners[owner], file_id, paths))
        if path == OCR_NOTICE + "tessdata_fast":
            links.append(dict(spdxElementId=file_id, relationshipType="DOCUMENTATION_OF",
                              relatedSpdxElement=owners["tesseract-ocr-eng"]))
    return {"packages": additions, "files": files, "relationships": links}


def package_version(pkg):
    """Trivy splits the Debian revision in direct image scans and joins it in SBOM scans."""
    epoch = pkg.get("Epoch", 0)
    release = pkg.get("Release", "")
    if type(epoch) is not int or epoch < 0 or not isinstance(release, str):
        raise ValueError("Invalid package epoch or release")
    version = pkg["Version"]
    if release:
        version += "-" + release
    return f"{epoch}:{version}" if epoch else version


def package_identities(scan, *, references=False):
    for row in scan["Results"]:
        for pkg in row.get("Packages") or []:
            identity = row["Type"], pkg["Name"], package_version(pkg), pkg["Identifier"]["PURL"]
            yield (*identity, pkg["Identifier"]["BOMRef"]) if references else identity


def archived_sources(document):
    # Pre-renderer publications also shipped one external source build. Only
    # accept its exact archived name and file set, and keep reporting every
    # file and package in assessments of those immutable images.
    owner, = [pkg["name"] for pkg in document["packages"]
              if pkg["SPDXID"].startswith("SPDXRef-SourceBuild-") and pkg["name"] != "guard-validator"]
    ids = {link["relatedSpdxElement"] for link in document["relationships"]
           if link["spdxElementId"] == "SPDXRef-SourceBuild-" + owner and link["relationshipType"] == "CONTAINS"}
    paths = sorted(f["fileName"].removeprefix("./") for f in document["files"] if f["SPDXID"] in ids)
    if hashlib.sha256(("\n".join([owner, *paths]) + "\n").encode()).hexdigest() != (
            "7f2d17ef64aea5688fa160da6c3c540812ec4009776ded562c84315c2cc2be0e"):
        raise ValueError("Unexpected archived source inventory")
    return dict.fromkeys(paths, owner)


def inventory(document, scan, *, page=True, ocr=False):
    """Report source builds even when the scanner cannot resolve generic packages."""
    assessed = set(package_identities(scan))
    result = {}
    packages = document["packages"]
    owners = OWNERS if page else LEGACY_OWNERS | archived_sources(document)
    if ocr:
        if not page:
            raise ValueError("Unexpected archived OCR profile")
        owners = owners | OCR_FILES
    for owner in sorted(set(owners.values())):
        package, = [pkg for pkg in packages if pkg["name"] == owner]
        version = package["versionInfo"]
        purl, = [ref["referenceLocator"] for ref in package["externalRefs"] if ref["referenceType"] == "purl"]
        if owner in JPEG:
            expected = f"pkg:deb/ubuntu/{owner}@{version}?arch=amd64&distro=ubuntu-26.04"
        elif owner == "libsodium":
            expected = f"pkg:nuget/{owner}@{version}"
        else:
            expected = source_purl(owner, version)
        kind = "ubuntu" if owner in JPEG else "dotnet-core" if owner == "libsodium" else "generic"
        present = (kind, owner, version, purl) in assessed
        if purl != expected or (owner in (*JPEG, "libsodium") and not present):
            raise ValueError(f"Different or missing native package {owner}")
        files = {}
        for path, name in owners.items():
            if name != owner:
                continue
            entry, = [f for f in document["files"] if f["fileName"] == "./" + path]
            link = file_relationship(path, package["SPDXID"], entry["SPDXID"], owners)
            digest, = [c["checksumValue"] for c in entry["checksums"] if c["algorithm"] == "SHA256"]
            if document["relationships"].count(link) != 1 or not re.fullmatch(SHA, digest):
                raise ValueError("Missing SPDX file binding")
            files[path] = digest
        result[owner] = dict(purl=purl, files=files, in_scanner_inventory=present)
    return result


def component_identity(component):
    kind, = [prop["value"] for prop in component["properties"] if prop["name"] == "aquasecurity:trivy:PkgType"]
    return kind, component["name"], component["version"], component["purl"]


def verify_runtime_packages(sbom, document, scan=None, *, page=True, ocr=False):
    builds = {"guard-validator", "guard-page", *PAGE_LINKS} if page else {"guard-validator", *archived_sources(document).values()}
    if ocr:
        if not page:
            raise ValueError("Unexpected archived OCR profile")
        builds.update(OCR_FILES.values())
    identities = [component_identity(c) for c in sbom["components"] if c.get("purl")]
    expected = Counter(item[1:] for item in identities)
    source_builds = set()
    actual = Counter()
    for package in document["packages"]:
        name = package["name"]
        for ref in package.get("externalRefs", []):
            if ref["referenceType"] != "purl":
                continue
            version, purl = package["versionInfo"], ref["referenceLocator"]
            if name in builds:
                if purl != source_purl(name, version):
                    raise ValueError("Unexpected source build identifier")
                source_builds.add(purl)
            else:
                actual[name, version, purl] += 1
    if not expected or actual != expected:
        raise ValueError("Runtime and SPDX package inventories differ")
    if scan is not None:
        scanned = Counter(item for item in package_identities(scan) if item[-1] not in source_builds)
        if scanned != Counter(identities):
            raise ValueError("Incomplete SPDX scanner inventory")


def verify(build, document, read, *, page=True):
    ocr = build.get("qualification") == "document-ocr"
    verify_runtime_packages(build["runtime"]["sbom"], document, page=page, ocr=ocr)
    records_by_type = spdx_records(build, document, read, page=page)
    delivered = {entry["SPDXID"] for entry in records_by_type["files"]}
    if ocr:
        for name in set(OCR_FILES.values()):
            if sum(p["name"] == name for p in document["packages"]) != 1:
                raise ValueError("Missing or duplicate OCR package")
    for link in document["relationships"]:
        if (link["spdxElementId"] == "SPDXRef-SourceBuild-document-ocr"
                and link not in records_by_type["relationships"]):
            raise ValueError("Unexpected OCR relationship")
        if (link["relationshipType"] == "STATIC_LINK" and link["spdxElementId"] == "SPDXRef-SourceBuild-guard-page"
                and link not in records_by_type["relationships"]):
            raise ValueError("Unexpected static renderer dependency")
        if (link["relationshipType"] in {"CONTAINS", "CONTAINED_BY"}
                and delivered.intersection((link["spdxElementId"], link["relatedSpdxElement"]))
                and link not in records_by_type["relationships"]):
            raise ValueError("Contradictory delivered file membership")
    for key, records in records_by_type.items():
        if any(document[key].count(item) != 1 for item in records):
            raise ValueError(f"Missing or ambiguous native SPDX {key}")
    names = [entry["fileName"] for entry in document["files"]]
    if any(names.count(entry["fileName"]) != 1 for entry in records_by_type["files"]):
        raise ValueError("Unexpected native SPDX file count")


if __name__ == "__main__":
    build = json.loads(Path(sys.argv[1]).read_bytes())
    document = json.load(sys.stdin)
    for key, records in spdx_records(build, document, lambda path: Path(path).read_text()).items():
        document.setdefault(key, []).extend(records)
    verify(build, document, lambda path: Path(path).read_text())
    print(json.dumps(document))
