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

JPEG = ("libjpeg-turbo-progs", "libjpeg-turbo8")
QPDF = "opt/secpal/qpdf/"
OWNERS = {
    "app/guard-validator": "guard-validator",
    QPDF + "bin/qpdf": "qpdf",
    QPDF + "lib/libqpdf.so.30": "qpdf",
    QPDF + "share/qpdf/COPYING": "qpdf",
    QPDF + "share/qpdf/NOTICE.md": "qpdf",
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
VALIDATOR_FILES = set(OWNERS)
OWNERS.update(dict.fromkeys(SODIUM_FILES, "libsodium"))
SECRETS = {"secrets/runtime", "secrets/migration"}
LICENSES = {"libsodium": "ISC", "guard-validator": "AGPL-3.0-or-later", "qpdf": "Apache-2.0",
            JPEG[0]: "IJG AND BSD-3-Clause AND Zlib", JPEG[1]: "IJG AND BSD-3-Clause AND Zlib"}
FILE_LICENSES = {
    # djpeg includes the NTP-licensed rdcolmap.c color map reader.
    "usr/bin/djpeg": LICENSES[JPEG[0]] + " AND NTP",
    "app/JPEG-NOTICE": "IJG",
    **{f"usr/share/doc/{pkg}/copyright": "NOASSERTION" for pkg in JPEG},
    **{f"var/lib/dpkg/status.d/{pkg}": "NOASSERTION" for pkg in JPEG},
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


def inspect_runtime(archive, shipped, linux_x64):
    if set(shipped) != VALIDATOR_FILES | SECRETS:
        raise ValueError("Incomplete validator payload")
    sha1 = {}
    with tarfile.open(archive) as image:
        files = {f.name.removeprefix("./"): f for f in image if not f.isdir()}
        for name, checksum in (shipped | SODIUM_FILES).items():
            entry = files.get(name)
            if (not entry or not entry.isfile() or not entry.size and name not in SECRETS
                    or name in SECRETS and entry.size
                    or hashlib.file_digest(image.extractfile(entry), "sha256").hexdigest() != checksum):
                raise ValueError(f"Different or missing delivered file {name}")
            # SPDX 2.3 requires SHA1 in addition to the verified SHA256.
            if name in OWNERS:
                sha1[name] = hashlib.file_digest(image.extractfile(entry), lambda: hashlib.sha1(usedforsecurity=False)).hexdigest()
        for path, entry in files.items():
            if path in OWNERS:
                continue
            if (path.startswith((QPDF, "usr/include/", "usr/share/dotnet/sdk/", "secrets/")) and path not in SECRETS
                    or path.startswith(("bin/", "sbin/", "usr/bin/", "usr/sbin/")) and
                    Path(path).name in {"sh", "ash", "bash", "dash", "busybox", "apt", "apt-get", "dpkg",
                                        "apk", "gcc", "cc", "g++", "clang", "make", "cjpeg", "perl", "python3"}):
                raise ValueError(f"Unexpected runtime file {path}")
            if path.startswith("app/") and (not entry.isfile() or image.extractfile(entry).read(4) == b"\x7fELF"):
                raise ValueError(f"Unexpected application binary or link {path}")
        deps = json.load(image.extractfile(files["app/SecPal.deps.json"]))
        linux_x64(deps, {f[4:] for f in files if f.startswith("app/") and f not in VALIDATOR_FILES})
    return sha1


def capture(directory, linux_x64):
    root = directory / "evidence"
    shipped = {key.removeprefix("./"): value for key, value in
               checksums((root / "shipped.sha256").read_text()).items()}
    sha1 = inspect_runtime(directory / "runtime.tar", shipped, linux_x64)
    return {"sha1": sha1, "files": {path: shipped[path] for path in VALIDATOR_FILES} | SODIUM_FILES,
            "archives": checksums((root / "packages.sha256").read_text()),
            "installed": (root / "installed").read_text(),
            "indexes": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in root.glob("*.InRelease")}}


def verify_snapshot(native, recipe):
    archives = "".join(sorted(f"{value}  {path}\n" for path, value in native["archives"].items()))
    for key, payload in (("installed", native["installed"]), ("archives", archives)):
        expected, = re.findall(rf"^{key}_sha256=([0-9a-f]{{64}})$", recipe, re.M)
        if hashlib.sha256(payload.encode()).hexdigest() != expected:
            raise ValueError(f"Different validator {key} inventory")


def bindings(build, read):
    native = build["native"]
    if set(native["files"]) != set(OWNERS) or any(not re.fullmatch(SHA, value) for value in native["files"].values()):
        raise ValueError("Incomplete native file evidence")
    if set(native["sha1"]) != set(OWNERS) or any(not re.fullmatch("[0-9a-f]{40}", h) for h in native["sha1"].values()):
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
    if (installed != packages or installed["linux-libc-dev"] != validator["linux_headers"]["version"]
            or not re.fullmatch(SHA, validator["linux_headers"]["payload_sha256"])):
        raise ValueError("Validator inventory does not match installed packages")
    archives = native["archives"]
    if not archives or any(not re.fullmatch(SHA, sha) or not path.endswith(".deb")
                           for path, sha in archives.items()):
        raise ValueError("Invalid Ubuntu package checksums")
    sources = {"guard-validator": (build["revision"], build["inputs"]["scripts/guard-validator.c"],
                                    f'https://github.com/SecPal/secpal/blob/{build["revision"]}/scripts/guard-validator.c')}
    script = read("scripts/build-guard-pdf-validator")
    version, = re.findall(r"^version=([0-9.]+)$", script, re.M)
    digest, = re.findall(r"^digest=([0-9a-f]{64})$", script, re.M)
    sources["qpdf"] = (version, digest, f"https://codeload.github.com/qpdf/qpdf/tar.gz/refs/tags/v{version}")
    for pkg in JPEG:
        archive, = [name for name in archives if Path(name).name == f"{pkg}_{installed[pkg]}_amd64.deb"]
        sources[pkg] = (installed[pkg], archives[archive], archive)
    dependency = json.loads(read("src/SecPal/packages.lock.json"))["dependencies"]["net11.0"]["libsodium"]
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
    if path == "app/JPEG-NOTICE" or path.startswith("var/lib/dpkg/status.d/"):
        script = "scripts/stage-validator"
        generated = (f'Generated by https://github.com/SecPal/secpal/blob/{build["revision"]}/{script} '
                     f'SHA256 {build["inputs"][script]}')
        return generated if path == "app/JPEG-NOTICE" else f"{generated} from {origin}"
    return origin


def spdx_records(build, document, read):
    sources = bindings(build, read)
    owners = {}
    additions = []
    links = []
    for name, (version, checksum, location) in sources.items():
        if name in (*JPEG, "libsodium"):
            package, = [p for p in document["packages"] if p["name"] == name and p["versionInfo"] == version]
            identifier = package["SPDXID"]
        else:
            identifier = "SPDXRef-SourceBuild-" + name
            additions.append(dict(SPDXID=identifier, name=name, versionInfo=version, filesAnalyzed=False,
                                  downloadLocation=location, licenseDeclared=LICENSES[name],
                                  sourceInfo=f"Source SHA256 {checksum}",
                                  externalRefs=[dict(referenceCategory="PACKAGE-MANAGER", referenceType="purl",
                                                     referenceLocator=f"pkg:generic/{name}@{version}")]))
            links.append(dict(spdxElementId="SPDXRef-DOCUMENT", relationshipType="DESCRIBES",
                              relatedSpdxElement=identifier))
        owners[name] = identifier
    files = []
    for path, owner in OWNERS.items():
        file_id = "SPDXRef-Delivered-" + hashlib.sha256(path.encode()).hexdigest()
        files.append(dict(SPDXID=file_id, fileName="./" + path,
                          checksums=[dict(algorithm="SHA1", checksumValue=build["native"]["sha1"][path]),
                                     dict(algorithm="SHA256", checksumValue=build["native"]["files"][path])],
                          licenseConcluded=FILE_LICENSES.get(path, LICENSES[owner]),
                          copyrightText="2026 SecPal Contributors" if owner == "guard-validator" else "NOASSERTION",
                          comment=file_origin(build, path, sources[owner])))
        links.append(dict(spdxElementId=owners[owner], relationshipType="CONTAINS", relatedSpdxElement=file_id))
    return {"packages": additions, "files": files, "relationships": links}


def package_identities(scan, *, references=False):
    """Trivy splits the Debian revision in direct image scans and joins it in SBOM scans."""
    for row in scan["Results"]:
        for pkg in row.get("Packages") or []:
            epoch = pkg.get("Epoch", 0)
            release = pkg.get("Release", "")
            if type(epoch) is not int or epoch < 0 or not isinstance(release, str):
                raise ValueError("Invalid package epoch or release")
            version = pkg["Version"]
            if release:
                version += "-" + release
            if epoch:
                version = f"{epoch}:{version}"
            identity = row["Type"], pkg["Name"].lower(), version, pkg["Identifier"]["PURL"]
            yield (*identity, pkg["Identifier"]["BOMRef"]) if references else identity


def inventory(document, scan):
    """Report source builds even when the scanner cannot resolve generic packages."""
    assessed = set(package_identities(scan))
    result = {}
    packages = document["packages"]
    for owner in sorted(set(OWNERS.values())):
        package, = [pkg for pkg in packages if pkg["name"] == owner]
        version = package["versionInfo"]
        purl, = [ref["referenceLocator"] for ref in package["externalRefs"] if ref["referenceType"] == "purl"]
        if owner in JPEG:
            expected = f"pkg:deb/ubuntu/{owner}@{version}?arch=amd64&distro=ubuntu-26.04"
        elif owner == "libsodium":
            expected = f"pkg:nuget/{owner}@{version}"
        else:
            expected = f"pkg:generic/{owner}@{version}"
        kind = "ubuntu" if owner in JPEG else "dotnet-core" if owner == "libsodium" else "generic"
        present = (kind, owner, version, purl) in assessed
        if purl != expected or (owner in (*JPEG, "libsodium") and not present):
            raise ValueError(f"Different or missing native package {owner}")
        files = {}
        for path, name in OWNERS.items():
            if name != owner:
                continue
            entry, = [f for f in document["files"] if f["fileName"] == "./" + path]
            link = dict(spdxElementId=package["SPDXID"], relationshipType="CONTAINS",
                        relatedSpdxElement=entry["SPDXID"])
            digest, = [c["checksumValue"] for c in entry["checksums"] if c["algorithm"] == "SHA256"]
            if document["relationships"].count(link) != 1 or not re.fullmatch(SHA, digest):
                raise ValueError("Missing SPDX file binding")
            files[path] = digest
        result[owner] = dict(purl=purl, files=files, in_scanner_inventory=present)
    return result


def verify_runtime_packages(sbom, document, scan=None):
    expected = Counter(c["purl"] for c in sbom["components"] if c.get("purl"))
    source_builds = {f'pkg:generic/{p["name"]}@{p["versionInfo"]}' for p in document["packages"]
                     if p["name"] in ("guard-validator", "qpdf")}
    actual = Counter(ref["referenceLocator"] for p in document["packages"]
                     for ref in p.get("externalRefs", []) if ref["referenceType"] == "purl")
    if not expected or actual != expected + Counter(source_builds):
        raise ValueError("Runtime and SPDX package inventories differ")
    if scan is not None:
        scanned = Counter(purl for _, _, _, purl in package_identities(scan) if purl not in source_builds)
        if scanned != expected:
            raise ValueError("Incomplete SPDX scanner inventory")


def verify(build, document, read):
    verify_runtime_packages(build["runtime"]["sbom"], document)
    for key, records in spdx_records(build, document, read).items():
        if any(document[key].count(item) != 1 for item in records):
            raise ValueError(f"Missing or ambiguous native SPDX {key}")
    names = [entry["fileName"] for entry in document["files"]]
    if any(names.count("./" + path) != 1 for path in OWNERS):
        raise ValueError("Unexpected native SPDX file count")


if __name__ == "__main__":
    build = json.loads(Path(sys.argv[1]).read_bytes())
    document = json.load(sys.stdin)
    for key, records in spdx_records(build, document, lambda path: Path(path).read_text()).items():
        document.setdefault(key, []).extend(records)
    verify(build, document, lambda path: Path(path).read_text())
    print(json.dumps(document))
