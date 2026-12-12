#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bind effective-stage inventories to a protected product build."""

import hashlib
import json
from pathlib import Path
import re
import sys

STAGES = ("web", "backend", "guard-validator")
TARGETS = tuple(f"effective-{stage}" for stage in STAGES)
CHECKED_INPUTS = {
    "Dockerfile": "Dockerfile",
    "docker-bake.hcl": "docker-bake.hcl",
    "web/pnpm-lock.yaml": "pnpm-lock.yaml",
    "src/SecPal/packages.lock.json": "packages.lock.json",
}
# The Dockerfile runs the pinned installer, which checks the archive against the recipe's SHA-256.
PNPM_ARCHIVE = "artifacts/pnpm-release/pnpm-linux-x64-musl.tar.gz"
INPUTS = (*CHECKED_INPUTS, PNPM_ARCHIVE)
DIGEST = r"sha256:[0-9a-f]{64}"


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def base_images(dockerfile):
    sources = [line.split()[1:] for line in dockerfile.read_text().splitlines()
               if line.split() and line.split()[0].upper() == "FROM"]
    if (len(sources) != 5 or [parts[1:] for parts in sources] !=
            [["AS", "web"], ["AS", "backend"], ["AS", "runtime"], ["AS", "guard-validator"], []]
            or [parts[0] for parts in sources[3:]] != ["runtime", "runtime"]):
        raise ValueError("The effective scan does not cover this Dockerfile stage graph")
    bases = [parts[0] for parts in sources[:3]]
    if any(not re.fullmatch(r"[^@\s]+@" + DIGEST, base) for base in bases):
        raise ValueError("An effective build base lacks an immutable digest")
    return bases


def resolved_packages(data):
    return {(row["Type"], package["Name"].lower(), package["Version"])
            for row in data["Results"] for package in row.get("Packages") or []}


def package_scan(data, identity, stage):
    metadata = data["Metadata"]
    os = metadata.get("OS") or {}
    if (metadata.get("ImageID") != identity or not os.get("Family") or os.get("EOSL") or os.get("Eosl")
            or not any(row.get("Class") == "os-pkgs" and row.get("Packages") for row in data["Results"])):
        raise ValueError(f"Missing effective {stage} image identity or OS inventory")
    if stage == "web" and not any(row.get("Type") == "node-pkg" and row.get("Packages") for row in data["Results"]):
        raise ValueError("Missing effective frontend language inventory")
    return resolved_packages(data)


def record(directory, revision):
    inputs = {path: digest(Path(path)) for path in INPUTS}
    stages = {}
    for stage in STAGES:
        sbom = json.loads((directory / f"{stage}.json").read_bytes())
        image = json.loads((directory / f"{stage}-identity.json").read_bytes())
        if (image["platform"] != "linux/amd64" or not re.fullmatch(DIGEST, image["id"])
                or (stage == "web" and image["user"].partition(":")[0] in ("", "0", "root"))):
            raise ValueError(f"Unexpected effective {stage} image identity or user")
        properties = sbom["metadata"]["component"]["properties"]
        if [item["value"] for item in properties if item["name"] == "aquasecurity:trivy:ImageID"] != [image["id"]]:
            raise ValueError(f"The effective {stage} SBOM is not bound to its image")
        stages[stage] = {"image": image, "sbom": sbom}
        if stage == "guard-validator":
            headers = (directory / "guard-validator-linux-libc-dev.txt").read_text().splitlines()
            if headers:
                version, checksum = headers
                if not re.fullmatch(r"[a-zA-Z0-9.+~:-]+", version) or not re.fullmatch(r"[a-f0-9]{64}", checksum):
                    raise ValueError("Invalid installed Linux header inventory")
                stages[stage]["linux_headers"] = {"version": version, "payload_sha256": checksum}
    return {"revision": revision, "inputs": inputs, "bases": base_images(Path("Dockerfile")), "stages": stages}


def coverage(directory, revision, publication, targets, inventory):
    evidence = json.loads((directory / "inputs/effective-build.json").read_bytes())
    if (set(evidence["stages"]) != set(STAGES) or set(evidence["inputs"]) != set(INPUTS)
            or any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in evidence["inputs"].values())
            or evidence["revision"] != publication["revision"]):
        raise ValueError("Invalid attested effective-stage inputs")
    if any(target not in targets for target in TARGETS):
        raise ValueError("Incomplete effective-stage scan")
    installed = set()
    stages = {}
    for stage, target in zip(STAGES, TARGETS):
        image = evidence["stages"][stage]["image"]
        scan = json.loads((directory / f"{target}.json").read_bytes())
        if image["platform"] != "linux/amd64" or not re.fullmatch(DIGEST, image["id"]):
            raise ValueError(f"Invalid effective {stage} image")
        installed.update(package_scan(scan, image["id"], stage))
        stages[target] = image["id"]
    raw_bases = [inventory[target]["artifact"] for target in targets if target.startswith("base-image-")]
    matched = revision == evidence["revision"] and raw_bases == evidence["bases"]
    if matched and any(digest(directory / "inputs" / archived) != evidence["inputs"][source]
                       for source, archived in CHECKED_INPUTS.items()):
        raise ValueError("Effective-stage inputs differ from the assessed source")
    if matched:
        checked_archive = (directory / "inputs/effective-build-pnpm.sha256").read_text().strip()
        if checked_archive != evidence["inputs"][PNPM_ARCHIVE]:
            raise ValueError("The acquired pnpm archive differs from the attested build input")
        runtime = json.loads((directory / "secpal.json").read_bytes())
        if (inventory["secpal"]["artifact"] != publication["image"] or
                not any(row.get("Class") == "os-pkgs" and row.get("Packages") for row in runtime["Results"])):
            raise ValueError("Missing exact effective runtime inventory")
        installed.update(resolved_packages(runtime))
    return {"revision": evidence["revision"], "image": publication["image"], "stages": stages,
            "matched_upstream_inputs": matched,
            "linux_headers": evidence["stages"]["guard-validator"].get("linux_headers"),
            "evidence_sha256": digest(directory / "inputs/effective-build.json")}, installed


if __name__ == "__main__":
    print(json.dumps(record(Path(sys.argv[1]), sys.argv[2])))
