# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Recognize reviewed Linux kernel code that is absent from the installed headers."""

import hashlib
import json
import re
from pathlib import Path

DISPOSITIONS = Path(__file__).with_name("linux-header-dispositions.json")
# Only used to read the old summary field after checking the complete raw record.
LEGACY_FIELDS = (
    "VulnerabilityID", "Title", "Description", "Status", "PublishedDate", "LastModifiedDate",
    "PrimaryURL", "Severity", "FixedVersion", "DataSource",
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def header_context(row, sbom):
    """Match the build-specific layer and package UID before comparing advisory data."""
    packages = [p for p in row.get("Packages", []) if p["Name"] == "linux-libc-dev"]
    components = [c for c in sbom.get("components", []) if c["name"] == "linux-libc-dev"]
    if len(packages) != 1 or len(components) != 1:
        return None
    package, component = packages[0], components[0]
    layer = package["Layer"]["DiffID"]
    uid = package["Identifier"]["UID"]
    properties = component["properties"]
    key = "aquasecurity:trivy:LayerDiffID"
    if (not re.fullmatch("sha256:[0-9a-f]{64}", layer) or not re.fullmatch("[0-9a-f]{1,16}", uid)
            or [p["value"] for p in properties if p["name"] == key] != [layer]):
        return None
    inventory = package | {"Layer": package["Layer"] | {"DiffID": None},
                           "Identifier": package["Identifier"] | {"UID": None}}
    attested = component | {"properties": [p | {"value": None} if p["name"] == key else p for p in properties]}
    return layer, uid, digest([inventory, attested])


def advisory_fingerprint(match, context):
    layer = match.get("Layer", {})
    package = match.get("PkgIdentifier", {})
    if not context or context[:2] != (layer.get("DiffID"), package.get("UID")):
        return digest(match)
    record = match | {"Layer": layer | {"DiffID": None}, "PkgIdentifier": package | {"UID": None}}
    if isinstance(record.get("Title"), str):
        record["Title"] = record["Title"].strip(" \t")
    return digest([context[2], record])


def apply_dispositions(package, findings):
    if package is None:
        return
    reviewed = json.loads(DISPOSITIONS.read_bytes())
    if package != reviewed["installed_package"]:
        return
    for finding in findings:
        fingerprint = reviewed["advisories"].get(finding["id"])
        if (finding["input"] == "effective-guard-validator" and finding["type"] == "ubuntu"
                and finding["package"] == "linux-libc-dev" and finding["installed"] == package["version"]
                and finding["purl"] == reviewed["purl"] and not finding["known_exploited"]
                and fingerprint is not None and finding.get("advisory_sha256") == fingerprint):
            finding["verified_non_applicable"] = "kernel_code_absent_from_userspace_headers"
