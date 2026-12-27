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


def package_review(package):
    """Select one exact payload before looking up any advisory or replay pair."""
    table = json.loads(DISPOSITIONS.read_bytes())
    matches = [review for review in (table, *table["additional_packages"])
               if package == review["installed_package"]]
    if len(matches) > 1:
        raise ValueError("Ambiguous Linux header review")
    return matches[0] if matches else None


def apply_dispositions(package, findings, *, archive_revision=None):
    if package is None:
        return
    reviewed = package_review(package)
    if reviewed is None:
        return
    # Reconstruct the reviewed table for this archive only. Never accept both
    # fingerprints or revive a withdrawn or superseded review.
    advisories = reviewed["advisories"]
    if archive_revision is not None:
        # Undo only the reviews named for this revision, newest first. An
        # overlapping pair must match the preceding step's restored hash.
        for review in reviewed["archive_replay"]:
            if archive_revision not in review["revisions"]:
                continue
            if any("legacy_sha256" in finding for finding in findings):
                raise ValueError("Header replay requires full advisory hashes")
            for cve, pair in review["pairs"].items():
                if cve not in advisories or advisories[cve] != pair["current"]:
                    raise ValueError(f"Stale header review for {cve}")
                if pair["previous"] is None:
                    # The review did not exist at this revision.
                    del advisories[cve]
                else:
                    advisories[cve] = pair["previous"]
    for finding in findings:
        fingerprint = advisories.get(finding["id"])
        if (finding["input"] == "effective-guard-validator" and finding["type"] == "ubuntu"
                and finding["package"] == "linux-libc-dev" and finding["installed"] == package["version"]
                and finding["purl"] == reviewed["purl"] and not finding["known_exploited"]
                and fingerprint is not None and finding.get("advisory_sha256") == fingerprint):
            finding["verified_non_applicable"] = "kernel_code_absent_from_userspace_headers"
