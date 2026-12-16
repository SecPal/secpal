# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Recognize reviewed Linux kernel code that is absent from the installed headers."""

import hashlib
import json
from pathlib import Path

DISPOSITIONS = Path(__file__).with_name("linux-header-dispositions.json")
ADVISORY_FIELDS = (
    "VulnerabilityID", "Title", "Description", "Status", "PublishedDate", "LastModifiedDate",
    "PrimaryURL", "Severity", "FixedVersion", "DataSource",
)


def advisory_fingerprint(match):
    advisory = {field: match.get(field) for field in ADVISORY_FIELDS}
    return hashlib.sha256(json.dumps(advisory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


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
