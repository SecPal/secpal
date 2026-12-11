<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# SecPal development

## Source licensing

- Keep every covered file compliant with the [REUSE specification](https://reuse.software/spec/). Use SPDX headers where supported, `REUSE.toml` for generated or uncommentable files, and preserve third-party terms and attribution. Run `reuse lint` with the version pinned in Product verification.
- For a new first-party file in 2026, set `SPDX-FileCopyrightText` to `2026 SecPal Contributors` and `SPDX-License-Identifier` to `AGPL-3.0-or-later`. Use the file's comment syntax and the actual year of creation for new files in later years.
- When substantively modifying first-party material in a later calendar year, preserve its original year and extend the range through the year of the change, for example `2026-2027 SecPal Contributors`. Keep existing years for formatting changes, moves and license-metadata edits. Update years as part of substantive changes to the affected files.

## Git signatures and integration

- For `SecPal/secpal`, follow the active development environment's GitHub CLI and Git HTTPS instructions.
- Sign every development commit automatically with the environment's registered Ed25519 Git signing key. Keep Git signing separate from GitHub authentication. Verify rewritten commits before pushing.
- Integrate through GitHub pull requests using merge commits. Verify the source commits and the resulting merge commit. Merge signed Dependabot changes through the same path after the required checks pass. Obtain independent review for changes to critical security invariants.
- The Product Owner explicitly authorizes each official release. Create and verify annotated, signed release tags from the local administrative workstation. Keep private release-signing keys and Android signing authorities in protected local custody, outside development servers and CI.

## Dependency maintenance

- Keep schedules and groups in `.github/dependabot.yml`. Use the qualification and operational procedures in [the deployment runbook](deploy/README.md#continuous-vulnerability-assessment-and-dependency-maintenance). Qualify major changes individually and obtain independent review for changes to critical security invariants.

## Artifact integrity

- Publish reference images to GHCR from the authorized GitHub Actions workflow for a successfully checked `main` revision. Record the full commit SHA, workflow run, OCI image identity and immutable digest. Pin actions to full commit SHAs and scope publishing and attestation permissions to trusted jobs.
- Produce GitHub Artifact Attestations or standardized Sigstore attestations for build provenance and supply an SPDX or CycloneDX SBOM bound to the same digest. Use short-lived OIDC signing. Keep deployment credentials and publication authority outside untrusted pull request jobs.
- Before activating the reference instance, verify the artifact by digest, the attestation signature and authorized workflow, the `SecPal/secpal` source repository, the `refs/heads/main` source ref, and the exact checked source revision. Verify the SBOM's binding to the same digest. Deploy the verified digest.
