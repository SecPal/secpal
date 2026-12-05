# SecPal development

## Git signatures and integration

- Sign every development commit automatically with the environment's registered Ed25519 Git signing key. Keep Git signing separate from GitHub authentication. Verify rewritten commits before pushing.
- Integrate through GitHub pull requests using merge commits. Verify the source commits and the resulting merge commit. Merge signed Dependabot changes through the same path after the required checks pass. Obtain independent review for changes to critical security invariants.
- The Product Owner explicitly authorizes each official release. Create and verify annotated, signed release tags from the local administrative workstation. Keep private release-signing keys and Android signing authorities in protected local custody, outside development servers and CI.

## Dependency maintenance

- Keep schedules and groups in `.github/dependabot.yml`. Review major updates and changes to runtime packages, Identity, persistence or the build and deployment trust boundary with the applicable integration checks and independent reviewers.
- The read-only Dependabot workflow qualifies allowlisted npm development changes on the exact signed PR and main revisions. It checks every direct and transitive lockfile change for scope, reproducibility, advisories and licenses. The SecPal development host's existing repository-scoped GitHub App integrates qualified changes through GitHub once strict product CI is green. Its timer and script are under `deploy/systemd` and `scripts`.

## Artifact integrity

- Publish reference images to GHCR from the authorized GitHub Actions workflow for a successfully checked `main` revision. Record the full commit SHA, workflow run, OCI image identity and immutable digest. Pin actions to full commit SHAs and scope publishing and attestation permissions to trusted jobs.
- Produce GitHub Artifact Attestations or standardized Sigstore attestations for build provenance and supply an SPDX or CycloneDX SBOM bound to the same digest. Use short-lived OIDC signing. Keep deployment credentials and publication authority outside untrusted pull request jobs.
- Before activating the reference instance, verify the artifact by digest, the attestation signature and authorized workflow, the `SecPal/secpal` source repository, the `refs/heads/main` source ref, and the exact checked source revision. Verify the SBOM's binding to the same digest. Deploy the verified digest.
