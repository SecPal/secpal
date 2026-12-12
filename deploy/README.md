<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# SecPal deployment

## Verify the reference image

The administrative deployment environment obtains the checked `main` revision and the immutable OCI digest from the successful native workflow run. Review deployment-critical workflow and build changes independently. Authorize the expected workflow definition out of band in that environment, and compare it with the GitHub-hosted file at the chosen revision before activation. A job name and a GitHub Actions source alone allow another workflow in the same repository to produce a check with the same name.

Authenticate GitHub CLI in the administrative environment if needed. Set `revision` to the exact checked commit and `image` to the full `ghcr.io/secpal/secpal@sha256:…` reference. Verify the provenance, the SPDX image SBOM and the CycloneDX SBOM for bundled frontend dependencies.

```sh
for predicate in https://slsa.dev/provenance/v1 https://spdx.dev/Document/v2.3 https://cyclonedx.org/bom; do
  gh attestation verify "oci://$image" \
    --repo SecPal/secpal \
    --signer-workflow SecPal/secpal/.github/workflows/product.yml \
    --signer-digest "$revision" \
    --source-ref refs/heads/main \
    --source-digest "$revision" \
    --deny-self-hosted-runners \
    --predicate-type "$predicate" || exit 1
done
```

GitHub's signed certificate carries the source and signer identities. Workflow-provided predicate fields describe the build and are claims of that identity. Compare the repository identifier from the verified certificate against repository ID `1484729628` when inspecting JSON output. Use the verified digest in both application Quadlets. Provide the service account read access if the GHCR package is private.

The reference verifier and the deployed scanner read GitHub publication evidence through the existing development App. Install the [reference sudoers policy](sudoers/secpal-reference-gh) as a root-owned file with mode 0440 and validate it with `visudo`. The policy permits only the listed repository metadata reads through `gh api`. The reference account does not receive the App credential.

Before reference activation, check the latest complete vulnerability assessment for the exact application and PostgreSQL digests selected by the operator. If the evidence is stale or covers a different digest, run the vulnerability workflow with the full published source revision, then verify both digests in its new report. If the local PostgreSQL selection differs from the repository pin or the workflow is unavailable, run `scan-vulnerabilities` in the administrative environment using `prepare`, `published` with the selected revision and both digests, and `complete` with the required `secpal postgres spdx cyclonedx` report inputs. Review relevant findings before activation. A historical green build remains evidence for its build and tests.

## Install

1. Install the Quadlets under the service account's `~/.config/containers/systemd/`. Replace the two application image entries with the verified reference. Keep deployment configuration and credentials outside the checkout.
2. Create the `secpal-db-admin` Podman secret from a private file with a unique random password. Run `systemctl --user daemon-reload` and start `secpal-db.service`. Wait for PostgreSQL readiness via `podman healthcheck run systemd-secpal-db`.
3. On the first installation, load [roles.sql](roles.sql) through `podman exec -i systemd-secpal-db psql -X -U postgres -d secpal`. Set three distinct strong passwords using interactive `psql` and its `\password ROLE` command under the database administrator. Use a private file for each secret. Store the Npgsql connection strings for `secpal-runtime` and `secpal-migration` as Podman secrets. Each string uses host `db`, database `secpal`, the corresponding role and password, and `SSL Mode=Disable` on this private single-host container network. The public proxy terminates HTTPS.
4. Start `secpal-migrate.service` explicitly. After a successful exit, start `secpal-app.service`. During an update, back up first and apply migrations during a controlled app stop. Start the new image and verify readiness. The app binds to host loopback only. The DB has no host port mapping.
5. Connect the existing HTTPS proxy to the loopback binding. Keep health probes on loopback or the monitoring network. Test `/health/live`, `/health/ready`, and the HTTPS page and read-only API. Use the existing service and endpoint monitoring for liveness, DB readiness and backup freshness.

## Continuous vulnerability assessment and dependency maintenance

The [Vulnerability monitoring workflow](../.github/workflows/vulnerabilities.yml) declares its daily UTC time in `on.schedule` and supports **Run workflow** on `main`. It defaults to the latest successful `main` publication. A manual run can select a previously published `main` revision. The workflow obtains the immutable digest from GHCR and verifies provenance and both signed SBOM predicates against the corresponding source commit. It scans that digest, the pinned PostgreSQL digest and the Dockerfile base images on Linux amd64. It also scans the pnpm and NuGet locks, the hashed OpenTimestamps requirements and the resolved Android application, test, verifier and Gradle plugin dependency graphs from the workflow checkout. The Gradle inventories record resolution for the assessed source revision and record the verifier's pinned upstream source commit. Keep evidence for the actual APK or verifier deployed if its build resolved a different graph.

Product verification builds the final image and the frontend, .NET SDK and guard validator stages in one Bake invocation. It records the actual stage image IDs, platform, configured users, inventories and build-input digests. The protected publication attests these inventories to the final image digest in the same workflow invocation as provenance. The automatic assessment rescans those inventories with its current Trivy database. It keeps all raw upstream base findings. A base finding is diagnostic only when the attested stages and runtime match the assessed revision and the affected installed version is absent from every effective inventory. Missing evidence for a publication that declares these inventories fails the assessment. The guard-validator attestation includes the SHA-256 of the installed Linux userspace header payload where present. The assessment retains the scan's complete raw Linux findings. A reviewed finding receives a non-applicability disposition only for the exact Ubuntu package contents and unchanged advisory recorded in the source disposition file. The signed Ubuntu archive contains exported headers and documentation, and the Linux CNA affected files for these records are outside the exports. Changed or unreviewed advisories, changed package payloads and CISA KEV matches remain visible at their normal priority. This assessment covers the container build inputs. The build runner and deployment host kernels have separate lifecycle and assessment responsibilities.

The source assessment requires Trivy to report every package and version in `web/pnpm-lock.yaml`, including development and platform-specific packages. The hosted `typescript-compiler` scan binds the installed compiler to the frozen lock and retains its raw root filesystem report. The serviced TypeScript 6.0 JavaScript compiler requires a matching Node package inventory and zero Go packages. A lock with a native TypeScript compiler requires an isolated Linux amd64 ELF scan and a nonempty Go inventory. Missing or changed evidence fails completion. The native pnpm bootstrap verifies the release archive and checks the declared Node and pnpm versions. Product CI verifies registry signatures, the licenses in the locked runtime graph and the native production CycloneDX SBOM against the installed production graph, original registry URLs and locked SHA-512 digests. The raw base scan retains upstream package findings even when an ephemeral build stage removes an unused executable. [Microsoft TypeScript servicing policy](https://devblogs.microsoft.com/typescript/progress-on-typescript-7-december-2025/)

The [scan command](../scripts/scan-vulnerabilities) downloads the Trivy vulnerability database and checks that its schema matches the scanner and its last update is within 24 hours. Every assessment also fetches the [CISA Known Exploited Vulnerabilities catalog](https://github.com/cisagov/kev-data). The workflow retains raw reports and emits `complete.json` only after every required input was assessed. The `targets` manifest identifies the raw report by SHA-256 and lists the inventories Trivy actually saw. Source lock inputs and the extracted SBOM predicates have their own digests. The `findings` list retains every match, including lower-severity matches and matches without a fixed version.

The `actionable` list is the current set of high, critical and known-exploited matches, with their observed inventory locations, severity, exploitation and fix status. The `new_actionable` list is the delta against the recorded baseline and can be empty while actionable findings are still present. Hosted comparisons use the newest complete automatic assessment from the native schedule or authenticated App fallback. Manual and PR runs provide additional evidence and leave the automatic comparison baseline unchanged. Product verification keeps its own build-blocking thresholds.

The existing Gradle resolutions also generate and validate separate GitHub dependency snapshots for the Android application and standalone verifier on scheduled, fallback, manual and PR runs. The assessment stays read-only. The separate submission job receives the token permission required to submit both snapshots on protected `main` for native schedules and authenticated App fallback runs. Check the first successful automatic submission and confirm both Gradle manifests appear in the GitHub dependency graph. GitHub can alert on submitted transitive Gradle dependencies, and those alerts can require an update to a declared parent dependency to obtain a fix.

The Gradle coverage manifests record each resolved configuration's package count and the buildscript dependency edges. Android release, debug, instrumentation test and debug unit test compile and runtime classpaths must each resolve a nonempty external package inventory. The verifier records its main and test compile and runtime classpaths. The included Key Attestation build has a separate main compile inventory, since its compilation can resolve different modules or versions from the installed verifier. All three builds record their Kotlin compiler and Build Tools API classpaths, as well as root buildscript classpaths. Resolvable Android annotation-processor classpaths may be empty and are still recorded. Trivy must assess the same package and version pairs recorded in each exported lockfile. The Kotlin Gradle Plugin versions in those inventories must agree with the Android and verifier snapshots. A missing, empty or unresolved required configuration fails the assessment.

If Zabbix reports a missing schedule, check the workflow state and the actual `schedule` runs on `main`. GitHub documents reactivation of a deactivated schedule when a user with write access commits a cron change. To re-register a missing schedule, have an active user with repository write access author and sign a real change to the existing daily cron. Integrate that commit through the usual protected pull request. After the new UTC tick, read back a GitHub-created `schedule` run on `main`, its actor, its complete assessment artifact and the successful submissions for both Gradle manifests. Record a missing native schedule as a diagnostic status. A genuine native run confirms that the native schedule recovered. [GitHub schedule actor documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

For triage, compare the affected package and version to the inventory, check the owning distribution or package maintainer advisory, and confirm the vulnerable component and path are present and reachable in the relevant build or installation. Check known exploitation separately from severity and use EPSS for prioritization when available. Document applicability, exposure, mitigation and a follow-up when an applicable patch is unavailable. Use the existing restricted incident process for installation-specific findings.

### Hosted assessment fallback on `secpal.dev`

The development host's system timer checks hourly from 13:53 through 23:53 UTC, after the 12:43 UTC GitHub schedule. Its service runs as `codex` with the existing repository-scoped `secpal-gh` credential. A same-day run with successful Gradle submission and recorded assessment evidence, or an active run under one hour old, defers dispatch. The service reserves at most two POST attempts per UTC day in its private state directory and gives GitHub 15 minutes to register a recent attempt. The service uses the same hosted assessment, and GitHub tags its run as `repository_dispatch`.

From the administrative environment, install these files from the reviewed revision after the receiver is available on protected `main`. Verify the existing `codex` credential for `SecPal/secpal` with a read-only API call before enabling the timer. Keep that credential in its current custody.

```sh
install -o root -g root -m 0755 scripts/vulnerability-dispatch /usr/local/libexec/secpal-development/vulnerability-dispatch
install -o root -g root -m 0644 deploy/systemd/secpal-vulnerability-dispatch.service deploy/systemd/secpal-vulnerability-dispatch.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now secpal-vulnerability-dispatch.timer
systemctl list-timers secpal-vulnerability-dispatch.timer
journalctl -u secpal-vulnerability-dispatch.service
```

For acceptance, correlate a GitHub App fallback run on `main` with the service journal. Check the run's source SHA, run ID and attempt against `trigger.json` in `vulnerability-assessment`. Verify the complete assessment and both Gradle snapshots, confirm `submit-gradle` succeeded, and review `new_actionable` using the existing findings process. Check that the next timer invocation recognizes an active or completed run and skips dispatch. Disable just the fallback timer with `systemctl disable --now secpal-vulnerability-dispatch.timer` if the fallback needs to be withdrawn.

Use `event=schedule` for the Zabbix native schedule diagnostic. Continue running the separate deployed scan against the actual reference containers and digests.

### Reference installation and Zabbix

Use the administrative environment to install the reviewed `scan-vulnerabilities` and `vulnerability-report.py` in `/usr/local/libexec/secpal-vulnerabilities/` and the [service](systemd/secpal-vulnerabilities.service) and [timer](systemd/secpal-vulnerabilities.timer) in the reference service account's user systemd configuration. The service reads GitHub publication evidence through the [reference sudoers policy](sudoers/secpal-reference-gh) and uses the existing reference verifier's `decode-bundle` helper when GitHub supplies an external bundle URL. It verifies the active application digest, provenance and SBOMs against the pinned source and signer and binds all three attestations to one successful hosted publication attempt. The reference account needs outbound access to external bundle storage and Sigstore. The development App identity performs the GitHub metadata reads.

Enable the timer and start the service once for a baseline. The service uses the running Quadlet container identities. It publishes the complete report and its raw evidence together through `current` in the service account's private state directory. Resolve `current` once per observation and read `complete.json` and its evidence from that assessment directory. The previous published assessment remains intact after scan failure or interruption. After a failure, systemd waits one hour before retrying the same scan. Keep monitoring the service result and the last complete report while a retry is pending.

Install the reviewed [path unit](systemd/secpal-vulnerabilities.path) alongside the service and timer in the reference account. The path unit starts the same service when the reference activation script atomically replaces `~/.local/state/secpal-reference/active.json` after the app becomes ready. The daily timer remains enabled.

```sh
install -m 0644 deploy/systemd/secpal-vulnerabilities.path ~/.config/systemd/user/secpal-vulnerabilities.path
systemctl --user daemon-reload
systemctl --user enable --now secpal-vulnerabilities.path
systemctl --user status secpal-vulnerabilities.path secpal-vulnerabilities.timer
```

In an isolated user manager, exercise the path unit with a synthetic marker and a harmless service. Confirm that atomically replacing the marker starts the service and that an unrelated file write leaves it idle. On the reference, use the next authorized activation and correlate the path trigger and service result with the assessment for the actual running image and database digests. Leave the live marker to the activation script. If activation overlaps an assessment and the report still names the previous digest, start the existing service and verify the resulting report. Keep the digest-change alert in effect until a matching complete report is available.

Use the existing Zabbix observer and Matrix problem/recovery routing. Monitor these signals independently of the jobs that produce them.

- Check automatic runs on protected `main` from the native schedule and the authenticated App fallback. The operational assessment requires one complete automatic report no older than 30 hours with successful submission of both exact Gradle snapshots. Verify the matching `vulnerability-assessment` artifact against the run's source revision and check both submissions. Alert on failed runs, runs overdue after 60 minutes, stale runs, failed evidence verification and incomplete submissions even when the other source has valid evidence. Use the native schedule's `missing_schedule` result as a diagnostic. Manual and PR runs remain outside the operational check.
- Check the deployed service result and age of its last complete report. Alert on service failure, missing evidence, missing observations or evidence older than 30 hours. Compare the report digests with the running containers so a deployment after the previous assessment is visible. An immediate reassessment uses the same service.
- Read `actionable` from each complete native, fallback or deployed assessment as current state. Keep findings visible while they remain present. Use `new_actionable` and the run link or local report reference for one-time change notifications through the existing Matrix route. Keep raw installation inventories and credentials on the monitored host.
- Assess the installed host OS, pending vendor security updates and reboot state through the existing host update and monitoring channels. Include separately installed components such as the proxy, Podman, deployed Android attestation verifier, OpenTimestamps environment and Bitcoin tooling where used. Check their installed versions against their vendor advisories through the administrative environment. Container and repository reports provide evidence for their own inventories.

Exercise a successful scan, a failed or stale scan, and an absent native schedule with a valid fallback before accepting the monitoring. Verify the native diagnostic and that operational failures produce the expected problem and recovery through the existing Matrix destination.

### Dependency updates

Dependabot owns the update schedules and version groups. Use GitHub's protected security settings to verify dependency graph, alerts and security updates separately. Review security updates as they are disclosed, even while routine version updates are cooling down. The Python updater works from the existing hashed requirements. Android application and verifier updates use their own Gradle declarations. Use the Android qualification workflow for changes to either Android project, and the hash-locked OpenTimestamps simulation in Product verification for Python changes. Recheck all affected members of a version group, including the native application for Capacitor and `global.json` for SDK image changes with roll-forward disabled.

The [read-only qualification workflow](../.github/workflows/dependabot-qualification.yml) uses Dependabot metadata and GitHub Dependency Review for npm and NuGet. The [development host service](systemd/secpal-dependabot-automerge.service) submits eligible heads through the existing repository-scoped GitHub App. It independently checks the signed, dependency-only diff against current `main`. GitHub retains strict Product verification, signature enforcement and applicable reviews. The App's native merge preserves the `main` push that starts publication. The existing service stops before submission if a merge queue is required. A queue would need checks on `merge_group` and qualification tied to the queued revisions. Install the reviewed script and timer from the administrative environment. Keep the existing App credential in its current custody.

For NuGet, the qualifier checks the official NuGet manifest for the exact locked package version when Dependency Review omits its source repository. The old and new versions must identify the same repository. Automatic submission also requires a successful WORK server build with its locked restore and a complete vulnerability assessment that scanned both NuGet graphs. Both results must match the same PR, signed head and current `main` base. Updates that require changing the WORK qualification lockfile still need individual review. Deploy the reviewed merge service with the NuGet discovery change and verify its journal.

For Gradle, the signed source check identifies a single supported Android root buildscript constraint change. Automatic submission also requires successful Android jobs and a successful assessment for the same PR, source head and base. The assessment compares the resolved app and classpath inventories with the exact base, checks dependency edges and configuration scopes, and verifies the affected Maven Central license declarations and Trivy findings. Android runtime dependencies, verifier changes and other Gradle coordinates require individual qualification.

Monitor the service's result and the age of `/var/lib/secpal-dependabot/last-success` independently of the timer. Alert at 45 minutes and on native qualification startup or execution failures for active Dependabot PRs. A successful poll can legitimately find zero candidates. The qualification run distinguishes individual review, a Gradle candidate awaiting checks, and an eligible npm or NuGet update. The service journal records native merge states, missing or failed qualification, and the status of the Gradle checks. A head behind `main` needs a fresh signed Dependabot rebase and current evidence.

Qualify other ecosystems and major updates against the actual affected build, test and deployment paths, with the appropriate independently reviewed evidence for authentication, cryptography, persistence and build or deployment trust. Integrate with native GitHub merge commits when current-head qualification, provenance, licenses and applicable reviews are satisfied. Re-run the affected checks after a rebase or coordinated update and verify the resulting merge's signature.

## Backup and recovery

Run PostgreSQL 19 `pg_dump` on the isolated network under `secpal_backup` with `--schema=secpal --format=custom --enable-row-security`. Use a separate Podman secret as `PGPASSFILE` with mode 0400. Send the binary dump to the existing protected backup destination and record successful completion there. For example, with `pg_image` set to the pinned PostgreSQL image in the Quadlet:

```sh
umask 077
podman run --rm --network systemd-secpal --user 70:70 \
  --secret secpal-backup,target=pgpass,uid=70,mode=0400 \
  --env PGPASSFILE=/run/secrets/pgpass --entrypoint pg_dump "$pg_image" \
  -h db -U secpal_backup -d secpal --schema=secpal --format=custom --enable-row-security --no-unlogged-table-data > secpal.dump
```

A successful dump is required before publishing the local file to the backup destination. Keep the role provisioning and access to independent credential recovery available. To test recovery, provision roles in a fresh database on an isolated network. For this example the fresh database has hostname `db` on `secpal-recovery`. Create a temporary `secpal-recovery-pgpass` Podman secret in libpq password file format for the migration role on that database.

```sh
podman run --rm -i --network secpal-recovery --user 70:70 \
  --secret secpal-recovery-pgpass,target=pgpass,uid=70,mode=0400 \
  --env PGPASSFILE=/run/secrets/pgpass --entrypoint pg_restore "$pg_image" \
  -h db -U secpal_migration -d secpal --exit-on-error --single-transaction --no-owner < secpal.dump
```

Verify readiness and the installation state using the restored database before relying on that backup. Remove the temporary recovery credential after verification.

For an admitted guard logbook tenant, run the [guard custody and retention procedure](../docs/guard-logbook.md#scheduled-retention-and-reference-custody) with the independent backup custodian. Check the tenant's restored evidence against its independent reference before guard-specific readmission.

## Enable installation identity

Provision the following separately for each installation before enabling its identity endpoints.

- `SECPAL_IDENTITY_ORIGIN` is the canonical HTTPS origin without a trailing slash. `SECPAL_IDENTITY_RP_ID` is the exact hostname from that origin. Use `app.secpal.dev` only for the reference installation and `product.preview.secpal.dev` only for the product preview. Give persistent development installs their own hostnames. The development suite uses a disposable database and keys on `https://localhost`.
- `SECPAL_IDENTITY_KEY_DIRECTORY` is a private persistent directory writable only by the application account. `SECPAL_IDENTITY_KEY_CERTIFICATE_FILE` points to a separately protected PKCS#12 file with an RSA private key. Mount the certificate read-only. For a password-protected file, use `SECPAL_IDENTITY_KEY_PASSWORD_FILE` to supply the password from a private file.
- Set `SECPAL_IDENTITY_HTTPS_TERMINATED_AT_PROXY=1` only on a listener isolated behind the trusted HTTPS proxy. The proxy must replace incoming `X-Forwarded-For` values with the client address it observed. SecPal uses the address from the nearest trusted hop for per-client login, bootstrap and recovery limits. For a Unix socket configured with `SECPAL_HTTP_SOCKET`, grant connection access only to the trusted proxy. For TCP, SecPal accepts the exact loopback peers by default. Set `SECPAL_IDENTITY_TRUSTED_PROXY_IP` to the exact peer address seen by Kestrel when container networking presents a different address. The configured origin and RP ID remain the source of WebAuthn trust.
- Run the schema migration using the existing migration credential. The web service receives only the runtime credential. A deployment restart closes browser sessions and invalidates incomplete setup authorizations issued before that process started.

If the identity settings are absent, the status and health endpoints remain available and the identity endpoints return HTTP 503. Configure keys and proxy admission before enabling the identity endpoints on an existing installation. Back up the entire encrypted key directory, including old and revoked key XML files, and retain every wrapping certificate and corresponding password needed to read the backed-up generations. Keep the certificate and password on a separately protected backup path. Verify the key directory and certificates can be read on an isolated recovery installation before retiring an older backup.

### Automatic FIDO metadata refresh

Run the verified application's `--refresh-fido-metadata` command as an unprivileged scheduled job with `SECPAL_FIDO_UPDATER_CONNECTION_FILE` set. Provision a separate PostgreSQL login `secpal_fido_updater` before applying migration 005. Use the role attributes and database connection grant in [roles.sql](roles.sql) when upgrading an existing deployment. Provision its password through the installation's existing administrative secret path and grant it no role memberships. The migration grants cache publication and attempt-state permissions only to that login. Give the web runtime its existing separate credential.

On a host running the verified application directly, install the [user service](systemd/secpal-fido-metadata.service) and [timer](systemd/secpal-fido-metadata.timer). Set the updater credential file path in the service's private environment file and adapt the executable path to the verified installation. Enable the timer and start the service after migration. For a container deployment use the same verified image digest as the application and migration jobs. Give only the refresh job access to PostgreSQL, the FIDO Alliance metadata endpoint and the signer certificate revocation endpoints. Preserve the web application's isolated network.

The command checks the official service daily with the stored serial. It persists both delay and HTTP-date forms of `Retry-After` and uses an hourly minimum between attempts. Lower serials and changed payloads at the same serial are rejected. Only a verified response advances freshness. After migration 005, authorize with a snapshot freshly verified by the updater. Migration retains the previous serial floor and invalidates earlier sessions, which have no credential binding.

Monitor the timer job and `/health/fido-metadata` separately from application readiness. The JSON health response provides the last completed outcome, snapshot freshness, last verified time and retry schedule. Each job logs accepted, unchanged, schedule skipped, retry deferred, fetch failed or validation failed. A temporary fetch failure preserves the verified policy through its expiry or 48 hours after its last confirmation, whichever comes first.

Administrator access requires two eligible credentials. The policy applies FIDO model revocations and retirements, plus security reports scoped by batch, attestation-chain key or attested firmware when present. SecPal retains effective restrictions across metadata updates. An attestation signing-key compromise invalidates affected enrollments since the incident. User-key compromise and verification bypass also affect earlier enrollment. Older credentials lack batch or firmware evidence and cannot be excluded from a matching scoped report when that evidence is needed. Informational and certification reports do not revoke enrolled keys. The service treats an ECDAA rogue-list requirement as outside its supported attestation profile. Existing sessions are checked against their originating credential on each use. With fewer than two eligible devices administrative access is denied and bootstrap stays closed.

The verifier uses the FIDO-published GlobalSign R46 root, verifies the official signer hostname, and checks cert revocation. A future trust-anchor change requires verifying FIDO's published transition, reviewing the new pinned root, testing both the valid and rejected paths, and deploying an approved artifact. The newest stable Fido2 4.x option at implementation time cannot reliably resolve the R46 transition. Evaluate the signed metadata API in Fido2 once its R46 support ships in a suitable stable release. The WebAuthn and attestation library remains unchanged.

### First administrator

A deployment operator runs the verified application's CLI locally with the migration credential and the same configured origin and RP ID. Run it in a private terminal without output capture.

1. With the application running, invoke `dotnet SecPal.dll --bootstrap begin`. Enter the printed one-time code in the browser at the configured origin. The authorization expires after 15 minutes. A second operator cannot issue another code while the current transaction is live.
2. With the identity owner present, observe registration with one approved external hardware key, then have them disconnect it and register a physically separate key. The browser requests discoverable credentials, user verification and direct attestation. Allow the browser to provide attestation when it asks. After registering both, compare the non-secret setup reference in the browser with the local transaction ID.
3. When you have personally verified the key change, invoke `dotnet SecPal.dll --bootstrap activate <transaction-id> --confirm-independent-authenticators`. The command uses the installation's automatically refreshed FIDO cache and checks both attestations against the corresponding model trust roots. The local CLI needs access to the relevant certificate revocation endpoints. Use two keys with packed certificate attestation, a certificate-bound AAGUID and eligible certified hardware protection. Keep the keys in separate places.
4. Sign in with each key, check access to the installation administration page, and verify sign-out. The operator's physical check is the independence evidence because batch attestation can be shared across devices. The database retains the confirmation time and per-credential model and metadata version.

Use `dotnet SecPal.dll --bootstrap discard` to cancel an unfinished operation before issuing another code. If metadata or revocation status is unavailable or the attestation fails the policy, activation leaves the identity inactive. The operator can retry within the original time limit. Once activated, the setup command can no longer issue an authorization.

### Manage and replace authenticators

Sign in with an eligible security key and open **Installation administration**. The inventory shows the administrator-assigned name, SecPal reference, attested model identifier, enrollment time and current policy status. The key displayed as used for this sign-in is the credential that opened the current session. A model identifier can be shared by many devices.

Confirm a name change, addition or revocation with a new WebAuthn user-verification ceremony. For a planned exchange, stage and activate the new key before revoking the old one. For a lost key, select its reference and confirm revocation with a different eligible device. Revocation advances the installation authorization generation and closes all administrator sessions. When one eligible credential remains, the installation requires the quorum recovery described below. Keep the two required keys in separate places.

Adding a key opens a pending operation in the browser after the fresh assertion. Observe the administrator verify with the existing key and register a physically separate hardware key. Use the inspection and approval steps below. Pending credentials carry no login authority. Additional activations require the matching key ring and the local migration credential.

### Local administrator recovery

Run the verified application CLI in the existing authorized deployment environment using the migration connection file, the configured HTTPS origin and RP ID, and access to the matching protected key directory and certificate. Keep the credential and key material outside the checkout. The runtime and FIDO updater keep their separate database roles. Migration 006 adds no database roles.

1. Run `dotnet SecPal.dll --recovery target` to identify the installation, existing administrator account, continuity state, eligible credential count and any open recovery reference. Independently identify the person against the installation's existing administrative custody records. Use, for example, an in-person check with the known administrator or an independently verified organizational identity process and a trusted callback. A recovery code or access to a mailbox provides no independent identity proof. SecPal currently has no verified contact directory. If the deployment operator already has a verified contact, notify that contact using the established channel at issuance and after completion. Deliver the short-lived code privately to the verified administrator. Keep identity evidence in the existing operator's protected records, referenced by the recovery transaction ID.
2. With the verified administrator present, authorize the exact operation using `dotnet SecPal.dll --recovery begin <quorum|full|restore> <installation-id> <account-id> --confirm-identity`. Use `quorum` with exactly one eligible credential and `full` when the administrator has lost access to every suitable key in a live installation. The person enters the one-time authorization in **Administrator recovery**. It expires in 15 minutes. A quorum operation requires a fresh proof from the remaining credential and one new device. Full recovery requires two newly registered devices. Initiating the operation leaves existing live authority in place.
3. Observe the person use two physically separate hardware security keys over the course of the operation. For quorum recovery, include the surviving key. For an addition, include the key used to authorize the addition and the newly registered device, and verify the addition is independent of the currently registered devices. Batch attestation, different credential IDs and different model identifiers cannot establish physical independence on their own. Compare the browser's recovery reference and approval fingerprint with `dotnet SecPal.dll --recovery inspect <transaction-id>`. Each fingerprint includes the installation, account, purpose, generation and staged credentials.
4. Activate with `dotnet SecPal.dll --recovery activate <transaction-id> <approval> --confirm-independent-authenticators`. As during bootstrap, the CLI needs access to the certificate revocation endpoints and current signed FIDO metadata. It revalidates the staged attestation and checks final eligibility before committing the new generation, session invalidation and audit event together. Full recovery revokes every previous credential. Quorum recovery retains only the proven surviving credential and the replacement. An addition preserves the existing credential set. Check sign-in with both approved keys and verify the inventory.
5. Use `dotnet SecPal.dll --recovery discard <transaction-id>` to cancel an open operation. If the browser session is lost or the service restarts mid-ceremony, discard the incomplete operation and issue another. Expired and superseded requests are cleared when the next operation is issued. Review the durable `secpal.identity_security_event` entries for issuance, cancellation, expiration, revocation and activation. Keep one-time codes, transient browser data and attestation payloads out of operational logs.

### Recover a restored installation

A PostgreSQL logical restore excludes the live identity continuity marker, challenges, authorizations and browser sessions. The web service binds the persistent key ring to the active installation on the first successful identity readiness check or sign-in attempt after migration 006. Verify this binding with `--recovery target` on the live source before taking a new backup. Back up the database and corresponding encrypted key directory, wrapping certificates and passwords using the existing protected destinations. A snapshot taken before the binding exists cannot establish the key-ring relationship by itself and remains locked.

1. Restore the database and matching protected keys into an isolated recovery installation. Use the original configured origin and RP ID in an isolated routing context for qualification. Keep the source installation and the test restore from serving the same clients. Check that the database reports the expected installation and account, and verify key-ring readability with `--recovery target`. Confirm that identity readiness and sign-in remain blocked and a pre-backup session cannot authenticate.
2. Verify the administrator's identity and authorize `--recovery begin restore <installation-id> <account-id> --confirm-identity`. The two replacement keys go through the local approval procedure above. Run the existing `--refresh-fido-metadata` service under its updater credential after issuance. Activation requires a verification completed after the restore authorization. The retained serial floor, known effective restrictions and server Retry-After deadline remain in effect. If a retry is deferred beyond the authorization window, issue a new authorization when an updater check can run.
3. Confirm that the activation replaced every historical credential, created a new authorization generation, resealed continuity and preserved the original account. Verify readiness, authentication with both newly approved keys, rejection of historical keys and cookies, and closure of bootstrap. If key material, identity verification, current FIDO policy or the staged attestations cannot be established, leave the restored installation locked.

The same locked-identity procedure applies if an unclean PostgreSQL restart clears continuity. Keep restoring and replacing credentials confined to the specified deployment. Reference activation uses the existing attested deployment process.

## Ordinary user identity

An ordinary identity belongs to this installation. The personal account provides passkey sign-in and self-service. Tenant membership and employment are separate from this identity, and signing in with a personal passkey grants no installation administration.

### Invite and activate

1. Open **Installation administration**, then **User identity administration**. Identify the intended person against your existing records, in person or through an independently verified identity process with a trusted callback. Confirm the person's identity and issue the invitation with fresh verification using an eligible administrator key. Use the resulting identity reference in your existing protected identity records if names could be ambiguous.
2. Hand the code privately to the verified person. They choose **Accept a user invitation**, enter the code and create a passkey. The code can be redeemed once within 15 minutes. A new code for the same identity supersedes the earlier request.
3. Observe passkey creation during the verified interaction. Compare the displayed request reference with the administrator's list and enter the full fingerprint from the person's browser. Confirm the exact request and passkey with a fresh administrator assertion before the authorization expires. The person can then sign in using that passkey.

One passkey is sufficient for a personal account. Users can register a suitable synchronized passkey or a device-bound passkey. In **My account**, users can add an independent second passkey, name their passkeys and revoke one using a different passkey. Each change requires fresh user verification. Revocation closes that account's sessions. The installation administrator still uses two independent qualifying hardware keys and the protected local administrator recovery procedure.

### Suspension and loss of all passkeys

- **Suspend account** immediately revokes the target's sessions, blocks sign-in and cancels open enrollment. **Reactivate account** enables sign-in using its existing active passkey after another fresh administrator assertion. Other identities retain their sessions.
- After total passkey loss, verify the person again using existing identity records. Use **Authorize recovery** and deliver the 15-minute one-time code privately. The person opens **Recover a personal account** and creates a replacement passkey while you observe. Verify the exact request reference and fingerprint in the verified interaction and approve it with fresh administrator verification. Approval activates the new passkey, revokes every prior passkey and closes existing sessions for that identity in one transaction. If the account was suspended, explicitly reactivate it when appropriate.
- SecPal has no verified contact directory or notification transport. Where you already hold a verified contact through your established identity process, use it to notify the person of issuance, suspension, reactivation or recovery completion as applicable. Record the identity verification and notification outcome in your existing protected records against the identity and request references. Keep codes out of tickets and operational logs.
- Logical restore retains identity records and security events and omits enrollment codes, pending passkeys, sessions and challenges. After protected administrator restore activation, historical personal credentials are revoked and previous active identities are suspended. Complete individual verified recovery and explicitly reactivate each account. Pending identities can receive a new invitation.

### Targeted physical qualification for ordinary passkeys

Use the dedicated protected preview with disposable test identities. Use the existing qualified administrator hardware workflow to authorize actions on that preview. Record the exact source revision, operating system, browser, passkey provider and devices used.

1. Invite a user and create a passkey with a synchronized provider. Verify the browser and administrator request references and approve the fingerprint. Sign in, then exercise the provider's actual synchronization on a second device using the same account. Verify a separate personal identity can sign in without accessing the first account or installation administration.
2. Using fresh verification with the synchronized passkey, add an independent device-bound passkey. Sign in with each and confirm both appear in the personal account. Revoke the synchronized passkey using the independent device. Confirm both revocation of the previous sessions and refusal of the revoked passkey from the second device.
3. Stage recovery using a new passkey and confirm it cannot sign in while pending. Verify the exact fingerprint and approve. Confirm the old passkey and existing sessions are rejected and the replacement can sign in. Suspend and reactivate the account while checking the second identity remains signed in. Record screen sizes and test the German and English flows.

Use automated Chromium and PostgreSQL evidence for server-side rejection cases and transaction rollback. Prior physical qualification covers the unchanged administrator hardware requirements and privileged local approval.

## Tenant access

Establish a tenant in **Installation administration** after verifying the person who will administer the legal entity. Obtain their personal identity reference and confirm their two qualified keys are registered. Establishment requires a fresh installation hardware assertion and explicitly binds the first tenant assignment to that personal identity. Installation administrators have no implied tenant assignment.

In **My tenants**, people can view their memberships and select an active one. Business operations use the selected tenant in the WORK area. The reference build denies WORK until a qualified endpoint authority is available. The independently provisioned `tenants.product.preview.secpal.dev` may run the separate `-p:SecPalSyntheticWork=Preview` artifact for synthetic identities only. Keep the synthetic artifact and data out of reference deployment. The test artifact accepts loopback HTTPS only.

### Personal hardware for privileged tenant work

Registration uses a current signed snapshot from the existing FIDO updater. The web service verifies the cached signature and digest offline. The updater performs network revocation checks. Registered keys are candidates until the exact set is approved.

- **Initial approval.** The person stages two keys in **Hardware security keys**. Independently verify the person's identity and observe that the selected credentials are on two physically independent keys. Compare the request reference and complete fingerprint with the person's screen. In **Installation administration**, select **Approve a tenant hardware pair** and confirm the exact pair with a fresh installation hardware assertion.
- **Routine replacement.** While both approved keys are available and eligible, the person registers the incoming key and prepares the exact pair containing the retained and incoming keys. Verify their physical independence. Prove the retained key first, then the outgoing key. Approval retires the outgoing credential and invalidates earlier hardware proofs. The ordinary passkey and tenant grants remain usable with fresh proof.
- **Loss of hardware authority.** If a previous key is lost, revoke it in the personal account when appropriate. Have the installation administrator independently verify the identity and the proposed physical pair, then approve the recovery request using the initial approval procedure. The ordinary account can still be used for personal sign-in. A registered candidate or a synchronized passkey alone cannot restore the pair.

### Session and business authority

Ordinary passkey revocation closes sessions and their hardware proofs while preserving tenant memberships and grants. Account suspension denies sign-in and use of grants. Explicit reactivation after a suspension permits still-valid authority. Full personal identity recovery closes sessions, revokes previous authenticators and makes the older business grants ineligible. A tenant administrator must verify authority and assign fresh grants.

Tenant membership suspension ends current and future assignments. Reactivation starts with an empty set of grants. For tenant-wide delegation, one currently active assignment must cover the proposed role's permissions and full time window. Use a new role and explicit replacements to change a role's permission set.

### Recover tenant authority after restore

The protected logical dump retains tenant profiles, roles, memberships and assignment history, including revocations. It excludes tenant continuity, selected sessions, pending approvals and hardware proof. Historical access is locked after logical restore, loss of transient PostgreSQL continuity or upgrade from the earlier tenant review build.

1. Complete installation identity recovery when required. Use the existing personal identity recovery and reactivation process for the verified recipient. Complete approval of their hardware pair if required.
2. Establish that the person may currently administer the exact legal entity. Use records independent of the backup and reconcile authority changes and revocations since it was captured. The person opens **My tenants** and requests recovery from their existing locked membership with fresh hardware verification.
3. Compare the full displayed fingerprint, request reference, tenant reference and proposed tenant-wide administrator role in the verified interaction. In **Installation administration**, use **Approve tenant authority recovery** with a fresh installation hardware assertion.
4. The recipient selects the restored tenant. Verify the legal profile and the fresh administrator assignment. Historical grants remain ineligible. Explicitly review each other membership before readmitting the verified person and assigning new authority. Recorded revocations remain in effect. Recover other tenants separately.

If a live tenant loses its sole authority through full personal identity recovery, the same request is available to the verified former administrator with a current qualifying hardware pair. The service requires a prior durable administrator grant and refuses this path while an active member with an active identity and qualifying hardware holds a current, indefinite assignment that can delegate the full administrator role. This path preserves the other live memberships and grants.

### Targeted physical qualification for tenant hardware

Use the isolated tenant preview with synthetic accounts. Stage and independently verify two physical keys on the same personal identity. Confirm that the synchronized ordinary passkey can still sign in and that staged devices cannot confer WORK assurance. Exercise both assertions of a routine replacement, loss of a qualified key and independently approved hardware recovery. Obtain fresh tenant hardware proof for a tenant recovery request and compare the exact approval on the installation side. Use the existing evidence for unchanged installation WebAuthn behavior and automated PostgreSQL and browser evidence for the authorization and restore matrix.

### Company organization and personnel

Existing tenant roles keep their assigned permission masks. To enable personnel administration, the standing tenant administrator prepares **Request company and personnel authority** in **My tenants** using a qualified tenant key. The installation administrator independently verifies the recipient and confirms the exact tenant, full permission set, request reference and fingerprint through **Approve tenant authority recovery**. This explicitly grants the expanded role to that member. The personnel grant belongs to the verified tenant member. Restore requires a new exact approval. Prior roles, revocations and personnel history remain available for authorized reconciliation.

Employment dates, contract versions, organizational placements and qualification validity use the tenant’s civil calendar. Migration 014 assigns `Europe/Berlin` to existing tenants, and new tenants receive the same default. Review pending employment end dates, transfers and personal access deadlines before activating that migration. The installation fixes the zone at tenant establishment. A later change would require a separately reviewed migration and reconciliation of affected authority. Sessions, hardware proof and explicitly timed assignment intervals use UTC instants.

Each legal entity starts with a default company unit. Establishments are flat. Transfers append dated placements and take effect at local midnight. The current unit governs scoped access, including for personnel with planned or completed employment. The directory limits search and results to that scope. Employment and qualification history follow the personnel record, while placement entries remain visible only in authorized units. A transfer requires management authority in both units. Dated employment writes by scoped managers also require authority in the unit effective on the date being changed. A tenant-wide personnel manager creates personnel references. Scoped managers can edit the other permitted fields. Tenant-wide organization managers name units, and scoped organization managers update their location or function. Changes to organizational affiliation grant no role.

Enter the first day outside employment when an employment end is confirmed. Handle notice and offboarding through the company’s existing procedures. Personal sign-in and unrelated access remain available. A WORK grant can depend on one specific linked employment period. The server evaluates the link, the current dates and the applicable establishment on each request. Ended grants cannot carry forward to a different employment period or a replacement link. Record confirmed contract changes as dated versions and reemployment as a new period on the same personnel record.

Personal employment information appears under **My employment information** only for the linked member, for individually published periods. The publication takes the current company default for post-employment access, initially six calendar months. An authorized administrator can explicitly extend a published completed period. Unlinking ends access based on that link. Following tenant recovery after a restore, review and explicitly republish any personal employment information the recipient may still access. Personal access covers basic dates and confirmed terms.

Until reminder delivery is available, the tenant staff responsible for personal employment access must track each published period’s effective expiry and send reminders 30 and 7 calendar days beforehand through the company’s existing verified communication channel. Use the first unavailable day in the tenant’s time zone, account for approved extensions, and update the reminder dates whenever the expiry changes. Companies communicate employment termination through their existing procedures.

Qualification entries distinguish claims, referenced evidence, verified evidence, expiry and invalidation. An authorized verifier checks the referenced evidence and confirms its exact version. A changed reference requires renewed review. Enter only a reference to evidence the company already holds, with the applicable validity dates when known. Keep documents and statutory eligibility decisions in the company’s established processes.

### Customers, sites and operational activities

In **My tenants**, an eligible standing administrator can request customer and site authority. The installation administrator independently verifies the recipient and confirms the complete request reference, permission set and fingerprint using the existing tenant authority approval. Existing role permissions remain as assigned. Recovery of an enabled tenant requires explicit approval of the applicable role, and previously revoked assignments remain historical.

Keep each customer’s reference and legal identity throughout ordinary detail changes. For a different legal contracting party, create a new customer and new site records for the new relationship. Several sites can share an address. Close active sites before deactivating a customer. Site deactivation ends scoped access and site activity availability immediately and retains historical records. Activity definitions and site availability have separate lifecycles.

A tenant administrator can explicitly let establishment-scoped site permissions apply during an initial placement. A reassignment or removal ends that access on the effective civil date. A later placement uses explicit site assignments for scoped access, including a return to the original establishment. A site grant exposes the site and its customer’s display name. Customer management requires a separate tenant-wide permission. Link site grants to an employment period where authority depends on employment. Site responsibility, internal placement and an employee’s optional home site describe operations and confer no permissions.

In site details, **Withdraw access through the internal unit** immediately ends the initial access boundary, including a future start. This requires qualified hardware and the same tenant-wide delegation authority that can enable the boundary. The withdrawal records the time and acting membership. The placement and its history, activity availability and direct site assignments remain in place. The access assignment directory lists site scopes and history only where the actor can read the site and has the corresponding tenant-wide delegation authority.

Use the protected synthetic tenant preview to exercise these WORK workflows. Productive WORK requires qualified endpoint authority under Issue #22.
