# SecPal deployment

## Verify the reference image

The administrative deployment environment obtains the checked `main` revision and the immutable OCI digest from the successful native workflow run. Review deployment-critical workflow and build changes independently. Authorize the expected workflow definition out of band in that environment, and compare it with the GitHub-hosted file at the chosen revision before activation. A job name and a GitHub Actions source alone allow another workflow in the same repository to produce a check with the same name.

Authenticate GitHub CLI in the administrative environment if needed. Set `revision` to the exact checked commit and `image` to the full `ghcr.io/secpal/secpal@sha256:…` reference. Verify the provenance, the SPDX image SBOM and the CycloneDX SBOM for bundled frontend dependencies.

```sh
for predicate in https://slsa.dev/provenance/v1 https://spdx.dev/Document https://cyclonedx.org/bom; do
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

## Install

1. Install the Quadlets under the service account's `~/.config/containers/systemd/`. Replace the two application image entries with the verified reference. Keep deployment configuration and credentials outside the checkout.
2. Create the `secpal-db-admin` Podman secret from a private file with a unique random password. Run `systemctl --user daemon-reload` and start `secpal-db.service`. Wait for PostgreSQL readiness via `podman healthcheck run systemd-secpal-db`.
3. On the first installation, load [roles.sql](roles.sql) through `podman exec -i systemd-secpal-db psql -X -U postgres -d secpal`. Set three distinct strong passwords using interactive `psql` and its `\password ROLE` command under the database administrator. Use a private file for each secret. Store the Npgsql connection strings for `secpal-runtime` and `secpal-migration` as Podman secrets. Each string uses host `db`, database `secpal`, the corresponding role and password, and `SSL Mode=Disable` on this private single-host container network. The public proxy terminates HTTPS.
4. Start `secpal-migrate.service` explicitly. After a successful exit, start `secpal-app.service`. During an update, back up first and apply migrations during a controlled app stop. Start the new image and verify readiness. The app binds to host loopback only. The DB has no host port mapping.
5. Connect the existing HTTPS proxy to the loopback binding. Keep health probes on loopback or the monitoring network. Test `/health/live`, `/health/ready`, and the HTTPS page and read-only API. Use the existing service and endpoint monitoring for liveness, DB readiness and backup freshness.

## Backup and recovery

Run PostgreSQL 19 `pg_dump` on the isolated network under `secpal_backup` with `--schema=secpal --format=custom`. Use a separate Podman secret as `PGPASSFILE` with mode 0400. Send the binary dump to the existing protected backup destination and record successful completion there. For example, with `pg_image` set to the pinned PostgreSQL image in the Quadlet:

```sh
umask 077
podman run --rm --network systemd-secpal --user 70:70 \
  --secret secpal-backup,target=pgpass,uid=70,mode=0400 \
  --env PGPASSFILE=/run/secrets/pgpass --entrypoint pg_dump "$pg_image" \
  -h db -U secpal_backup -d secpal --schema=secpal --format=custom --no-unlogged-table-data > secpal.dump
```

A successful dump is required before publishing the local file to the backup destination. Keep the role provisioning and access to independent credential recovery available. To test recovery, provision roles in a fresh database on an isolated network. For this example the fresh database has hostname `db` on `secpal-recovery`. Create a temporary `secpal-recovery-pgpass` Podman secret in libpq password file format for the migration role on that database.

```sh
podman run --rm -i --network secpal-recovery --user 70:70 \
  --secret secpal-recovery-pgpass,target=pgpass,uid=70,mode=0400 \
  --env PGPASSFILE=/run/secrets/pgpass --entrypoint pg_restore "$pg_image" \
  -h db -U secpal_migration -d secpal --exit-on-error --single-transaction --no-owner < secpal.dump
```

Verify readiness and the installation state using the restored database before relying on that backup. Remove the temporary recovery credential after verification.

## Enable installation identity

Provision the following separately for each installation before enabling its identity endpoints.

- `SECPAL_IDENTITY_ORIGIN` is the canonical HTTPS origin without a trailing slash. `SECPAL_IDENTITY_RP_ID` is the exact hostname from that origin. Use `app.secpal.dev` only for the reference installation and `product.preview.secpal.dev` only for the product preview. Give persistent development installs their own hostnames. The development suite uses a disposable database and keys on `https://localhost`.
- `SECPAL_IDENTITY_KEY_DIRECTORY` is a private persistent directory writable only by the application account. `SECPAL_IDENTITY_KEY_CERTIFICATE_FILE` points to a separately protected PKCS#12 file with an RSA private key. Mount the certificate read-only. For a password-protected file, use `SECPAL_IDENTITY_KEY_PASSWORD_FILE` to supply the password from a private file.
- Set `SECPAL_IDENTITY_HTTPS_TERMINATED_AT_PROXY=1` only when the application listener is isolated behind the trusted HTTPS proxy. Its meaning is fixed for that listener. The application does not derive trust from incoming forwarding headers.
- Run the schema migration using the existing migration credential. The web service receives only the runtime credential. A deployment restart closes browser sessions and invalidates incomplete setup authorizations issued before that process started.

If the identity settings are absent, the status and health endpoints remain available and the identity endpoints return HTTP 503. Configure keys and proxy admission before enabling the identity endpoints on an existing installation. Back up the entire encrypted key directory, including old and revoked key XML files, and retain every wrapping certificate and corresponding password needed to read the backed-up generations. Keep the certificate and password on a separately protected backup path. Verify the key directory and certificates can be read on an isolated recovery installation before retiring an older backup.

### Automatic FIDO metadata refresh

Run the verified application's `--refresh-fido-metadata` command as an unprivileged scheduled job with `SECPAL_FIDO_UPDATER_CONNECTION_FILE` set. Provision a separate PostgreSQL login `secpal_fido_updater` before applying migration 005. Use the role attributes and database connection grant in [roles.sql](roles.sql) when upgrading an existing deployment. Provision its password through the installation's existing administrative secret path and grant it no role memberships. The migration grants cache publication and attempt-state permissions only to that login. Give the web runtime its existing separate credential.

On a host running the verified application directly, install the [user service](systemd/secpal-fido-metadata.service) and [timer](systemd/secpal-fido-metadata.timer). Set the updater credential file path in the service's private environment file and adapt the executable path to the verified installation. Enable the timer and start the service after migration. For a container deployment use the same verified image digest as the application and migration jobs. Give only the refresh job access to PostgreSQL, the FIDO Alliance metadata endpoint and the signer certificate revocation endpoints. Preserve the web application's isolated network.

The command checks the official service daily with the stored serial. It persists both delay and HTTP-date forms of `Retry-After` and uses an hourly minimum between attempts. Lower serials and changed payloads at the same serial are rejected. Only a verified response advances freshness. After migration 005, authorize with a snapshot freshly verified by the updater. Migration retains the previous serial floor and invalidates earlier sessions, which have no credential binding.

Monitor the timer job and `/health/fido-metadata` separately from application readiness. The JSON health response provides the last completed outcome, snapshot freshness, last verified time and retry schedule. Each job logs accepted, unchanged, schedule skipped, retry deferred, fetch failed or validation failed. A temporary fetch failure preserves the verified policy through its expiry or 48 hours after its last confirmation, whichever comes first.

Administrator access requires two eligible credentials. The policy applies FIDO model revocations and retirements, plus security reports scoped by batch, attestation-chain key or attested firmware when present. SecPal retains effective restrictions until reviewed credential replacement or recovery is implemented. An attestation signing-key compromise invalidates affected enrollments since the incident. User-key compromise and verification bypass also affect earlier enrollment. Older credentials lack batch or firmware evidence and cannot be excluded from a matching scoped report when that evidence is needed. Informational and certification reports do not revoke enrolled keys. The service treats an ECDAA rogue-list requirement as outside its supported attestation profile. Existing sessions are checked against their originating credential on each use. With fewer than two eligible devices administrative access is denied and bootstrap stays closed.

The verifier uses the FIDO-published GlobalSign R46 root, verifies the official signer hostname, and checks cert revocation. A future trust-anchor change requires verifying FIDO's published transition, reviewing the new pinned root, testing both the valid and rejected paths, and deploying an approved artifact. The newest stable Fido2 4.x option at implementation time cannot reliably resolve the R46 transition. Evaluate the signed metadata API in Fido2 once its R46 support ships in a suitable stable release. The WebAuthn and attestation library remains unchanged.

### First administrator

A deployment operator runs the verified application's CLI locally with the migration credential and the same configured origin and RP ID. Run it in a private terminal without output capture.

1. With the application running, invoke `dotnet SecPal.dll --bootstrap begin`. Enter the printed one-time code in the browser at the configured origin. The authorization expires after 15 minutes. A second operator cannot issue another code while the current transaction is live.
2. With the identity owner present, observe registration with one approved external hardware key, then have them disconnect it and register a physically separate key. The browser requests discoverable credentials, user verification and direct attestation. Allow the browser to provide attestation when it asks. After registering both, compare the non-secret setup reference in the browser with the local transaction ID.
3. When you have personally verified the key change, invoke `dotnet SecPal.dll --bootstrap activate <transaction-id> --confirm-independent-authenticators`. The command uses the installation's automatically refreshed FIDO cache and checks both attestations against the corresponding model trust roots. The local CLI needs access to the relevant certificate revocation endpoints. Use two keys with packed certificate attestation, a certificate-bound AAGUID and eligible certified hardware protection. Keep the keys in separate places.
4. Sign in with each key, check access to the installation administration page, and verify sign-out. The operator's physical check is the independence evidence because batch attestation can be shared across devices. The database retains the confirmation time and per-credential model and metadata version.

Use `dotnet SecPal.dll --bootstrap discard` to cancel an unfinished operation before issuing another code. If metadata or revocation status is unavailable or the attestation fails the policy, activation leaves the identity inactive. The operator can retry within the original time limit. Once activated, the setup command can no longer issue an authorization.

### Identity backup and recovery boundary

Use `pg_dump --no-unlogged-table-data` for current backups. Bootstrap state, challenges, sessions and the live identity continuity marker are excluded from logical restore data. The marker is written only at first activation and bound to the PostgreSQL database and configured origin. If it is absent, sign-in fails closed and identity readiness reports unavailable. An unclean PostgreSQL restart that clears unlogged tables also requires recovery qualification before sign-ins can resume. The dump contains installation, identity, credential public keys and the installation authority as of the snapshot. Verify the schema, credentials and key-ring readability only on an isolated instance. Keep the restored database off the live runtime network. A backup may predate identity changes, and this release has no mechanism to re-establish current identity and revocation authority from a restored snapshot. Full identity recovery, credential replacement and deployment recovery require qualification before productive use.
