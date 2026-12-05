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
  -h db -U secpal_backup -d secpal --schema=secpal --format=custom > secpal.dump
```

A successful dump is required before publishing the local file to the backup destination. Keep the role provisioning and access to independent credential recovery available. To test recovery, provision roles in a fresh database on an isolated network. For this example the fresh database has hostname `db` on `secpal-recovery`. Create a temporary `secpal-recovery-pgpass` Podman secret in libpq password file format for the migration role on that database.

```sh
podman run --rm -i --network secpal-recovery --user 70:70 \
  --secret secpal-recovery-pgpass,target=pgpass,uid=70,mode=0400 \
  --env PGPASSFILE=/run/secrets/pgpass --entrypoint pg_restore "$pg_image" \
  -h db -U secpal_migration -d secpal --exit-on-error --single-transaction --no-owner < secpal.dump
```

Verify readiness and the installation state using the restored database before relying on that backup. Remove the temporary recovery credential after verification.
