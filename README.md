<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# SecPal

SecPal provides locally authorized first-administrator setup and passwordless sign-in. Installation administrators use hardware security keys. Ordinary users can activate an independently verified invitation, sign in with a passkey and manage their own authenticators. ASP.NET Core serves the React interface and API from one origin, and PostgreSQL stores installation and identity state. Set up an installation using the identity configuration in [Deployment](deploy/README.md#enable-installation-identity). See [ordinary user identity](deploy/README.md#ordinary-user-identity) for onboarding and recovery.

## Development

Use the .NET SDK in [global.json](global.json), the Node.js version in [.node-version](.node-version), and Podman or Docker. Download the pinned native pnpm release with your authorized GitHub CLI (`secpal-gh` on `secpal.dev`). The web bootstrap verifies the archive on Linux x86_64. The test script starts an isolated PostgreSQL container with disposable credentials and data. Its default app port is 18080. Set `SECPAL_TEST_PORT` when that port is in use, or `CONTAINER_ENGINE=docker` to use Docker.

For a container build, download `pnpm-linux-x64-musl.tar.gz` from the same pinned release into `artifacts/pnpm-release/`. The Linux amd64 Alpine builder uses that archive for a non-root frozen-lock install and bundles the static frontend with networking disabled. Only the resulting static assets are passed to the backend stage.

Node.js 26.15.0 lists x64 musl as Tier 2 and x64 glibc as Tier 1. The official Docker image documentation still describes amd64 musl as experimental. SecPal qualifies this combination for the frontend build on Linux amd64. [Node.js 26.15.0 platform support](https://github.com/nodejs/node/blob/v26.15.0/BUILDING.md#supported-platforms) · [Node Docker image variants](https://github.com/nodejs/docker-node#nodealpine)

```sh
pnpm_version="$(jq -er '.packageManager | ltrimstr("pnpm@")' web/package.json)"
gh release download "v$pnpm_version" --repo pnpm/pnpm --pattern pnpm-linux-x64.tar.gz --dir artifacts/pnpm-release
SECPAL_PNPM_ARCHIVE=artifacts/pnpm-release/pnpm-linux-x64.tar.gz \
  scripts/install-web-pnpm web/package.json "$PWD/artifacts/pnpm"
export PATH="$PWD/artifacts/pnpm:$PATH"
pnpm --dir web install --frozen-lockfile --ignore-scripts
dotnet restore src/SecPal --locked-mode
dotnet build src/SecPal --no-restore
pnpm --dir web run contract
pnpm --dir web run typecheck
pnpm --dir web run build
dotnet publish src/SecPal --no-restore -o artifacts/app
pnpm --dir web exec playwright install --with-deps chromium
dotnet publish src/SecPal --no-restore -p:SecPalSyntheticWork=Integration -o artifacts/synthetic
scripts/integration-test artifacts/app artifacts/synthetic
```

OpenAPI 3.1 is generated at build time. After changing an endpoint, regenerate and commit `web/src/api.schema.d.ts`. Check formatting with `dotnet format src/SecPal/SecPal.csproj --no-restore --verify-no-changes` and `pnpm --dir web run format`.

To retain a development installation, provision a separate PostgreSQL 19 database called `secpal` using [roles.sql](deploy/roles.sql) and set its role credentials as described in [Deployment](deploy/README.md). Run the migration and start the published app using paths to private connection string files.

```sh
(cd artifacts/app && SECPAL_MIGRATION_CONNECTION_FILE=/path/to/migration dotnet SecPal.dll --migrate)
(cd artifacts/app && SECPAL_RUNTIME_CONNECTION_FILE=/path/to/runtime dotnet SecPal.dll --urls http://127.0.0.1:8080)
```

Open `http://127.0.0.1:8080/` to check the installation status. Run the integration script for the HTTPS browser workflow with the disposable identity fixture.

## Brand identity

The application uses the original SecPal shield and browser icons from the archived frontend at revision `48f42a14e08de7e97314ff0b2fa5f1a62807490e`. Preserve these assets when developing the application. The shared Mantine theme uses the established SecPal blue and neutral palette, with separate contrast settings for light and dark surfaces. [Original assets](https://github.com/SecPal/legacy-frontend/tree/48f42a14e08de7e97314ff0b2fa5f1a62807490e/public)

## License

SecPal's first-party material is licensed under the [GNU Affero General Public License version 3 or later](LICENSE) (`AGPL-3.0-or-later`). File-level licensing and copyright notices follow [REUSE](https://reuse.software/spec/). The original SecPal brand assets retain their established copyright notices.

The Gradle wrapper script and JAR are distributed under the [Apache License 2.0](LICENSES/Apache-2.0.txt). The bundled GlobalSign Root R46 certificate is distributed in full under [GlobalSign's certificate redistribution terms](LICENSES/LicenseRef-GlobalSign-Certificate-Redistribution.txt).
