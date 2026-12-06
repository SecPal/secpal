<!--
SPDX-FileCopyrightText: NOASSERTION
SPDX-License-Identifier: AGPL-3.0-only
-->

# SecPal

SecPal provides locally authorized first-administrator setup and passwordless sign-in. Installation administrators use hardware security keys. Ordinary users can activate an independently verified invitation, sign in with a passkey and manage their own authenticators. ASP.NET Core serves the React interface and API from one origin, and PostgreSQL stores installation and identity state. Set up an installation using the identity configuration in [Deployment](deploy/README.md#enable-installation-identity). See [ordinary user identity](deploy/README.md#ordinary-user-identity) for onboarding and recovery.

## Development

Use the .NET SDK in [global.json](global.json), the Node.js version in [.node-version](.node-version), and Podman or Docker. The test script starts an isolated PostgreSQL container with disposable credentials and data. Its default app port is 18080. Set `SECPAL_TEST_PORT` when that port is in use, or `CONTAINER_ENGINE=docker` to use Docker.

```sh
npm --prefix web ci
dotnet restore src/SecPal --locked-mode
dotnet build src/SecPal --no-restore
npm --prefix web run contract
npm --prefix web run typecheck
npm --prefix web run build
dotnet publish src/SecPal --no-restore -o artifacts/app
(cd web && npx --no-install playwright install --with-deps chromium)
scripts/integration-test artifacts/app
```

OpenAPI 3.1 is generated at build time. After changing an endpoint, regenerate and commit `web/src/api.schema.d.ts`. Check formatting with `dotnet format src/SecPal/SecPal.csproj --no-restore --verify-no-changes` and `npm --prefix web run format`.

To retain a development installation, provision a separate PostgreSQL 19 database called `secpal` using [roles.sql](deploy/roles.sql) and set its role credentials as described in [Deployment](deploy/README.md). Run the migration and start the published app using paths to private connection string files.

```sh
(cd artifacts/app && SECPAL_MIGRATION_CONNECTION_FILE=/path/to/migration dotnet SecPal.dll --migrate)
(cd artifacts/app && SECPAL_RUNTIME_CONNECTION_FILE=/path/to/runtime dotnet SecPal.dll --urls http://127.0.0.1:8080)
```

Open `http://127.0.0.1:8080/` to check the installation status. Run the integration script for the HTTPS browser workflow with the disposable identity fixture.

## License

SecPal's first-party files are licensed under the [GNU Affero General Public License v3.0 only](LICENSE). File-level licensing follows [REUSE](https://reuse.software/spec/). The bundled GlobalSign Root R46 certificate is distributed in full under [GlobalSign's certificate redistribution terms](LICENSES/LicenseRef-GlobalSign-Certificate-Redistribution.txt).
