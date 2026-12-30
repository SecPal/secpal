# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM docker.io/library/node:26.15.1-alpine3.25@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web
RUN apk --no-cache --repositories-file /dev/null --repository https://cdn.alpinelinux.org/v3.25/main upgrade busybox busybox-binsh ssl_client
# pnpm is acquired separately. The frontend build needs no root privileges.
RUN rm -f /usr/local/bin/npm /usr/local/bin/npx \
    && rm -rf /usr/local/lib/node_modules/npm \
    && for tool in npm npx; do ! command -v "$tool" || exit 1; done \
    && test ! -e /usr/local/lib/node_modules/npm \
    && find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && install -d -o node -g node /src/web
USER node
WORKDIR /src/web
COPY scripts/install-web-pnpm /usr/local/bin/install-web-pnpm
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
COPY --chown=node:node artifacts/pnpm-release/pnpm-linux-x64-musl.tar.gz /tmp/pnpm-linux-x64-musl.tar.gz
RUN SECPAL_PNPM_LIBC=musl SECPAL_PNPM_ARCHIVE=/tmp/pnpm-linux-x64-musl.tar.gz install-web-pnpm package.json /home/node/.local/pnpm \
    && rm -- /tmp/pnpm-linux-x64-musl.tar.gz
ENV PATH=/home/node/.local/pnpm:$PATH
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY LICENSES/Apache-2.0.txt /src/LICENSES/
COPY web/src/ ./src/
COPY web/public/brand/ ./public/brand/
RUN --network=none pnpm run build

FROM mcr.microsoft.com/dotnet/sdk:11.0.101-alpine3.25@sha256:ba7d6452ab5d25ece26febea838d550a0f673f6212c0840f55c6a6c0ba7e23b4 AS backend
RUN apk --no-cache --repositories-file /dev/null --repository https://cdn.alpinelinux.org/v3.25/main upgrade busybox busybox-binsh ssl_client
WORKDIR /src
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
COPY global.json ./
COPY src/SecPal/SecPal.csproj src/SecPal/packages.lock.json src/SecPal/
RUN dotnet restore src/SecPal --locked-mode -r linux-x64 -p:SelfContained=false -p:UseAppHost=false
COPY src/SecPal/ src/SecPal/
COPY LICENSES/AGPL-3.0-or-later.txt LICENSES/
COPY --from=web /src/web/dist web/dist
RUN dotnet publish src/SecPal --no-restore -r linux-x64 --no-self-contained -p:UseAppHost=false -p:ContinuousIntegrationBuild=true -o /out

# Use only the layout, application account and official .NET payload, never its OS layers.
FROM mcr.microsoft.com/dotnet/aspnet:11.0.1-resolute-chiseled-extra@sha256:62902a8f21a98ade71a906ba685357939da9c385528ca7b36a3708f04e676e7f AS dotnet

FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS guard-validator
COPY --from=backend /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY scripts/install-validator-dependencies /usr/local/src/
RUN bash /usr/local/src/install-validator-dependencies
COPY scripts/stage-runtime /usr/local/src/
RUN --network=none --mount=from=dotnet,target=/mcr bash /usr/local/src/stage-runtime
COPY scripts/build-guard-pdf-validator scripts/guard-validator.c scripts/stage-validator /usr/local/src/
ADD --checksum=sha256:31986cd56d18568373f89e7970d1836333c0077e1d55f8923e15181b9c3969b5 https://codeload.github.com/qpdf/qpdf/tar.gz/refs/tags/v12.4.4 /usr/local/src/qpdf.tar.gz
RUN --network=none bash /usr/local/src/stage-validator

FROM scratch AS runtime
COPY --from=guard-validator /runtime/ /
COPY --from=dotnet /usr/share/dotnet/ /usr/share/dotnet/
ENV APP_UID=1654 DOTNET_RUNNING_IN_CONTAINER=true DOTNET_VERSION=11.0.1 ASPNET_VERSION=11.0.1
WORKDIR /app
ARG REVISION
LABEL org.opencontainers.image.source="https://github.com/SecPal/secpal" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
ENV ASPNETCORE_HTTP_PORTS=8080
COPY --from=backend /out ./
COPY --from=guard-validator /ship/ /
COPY LICENSE ./
COPY LICENSES/ ./LICENSES/
USER 1654
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecPal.dll"]
