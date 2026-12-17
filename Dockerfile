# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM docker.io/library/node:26.15.0-alpine3.25@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS web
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

FROM mcr.microsoft.com/dotnet/sdk:11.0.101@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS backend
# Both .NET bases include Ubuntu's standalone Pebble binary. Build and runtime invoke dotnet directly.
# Retire these build-stage pins when the pinned Microsoft SDK base includes the fixes.
RUN glibc=2.43-2ubuntu2.8 shadow=1:4.17.4-2ubuntu3.2 perl=5.40.1-7ubuntu0.6 \
    && set -- "libc6=$glibc" "libc-bin=$glibc" "libc-gconv-modules-extra=$glibc" \
        'dpkg=1.23.7ubuntu1.1' 'libzstd1=1.5.7+dfsg-3ubuntu0.1' 'tar=1.35+dfsg-4ubuntu0.5' \
        "login.defs=$shadow" "passwd=$shadow" "perl-base=$perl" \
        "libperl5.40=$perl" "perl=$perl" "perl-modules-5.40=$perl" \
    && apt-get -o APT::Update::Error-Mode=any update \
    && apt-get install -y --no-install-recommends --no-remove --only-upgrade "$@" \
    && for pin do \
        test "$(dpkg-query -W -f='${Status} ${Version}' "${pin%%=*}")" = "install ok installed ${pin#*=}" || exit 1; \
    done \
    && rm -- /usr/bin/pebble \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
COPY global.json ./
COPY src/SecPal/SecPal.csproj src/SecPal/packages.lock.json src/SecPal/
RUN dotnet restore src/SecPal --locked-mode
COPY src/SecPal/ src/SecPal/
COPY LICENSES/AGPL-3.0-or-later.txt LICENSES/
COPY --from=web /src/web/dist web/dist
RUN dotnet publish src/SecPal --no-restore -p:ContinuousIntegrationBuild=true -o /out

FROM mcr.microsoft.com/dotnet/aspnet:11.0.1@sha256:ec42ae2b180bd5ac1bb71d9aa746edacde13428a75ebc4d859917742a63edc30 AS runtime
# Retire these Ubuntu security pins as the pinned Microsoft base carries the fixes.
RUN glibc=2.43-2ubuntu2.8 shadow=1:4.17.4-2ubuntu3.2 perl=5.40.1-7ubuntu0.6 \
    && set -- "libc6=$glibc" "libc-bin=$glibc" "libc-gconv-modules-extra=$glibc" \
        'dpkg=1.23.7ubuntu1.1' 'libzstd1=1.5.7+dfsg-3ubuntu0.1' 'tar=1.35+dfsg-4ubuntu0.5' \
        "login.defs=$shadow" "passwd=$shadow" "perl-base=$perl" \
    && apt-get -o APT::Update::Error-Mode=any update \
    && apt-get install -y --no-install-recommends --no-remove --only-upgrade "$@" \
    && apt-get install -y --no-install-recommends libjpeg-turbo-progs util-linux \
    && for pin do \
        test "$(dpkg-query -W -f='${Status} ${Version}' "${pin%%=*}")" = "install ok installed ${pin#*=}" || exit 1; \
    done \
    && rm -- /usr/bin/pebble \
    && rm -rf /var/lib/apt/lists/*

FROM runtime AS guard-validator
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates cmake curl g++ \
    libjpeg-dev libssl-dev ninja-build zlib1g-dev
COPY scripts/build-guard-pdf-validator scripts/guard-validator.c /usr/local/src/
RUN bash /usr/local/src/build-guard-pdf-validator /opt/secpal/qpdf \
    && cc -std=c17 -O2 -Wall -Wextra -Werror /usr/local/src/guard-validator.c -o /opt/secpal/guard-validator

FROM runtime
WORKDIR /app
ARG REVISION
LABEL org.opencontainers.image.source="https://github.com/SecPal/secpal" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
ENV ASPNETCORE_HTTP_PORTS=8080
COPY --from=backend /out ./
COPY --from=guard-validator /opt/secpal/qpdf /opt/secpal/qpdf
COPY --from=guard-validator /opt/secpal/guard-validator ./
COPY LICENSE ./
COPY LICENSES/ ./LICENSES/
# Podman needs existing bind targets on a read-only container filesystem.
RUN mkdir /secrets && touch /secrets/runtime /secrets/migration
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecPal.dll"]
