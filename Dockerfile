# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM docker.io/library/node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY web/ ./
RUN npm run build

FROM mcr.microsoft.com/dotnet/sdk:11.0.101@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS backend
WORKDIR /src
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
COPY global.json ./
COPY src/SecPal/SecPal.csproj src/SecPal/packages.lock.json src/SecPal/
RUN dotnet restore src/SecPal --locked-mode
COPY src/SecPal/ src/SecPal/
COPY LICENSES/AGPL-3.0-or-later.txt LICENSES/
COPY --from=web /src/web/dist web/dist
RUN dotnet publish src/SecPal --no-restore -p:ContinuousIntegrationBuild=true -o /out

FROM mcr.microsoft.com/dotnet/aspnet:11.0.0@sha256:529e320c926237e4e65460db697c580d8f83c0c573bb340e6846a7e8d46cb8bf AS runtime
# Apply Ubuntu USN-9730-1 to the glibc packages inherited from the pinned base.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libc6 libc-bin libc-gconv-modules-extra \
    && apt-get install -y --no-install-recommends libjpeg-turbo-progs util-linux \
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
