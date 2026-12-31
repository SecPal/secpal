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

FROM mcr.microsoft.com/dotnet/sdk:11.0.101-alpine3.25@sha256:ba7d6452ab5d25ece26febea838d550a0f673f6212c0840f55c6a6c0ba7e23b4 AS sdk
FROM sdk AS backend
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

# Microsoft Chiseled Extra with a single locked Ubuntu servicing delta (see stage-runtime).
FROM mcr.microsoft.com/dotnet/aspnet:11.0.1-resolute-chiseled-extra@sha256:62902a8f21a98ade71a906ba685357939da9c385528ca7b36a3708f04e676e7f AS dotnet

FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS guard-validator
COPY --from=sdk /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY scripts/install-validator-dependencies /usr/local/src/
RUN bash /usr/local/src/install-validator-dependencies
COPY scripts/build-guard-pdf-validator /usr/local/src/
ADD --checksum=sha256:31986cd56d18568373f89e7970d1836333c0077e1d55f8923e15181b9c3969b5 https://codeload.github.com/qpdf/qpdf/tar.gz/refs/tags/v12.4.4 /usr/local/src/qpdf.tar.gz
RUN --network=none bash /usr/local/src/build-guard-pdf-validator /opt/secpal/qpdf /usr/local/src/qpdf.tar.gz
COPY scripts/guard-validator.c scripts/build-guard-page scripts/guard-confinement.h scripts/guard-page.c scripts/guard-png.h /usr/local/src/
ADD --checksum=sha256:1e2434609bd7eef4c9c180ef67b68d8b37b6b46657e569d9acc0bb9bf9345922 https://codeload.github.com/ArtifexSoftware/mupdf/legacy.tar.gz/7f219ad862f17bb33eb1f4f716a8c03c1b588d9e /usr/local/src/mupdf.tgz
ADD --checksum=sha256:81d7bc51d37f5f2f48027ce1d50d504e5364ac96355597935c33a22a55eda41a https://codeload.github.com/ArtifexSoftware/thirdparty-freetype2/legacy.tar.gz/0a0221a1347e2f1e07c395263540026e9a0aa7c7 /usr/local/src/freetype.tgz
ADD --checksum=sha256:9885edde3913b7988bea6c46a8325090db5d342cb5a3c2ae7e7493c80bdd03f1 https://codeload.github.com/ArtifexSoftware/thirdparty-libjpeg/legacy.tar.gz/627faae398468d5d11e3d694dc325432f734b5c4 /usr/local/src/libjpeg.tgz
ADD --checksum=sha256:ac4b8c16c863ad6ba15cc82934f6ea33ea56934e83297d1ebca28cf03334a3cb https://codeload.github.com/ArtifexSoftware/jbig2dec/legacy.tar.gz/dc15c39bbbddc90f79c14563d2eb5a794106be8f /usr/local/src/jbig2dec.tgz
ADD --checksum=sha256:8017302566f54b8bc47bb2f38daf5b4bfd6ba0522cf07837db14ca49fab7de93 https://codeload.github.com/ArtifexSoftware/thirdparty-openjpeg/legacy.tar.gz/957029eb875eee1118743f200cb86da9d8289de2 /usr/local/src/openjpeg.tgz
ADD --checksum=sha256:617b5545e4853c630242647eeba0fb849acd407a5ad6446d765ed160e07fed41 https://codeload.github.com/ArtifexSoftware/thirdparty-lcms2/legacy.tar.gz/d69c64417c4a33a4629957fc0e08f4f4c5abcc3d /usr/local/src/lcms2.tgz
RUN --network=none bash /usr/local/src/build-guard-page /ship/app /usr/local/src
COPY scripts/stage-runtime scripts/stage-validator /usr/local/src/
RUN --network=none --mount=from=dotnet,target=/mcr bash /usr/local/src/stage-runtime
COPY LICENSE /license/app/
COPY LICENSES/ /licenses/app/LICENSES/
RUN --network=none bash /usr/local/src/stage-validator

FROM scratch AS document-tools
COPY --from=guard-validator /runtime/ /
COPY --link --from=guard-validator /managed/ /
ENV APP_UID=1654 DOTNET_RUNNING_IN_CONTAINER=true DOTNET_VERSION=11.0.1 ASPNET_VERSION=11.0.1
WORKDIR /app
ARG REVISION
LABEL org.opencontainers.image.source="https://github.com/SecPal/secpal" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
ENV ASPNETCORE_HTTP_PORTS=8080
COPY --link --from=guard-validator /ship/ /
COPY --link --from=guard-validator /license/ /
COPY --link --from=guard-validator /licenses/ /
USER 1654
EXPOSE 8080
ENTRYPOINT ["dotnet", "SecPal.dll"]

FROM document-tools AS product
COPY --from=backend /out ./

# Opt-in qualification only. No package installation or change to the shared tools.
FROM guard-validator AS ocr-builder
ADD --checksum=sha256:bf61d070dd84511d34b84c279fe4c473e62a58b71724476efa1a736171755ebb https://codeload.github.com/DanBloomberg/leptonica/legacy.tar.gz/13275a278eb55b5746e33f95fbf5a2c8f604b3ab /archives/leptonica.tar.gz
ADD --checksum=sha256:0511a17da9a740eab4fe90ddf8836c3660669303e4250550015ad9d3ead36922 https://codeload.github.com/tesseract-ocr/tesseract/legacy.tar.gz/fd17c671c51d6f752f5497345b8cd789297042a6 /archives/tesseract.tar.gz
ADD --checksum=sha256:9fefa09dfe8fdde390a17259b9df3e2fe1fd6294d1ccad9f25a06371f3fc4501 https://snapshot.ubuntu.com/ubuntu/20261219T120000Z/pool/universe/t/tesseract-lang/tesseract-ocr-deu_4.1.0-2build1_all.deb /archives/tesseract-ocr-deu_4.1.0-2build1_all.deb
ADD --checksum=sha256:cfd4055be0740a651c80b82dcddee67d4635510a092a2a4dc86eff54589a557e https://snapshot.ubuntu.com/ubuntu/20261219T120000Z/pool/universe/t/tesseract-lang/tesseract-ocr-eng_4.1.0-2build1_all.deb /archives/tesseract-ocr-eng_4.1.0-2build1_all.deb
COPY scripts/build-document-ocr scripts/stage-ocr-models scripts/document-ocr.c scripts/document-ocr-policy.c scripts/document-ocr-formats.c scripts/guard-confinement.h /ocr/scripts/
COPY LICENSES/Apache-2.0.txt /ocr/LICENSES/
RUN --network=none bash /ocr/scripts/build-document-ocr /archives /stage

FROM product AS runtime-ocr
COPY --from=ocr-builder /stage/app/ /app/

FROM product AS runtime
