#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bind effective-stage inventories to a protected product build."""

from collections import Counter
import hashlib
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
import re
import sys
import runpy

NATIVE = runpy.run_path(str(Path(__file__).with_name("native_inventory.py")))

STAGES = ("web", "backend", "guard-validator")
TARGETS = tuple(f"effective-{stage}" for stage in STAGES)
CHECKED_INPUTS = {
    "Dockerfile": "Dockerfile",
    "docker-bake.hcl": "docker-bake.hcl",
    "web/pnpm-lock.yaml": "pnpm-lock.yaml",
    "src/SecPal/packages.lock.json": "packages.lock.json",
}
# The Dockerfile runs the pinned installer, which checks the archive against the recipe's SHA-256.
PNPM_ARCHIVE = "artifacts/pnpm-release/pnpm-linux-x64-musl.tar.gz"
INPUTS = (*CHECKED_INPUTS, PNPM_ARCHIVE)
DIGEST = r"sha256:[0-9a-f]{64}"


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


# Only first-parent protected publications from the introduction of Bake
# through the last three-base build. Unknown revisions always use today's rules.
FIRST_BAKE = "4f1eb6877b5500b20e7714776df3518489771df4"
# SHA-256 of the historical data file at each protected revision. No historical code runs.
ARCHIVE_REVIEWS = {
    **dict.fromkeys("""
025f815cb783b392bc890fda7fa5a458a95aa942
37f987c3e574b164cbadd7c9e6044e104fd7f2d3
585045c598042443ad1c6818f7de0ca3de5c6560
b2c241b70f60eb90a69de417a5be0d15a86a21a6
cdd984d716b1fa108ecb78a18cadefe71e45ddb7
d30f5a571addb5967635401b5de4596dd4ed6320
f4a80e7d08e20d40877a4b5a328de81c077fe96d
f9eefc057ab79480a3951256ee84af44344a15db
""".split(), "562c485868762e77985d9cc898da24dd377f81047d9b740cea272bfb19278222"),
    **dict.fromkeys("""
061cf621ac71e36fac759b7bf7f5781985704716
231bc33dc0ca9629d3c1078cc6f62f7805716ab3
561838400000b284279d055d030aa7df22f40d7d
5a92cf6b3172453307a41c6cb6f56531fb50128c
852d07c62450e74cbddf9bba635ceb00e5917a52
9da9d483d536065cba7496251bf793713a4a2287
9ef9138714b68862c6794a29b40779b2a554259a
b0020aa894346f302d40bd167329345a4eab45f8
""".split(), "4a338f6fe218eddd305953b8a4853375c134fef5e140c115e4aa25b89d82cff3"),
    **dict.fromkeys("""
12bbbe6a40e6a700edff4d49c9231717d1d4d029
167b28e981656680b2a4d27265fd067d7ca8910d
5357757c0d0aa412cd9532fbfaee47abe7e53b3a
5eb099becf7d54f30798d69b8292629f2240ee06
61aecfffe5bb18ea3f5c7ae57d31acf61a09d4e9
66fab038394bbb59ec35eb29aae23e1544e8eabe
6c9ded5988fa153620e65efe32c8c1f5d401a8b2
77eaaef69a7336158207f60f78f3ef9480aec657
8188b53c8ee70eaa218421af5d946ca7ba752750
""".split(), "be2b0c2ed5d4cc0fa002fdb555479b97706bca0f4679126a4bf51377058b52b3"),
    **dict.fromkeys("""
8e8b263f5fc886b97855970cad05b599a02809ba
8ea14f760d5959835cabc37f0084397ff00c8714
95b062a2790b7718e025a7605c81f88cd9650bc8
""".split(), "97f3316f9dd5ffe03398926e42269e0f0c817756e2305b75f72ab3f710a06826"),
}
OLD_SUMMARIES = frozenset(ARCHIVE_REVIEWS) | {FIRST_BAKE}
# Only the earlier workflows recorded trigger.json exclusively on repository dispatch.
FALLBACK_ONLY = OLD_SUMMARIES - frozenset("""
12bbbe6a40e6a700edff4d49c9231717d1d4d029
167b28e981656680b2a4d27265fd067d7ca8910d
5357757c0d0aa412cd9532fbfaee47abe7e53b3a
5eb099becf7d54f30798d69b8292629f2240ee06
61aecfffe5bb18ea3f5c7ae57d31acf61a09d4e9
66fab038394bbb59ec35eb29aae23e1544e8eabe
6c9ded5988fa153620e65efe32c8c1f5d401a8b2
77eaaef69a7336158207f60f78f3ef9480aec657
8188b53c8ee70eaa218421af5d946ca7ba752750
852d07c62450e74cbddf9bba635ceb00e5917a52
8e8b263f5fc886b97855970cad05b599a02809ba
8ea14f760d5959835cabc37f0084397ff00c8714
95b062a2790b7718e025a7605c81f88cd9650bc8
""".split())
THREE_BASES = OLD_SUMMARIES | frozenset("""
71a58e3d7edc940b277ae13ceb50a3ea872bf363
da73ed204f890d7cf9301ae6df05f1f3ecf64112
a578b14393b6c03b0bfb09fc332d36a9e62b9c37
e9eec608a18fb5cadfc6bf468c70ed4a4e1ed8e7
""".split())

EXTRA_INPUTS = {path: "recipe/" + Path(path).name.lstrip(".") for path in (
    "global.json", "src/SecPal/SecPal.csproj", "web/package.json", "web/pnpm-workspace.yaml",
    "scripts/install-web-pnpm", "scripts/guard-validator.c",
    "scripts/install-validator-dependencies", "scripts/stage-validator", ".dockerignore",
)}


def checked_inputs(revision):
    if revision in THREE_BASES:
        return CHECKED_INPUTS
    files = CHECKED_INPUTS | EXTRA_INPUTS
    if revision not in INHERITED_RUNTIME:
        files["scripts/stage-runtime"] = "recipe/stage-runtime"
    return files if revision in BEFORE_PAGE else files | PAGE_INPUTS


def attested_inputs(revision, inputs):
    files = checked_inputs(revision)
    # A published pre-renderer image included one additional recipe member.
    # Pin its path (not just the member count); never add it to new builds.
    if revision in BEFORE_PAGE and revision not in THREE_BASES:
        extra = set(inputs) - files.keys() - {PNPM_ARCHIVE}
        if len(extra) != 1 or hashlib.sha256(next(iter(extra)).encode()).hexdigest() != NATIVE["ARCHIVED_RECIPE"]:
            raise ValueError("Unexpected archived recipe member")
        source, = extra
        files = files | {source: "recipe/" + Path(source).name}
    if set(inputs) != {*files, PNPM_ARCHIVE}:
        raise ValueError("Unexpected effective build inputs")
    return files


def base_count(revision):
    return 3 if revision in THREE_BASES else 4


def validate_bases(revision, bases):
    if (not isinstance(bases, list) or len(bases) != base_count(revision)
            or len(set(bases)) != len(bases) or any(not re.fullmatch(r"[^@\s]+@" + DIGEST, b) for b in bases)):
        raise ValueError("Unexpected external base inventory")


def fresh_snapshot(script, now):
    stamp, = re.findall(r"^snapshot=(\d{8}T\d{6}Z)$", script, re.M)
    snapshot = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    if not timedelta(0) <= now - snapshot <= timedelta(days=7):
        raise ValueError("Renew the validator snapshot before building")


# First four-base publication, before the two Alpine upgrades. Only a
# verified historical revision can use this Dockerfile and Bake graph.
BEFORE_REFRESH = "851c9cd473da7a3ffc1154119b23941b2d665731"

# Protected main revisions preceding checksum-pinned source acquisition.
BEFORE_SOURCE_ADD = frozenset("""
24c5bdba14238731924ee6874294f78f24bdcb05
07bf2481b3ee3ed6adf941bc250fa460817e838b
8355d3f33fc618ecc3ae8aa922463d4fd5828ffd
71370154e85b20af903f1008b2711f6fa1e2f93c
fc996efdb1ad7a0d20ecf6edd453eeff9a223f52
338dee3e14820944965b62b0b8dcab66e341e512
04b35445faf8727664dc9853f0138c399f5db324
4c200d9e25c9406f2982c878f2b25070c0131c5b
338d6df111bff6043a8e747019f09c2372ed6ab6
d7bbb70521a69e50e1a74055956b28e2307ba31f
4a22bec65bafb013b5b9ae4901b929fff41328fe
64196b3bf4bcf610a31ab08609e87f28ec7c8aed
72ed05c83b661cdee2d682ea21d5a54f9887cc56
addf9e676401acbec88bc24c48f2eb2b90fe7842
850ce62a4a6cc585d3a2d19deafd589e6d7748f0
0b8665e989e34c2eb23c46792f2693ad0494a4fe
0e830d96f9c087acbc13d9d19a2dc40b9f084205
e51184bd1a4c9f9bd028f75dbee5814698468726
005d50e1243ae658136062426a3b00dcabe360d6
0fe9025ed2859429e1cffa9606a44fbb2208a3dd
b2a78ec8a64c67053c6cc51c6190709d194ba38b
1a8e095a47ebe8669cab62a93d74e8b62cbd120c
00307c8d33e2ddc59ce8532e0c071599feee0657
""".split())

# Protected first-parent revisions using the original refreshed web builder.
# Membership records the source recipe, not whether publication succeeded.
# A new build never selects its own profile by declaring a base digest.
NODE_26_15_0_REVISIONS = BEFORE_SOURCE_ADD | frozenset("""
aeb11395f9082c1bb158ae3f7bdd367a29adda95
00e4735f8110b630de5d3dda1b5687b1c4512ebe
bbdc066f7c699090d4044f043aeb9428df1b8390
551774b899c4dce6cda99e4db61433524c63d7ab
8e94dc9c53ed6604b20f8946e9e142053855d946
9b535cc96adcc94edf61cdf317944674e052b7bf
abcb6983528880c898dee8f353831a959f84ced9
""".split())
# Only these protected four-base revisions inherited the MCR operating system.
INHERITED_RUNTIME = NODE_26_15_0_REVISIONS | {
    BEFORE_REFRESH, "269941eb4b4adb2e573a68d8e4f58ddf11e409a5",
}
NODE_26_15_0_ROOTFS = ("sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3", [
    "sha256:192ef72f2d77ba1ab2ecf129e48326122398b53a3b67f8b5301e97c807a02eb3",
    "sha256:cb16d5b7b66a34551322f4b057fd7634710a35b1d1c8358e921053f0c7caed29",
    "sha256:8c3e809fbdec1da7c05650152fb017b3f259ca318b64bd2b815b7967c93426d2",
])

# Protected scratch-runtime revisions before the renderer. All use the
# same Dockerfile; each publication must still bind its own source inputs.
BEFORE_PAGE = INHERITED_RUNTIME | frozenset("""
98cc5800830e0812699905da81742a46c0b62c6d
71e3478e1066c5cb10e48a4ac1d950b3d3810ce4
80660cbac161ce9e26e49143a6c775294eff1078
f4d004e5a68c1da36b63fe441dc58081fd657cd0
""".split())
PRE_RENDERER_INHERITED_SHA256 = "8773c120d6253cf6e7fbf1b8a0217876780eef10640f5b67bec6def988681374"
PRE_RENDERER_SCRATCH_SHA256 = "11a91c06858736cd0503b58431699cd4a75d3be4d735eb7b25731d6239b02ff5"
PAGE_INPUTS = {f"scripts/{name}": f"recipe/{name}" for name in
               ("build-guard-page", "guard-confinement.h", "guard-page.c", "guard-png.h")}

# Ordered rootfs.diff_ids of each pinned linux/amd64 image configuration.
# The APK transaction is the first filesystem change after this prefix.
BUILDER_ROOTFS = {
    "web": ("sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33", [
        "sha256:192ef72f2d77ba1ab2ecf129e48326122398b53a3b67f8b5301e97c807a02eb3",
        "sha256:d931432ffed1eed79f93209c0bd5f5558e9f2166e766ec62c6903b0dbc31cafd",
        "sha256:35c37da18b187e42ce28bdbb82efbf1bfe812115545da5bd479b851b4ddd9bab",
    ]),
    "backend": ("sha256:ba7d6452ab5d25ece26febea838d550a0f673f6212c0840f55c6a6c0ba7e23b4", [
        "sha256:192ef72f2d77ba1ab2ecf129e48326122398b53a3b67f8b5301e97c807a02eb3",
        "sha256:79ff539917f9f8ed61d90a4ab08e07cad87cb26e7f2476ff91a20b619256f244",
        "sha256:c8f2b5b54b1509876fab94fd92103c11d14c8e8b5993a1f793036948fc857ec0",
        "sha256:e0d7fa07c25224aafa630f40ac67617f25f288476dae11563f69e87952c8aa9f",
        "sha256:2ce5c58fcbdd90b08c1c36892ea1694fdb9ff37f58f0b8049fc069cc689683aa",
        "sha256:2626ce6dc229f12de6abdd42b86d0a1995c47b5545e4fb21e19de112144c46f9",
        "sha256:07163a5ac56b8a2fb66e52a40d314ade938fe2fd1659aea85986b7ae0df42d9d",
        "sha256:723cb21233e406f2efa14b1d1b776ab2fe1b9257399cd6695e6d224e46c55008",
        "sha256:5b6bb552bdaffcbac8dad3b49f798f61b0adefbf33d92cfee9d7b0f4df45470c",
        "sha256:e4eef3194b5df97169a7ec338f3048b0221fad7199170a4da719390b4a666217",
        "sha256:605e13e65bb1bf0a34ba19207ff3b68040e0d445a852962ef4a0deec751fca36",
    ]),
}
REFRESH = ("RUN apk --no-cache --repositories-file /dev/null --repository "
           "https://cdn.alpinelinux.org/v3.25/main upgrade busybox busybox-binsh ssl_client")


def recipe(dockerfile, bake, sdk, *, revision=None):
    # The reviewed Bake file fixes platform, revision argument, tags and target
    # inheritance. Use an explicit -f to prevent discovery of override files.
    historical = revision == BEFORE_REFRESH
    bake_hash = ("eb97f07cb3960f1735d9a5e5ae78c906971ed635d72209ea9dcfacea0483f6f0" if historical else
                 "72014458768155585886c1c94fe85a5932f6eaf5a35431e8f71c6a216e2d6c8e" if revision in BEFORE_PAGE else
                 "6e87f7738e97908dec4f5ae5234b3ea80f9756d2c620cdc99bd9bf7999351526")
    if hashlib.sha256(bake.encode()).hexdigest() != bake_hash:
        raise ValueError("Unreviewed Bake graph")
    version = json.loads(sdk)["sdk"]["version"]
    if (not re.fullmatch(r"11\.0\.\d{3}", version)
            or json.loads(sdk) != {"sdk": {"version": version, "rollForward": "disable", "allowPrerelease": False}}):
        raise ValueError("Expected an exact stable .NET SDK")
    inherited = revision in INHERITED_RUNTIME
    dotnet = r"mcr\.microsoft\.com/dotnet/aspnet:(11\.0\.\d+)-resolute-chiseled-extra"
    patterns = {
        "web": r"docker\.io/library/node:26\.\d+\.\d+-alpine3\.25",
        "backend": re.escape("mcr.microsoft.com/dotnet/sdk:" + version + "-alpine3.25"),
        "guard-validator": re.escape("docker.io/library/ubuntu:26.04"),
        "runtime" if inherited else "dotnet": dotnet,
    }
    shared = revision not in BEFORE_PAGE
    final = "document-tools" if shared else "runtime"
    ca = "sdk" if shared else "backend"
    stages = (*STAGES, "runtime") if inherited else ("web", "backend", "dotnet", "guard-validator", final)
    internal = {} if inherited else {final: "scratch"}
    if shared:
        stages = ("web", "sdk", "backend", "dotnet", "guard-validator", final,
                  "product", "ocr-builder", "runtime-ocr", "runtime")
        internal.update({"backend": "sdk", "product": final, "ocr-builder": "guard-validator",
                         "runtime-ocr": "product", "runtime": "product"})
        patterns["sdk"] = patterns.pop("backend")
    pending = iter(stages)
    stage = None
    dotnet_version = None
    bases = []
    instructions = []
    for line in dockerfile.replace("\\\n", " ").splitlines():
        line = line.strip()
        if re.match(r"#\s*(?:syntax|escape)\s*=", line, re.I):
            raise ValueError("Unexpected Dockerfile parser directive")
        if not line or line.startswith("#"):
            continue
        op = line.split()[0]
        if op == "FROM":
            stage = next(pending, None)
            if stage is None:
                raise ValueError("Additional stage")
            if stage in internal:
                if line != f"FROM {internal[stage]} AS {stage}":
                    raise ValueError("Unexpected internal stage")
                continue
            match = re.fullmatch(f"FROM ({patterns[stage]}@{DIGEST}) AS {stage}", line)
            if not match:
                raise ValueError("Unexpected stage or unpinned base")
            bases.append(match[1])
            if stage == "dotnet":
                dotnet_version = match[2]
        elif not bases or op not in {"ADD", "COPY", "RUN", "USER", "WORKDIR", "ENV", "ARG", "LABEL", "EXPOSE", "ENTRYPOINT"}:
            raise ValueError("Unexpected Dockerfile instruction")
        else:
            instructions.append((stage, line))
    if next(pending, None) is not None:
        raise ValueError("Incomplete stage graph")
    validate_bases(None, bases)
    # The order matters: a user switch, working directory or COPY can change the next RUN.
    if historical and hashlib.sha256(dockerfile.encode()).hexdigest() != (
            "bbb5e6b64f3440ffada3907e8a11c38f2fe91818cf9bbef1c08ae5a30dc66ebe"):
        raise ValueError("Unexpected historical Dockerfile")
    if revision in BEFORE_SOURCE_ADD and hashlib.sha256(dockerfile.encode()).hexdigest() != (
            "e339c083a3c9ea444a5665fc66b44cb7e0f03c8911a174a290f34c3d0d74f5d7"):
        raise ValueError("Unexpected pre-ADD Dockerfile")
    page_steps = []
    product_steps = []
    if shared:
        product_steps.append(("product", "COPY --from=backend /out ./"))
        for name, (_, checksum, url) in NATIVE["OCR_SOURCES"].items():
            archive = name + ".tar.gz" if name in NATIVE["OCR_LINKS"] else Path(url).name
            product_steps.append(("ocr-builder", f"ADD --checksum=sha256:{checksum} {url} /archives/{archive}"))
        product_steps.extend([
            ("ocr-builder", f'COPY {" ".join(NATIVE["OCR_INPUTS"])} /ocr/scripts/'),
            ("ocr-builder", "COPY LICENSES/Apache-2.0.txt /ocr/LICENSES/"),
            ("ocr-builder", "RUN --network=none bash /ocr/scripts/build-document-ocr /archives /stage"),
            ("runtime-ocr", "COPY --from=ocr-builder /stage/app/ /app/"),
        ])
        page_steps.extend([
            ("guard-validator", f"COPY scripts/guard-validator.c {' '.join(PAGE_INPUTS)} /usr/local/src/"),
        ])
        for name, (_, repo, commit, checksum) in NATIVE["PAGE_SOURCES"].items():
            url = NATIVE["page_url"](repo, commit)
            page_steps.append(("guard-validator", f"ADD --checksum=sha256:{checksum} {url} /usr/local/src/{name}.tgz"))
        page_steps.extend([
            ("guard-validator", "RUN --network=none bash /usr/local/src/build-guard-page /ship/app /usr/local/src"),
            ("guard-validator", "COPY scripts/stage-runtime scripts/stage-validator /usr/local/src/"),
            ("guard-validator", "RUN --network=none --mount=from=dotnet,target=/mcr bash /usr/local/src/stage-runtime"),
            ("guard-validator", "COPY LICENSE /license/app/"),
            ("guard-validator", "COPY LICENSES/ /licenses/app/LICENSES/"),
        ])
    elif not historical and revision not in BEFORE_SOURCE_ADD:
        if revision in NODE_26_15_0_REVISIONS:
            expected = "857731135a94cd13dd404a4f1598d4fcba3ceb83f9deccc558b5643d0a57c677"
        elif inherited:
            expected = PRE_RENDERER_INHERITED_SHA256
        else:
            expected = PRE_RENDERER_SCRATCH_SHA256
        if hashlib.sha256(dockerfile.encode()).hexdigest() != expected:
            raise ValueError("Unexpected pre-renderer Dockerfile")
    # Every pre-renderer graph is already pinned in full above. Never
    # reconstruct or execute those obsolete stages for a new build.
    if not shared:
        return bases
    if instructions != [
            *([] if historical else [("web", REFRESH)]),
            ("web", 'RUN rm -f /usr/local/bin/npm /usr/local/bin/npx'
                    '      && rm -rf /usr/local/lib/node_modules/npm'
                    '      && for tool in npm npx; do ! command -v "$tool" || exit 1; done'
                    '      && test ! -e /usr/local/lib/node_modules/npm'
                    '      && find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm /6000 -exec chmod a-s {} +'
                    '      && install -d -o node -g node /src/web'),
            ("web", 'USER node'),
            ("web", 'WORKDIR /src/web'),
            ("web", 'COPY scripts/install-web-pnpm /usr/local/bin/install-web-pnpm'),
            ("web", 'COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./'),
            ("web", 'COPY --chown=node:node artifacts/pnpm-release/pnpm-linux-x64-musl.tar.gz /tmp/pnpm-linux-x64-musl.tar.gz'),
            ("web", 'RUN SECPAL_PNPM_LIBC=musl SECPAL_PNPM_ARCHIVE=/tmp/pnpm-linux-x64-musl.tar.gz install-web-pnpm package.json /home/node/.local/pnpm'
                    '      && rm -- /tmp/pnpm-linux-x64-musl.tar.gz'),
            ("web", 'ENV PATH=/home/node/.local/pnpm:$PATH'),
            ("web", 'RUN pnpm install --frozen-lockfile --ignore-scripts'),
            ("web", 'COPY web/index.html web/tsconfig.json web/vite.config.ts ./'),
            ("web", 'COPY LICENSES/Apache-2.0.txt /src/LICENSES/'),
            ("web", 'COPY web/src/ ./src/'),
            ("web", 'COPY web/public/brand/ ./public/brand/'),
            ("web", 'RUN --network=none pnpm run build'),
            *([] if historical else [("backend", REFRESH)]),
            ("backend", 'WORKDIR /src'),
            ("backend", 'ENV DOTNET_CLI_TELEMETRY_OPTOUT=1'),
            ("backend", 'COPY global.json ./'),
            ("backend", 'COPY src/SecPal/SecPal.csproj src/SecPal/packages.lock.json src/SecPal/'),
            ("backend", 'RUN dotnet restore src/SecPal --locked-mode -r linux-x64 -p:SelfContained=false -p:UseAppHost=false'),
            ("backend", 'COPY src/SecPal/ src/SecPal/'),
            ("backend", 'COPY LICENSES/AGPL-3.0-or-later.txt LICENSES/'),
            ("backend", 'COPY --from=web /src/web/dist web/dist'),
            ("backend", 'RUN dotnet publish src/SecPal --no-restore -r linux-x64 --no-self-contained -p:UseAppHost=false -p:ContinuousIntegrationBuild=true -o /out'),
            ("guard-validator", f'COPY --from={ca} /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt'),
            ("guard-validator", 'COPY scripts/install-validator-dependencies /usr/local/src/'),
            ("guard-validator", 'RUN bash /usr/local/src/install-validator-dependencies'),
            *page_steps,
            ("guard-validator", 'RUN --network=none bash /usr/local/src/stage-validator'),
            (final, 'COPY --from=guard-validator /runtime/ /'),
            (final, 'COPY --link --from=guard-validator /managed/ /'),
            (final, f'ENV APP_UID=1654 DOTNET_RUNNING_IN_CONTAINER=true DOTNET_VERSION={dotnet_version} ASPNET_VERSION={dotnet_version}'),
            (final, 'WORKDIR /app'),
            (final, 'ARG REVISION'),
            (final, 'LABEL org.opencontainers.image.source="https://github.com/SecPal/secpal"  '
                        '      org.opencontainers.image.revision="${REVISION}"  '
                        '      org.opencontainers.image.licenses="AGPL-3.0-or-later"'),
            (final, 'ENV ASPNETCORE_HTTP_PORTS=8080'),
            *[(final, f'COPY --link --from=guard-validator /{tree}/ /') for tree in ("ship", "license", "licenses")],
            (final, 'USER 1654'),
            (final, 'EXPOSE 8080'),
            (final, 'ENTRYPOINT ["dotnet", "SecPal.dll"]'),
            *product_steps,
    ]:
        raise ValueError("Unexpected build instructions or stage order")
    return bases


def verify_recipe(revision, build, member):
    validate_bases(revision, build["bases"])
    inputs = build["inputs"]
    files = attested_inputs(revision, inputs)
    for source, name in files.items():
        if hashlib.sha256(member("inputs/" + name)).hexdigest() != inputs[source]:
            raise ValueError(f"Effective-stage inputs differ from the assessed source: {source}")
    if revision not in THREE_BASES:
        if recipe(*(member("inputs/" + files[path]).decode() for path in
                    ("Dockerfile", "docker-bake.hcl", "global.json")), revision=revision) != build["bases"]:
            raise ValueError("Attested bases differ from the recipe")
    checksum = member("inputs/effective-build-pnpm.sha256").decode("ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", checksum) or checksum != inputs[PNPM_ARCHIVE]:
        raise ValueError("The acquired pnpm archive differs from the attested build input")


def resolved_packages(data):
    return {(row["Type"], package["Name"].lower(), NATIVE["package_version"](package))
            for row in data["Results"] for package in row.get("Packages") or []}


def verify_manifests(sbom, scan, stage):
    applications = [c for c in sbom["components"] if c.get("type") == "application"]
    if not applications:
        if stage in ("backend", "runtime"):
            raise ValueError("Missing .NET manifests")
        return
    graph = {edge["ref"]: edge.get("dependsOn", []) for edge in sbom["dependencies"]}
    packages = {c["bom-ref"]: c for c in sbom["components"] if c.get("purl")}
    for application in applications:
        pending = set(graph[application["bom-ref"]])
        reached = set()
        while pending:
            ref = pending.pop()
            if ref not in reached:
                reached.add(ref)
                pending.update(graph.get(ref, []))
        refs = reached.intersection(packages)
        target, = [row for row in scan["Results"] if row["Target"] == application["name"] and row.get("Packages")]
        if stage == "runtime":
            # A direct image scan has no CycloneDX references.
            expected = Counter(packages[ref]["purl"] for ref in refs)
            actual = Counter(pkg["Identifier"]["PURL"] for pkg in target["Packages"])
        else:
            expected = Counter(refs)
            actual = Counter(pkg["Identifier"]["BOMRef"] for pkg in target["Packages"])
        if not refs or actual != expected:
            raise ValueError("Incomplete manifest package inventory")


# The reviewed Linux x64 compiler is a single executable in pnpm's content
# store. The wrapper's version is NOT a Go version for its main module.
TSC_ROOT = "github.com/microsoft/TypeScript/tsc"
TSC_GO = {
    TSC_ROOT: None,
    "stdlib": "v1.27.5",
    "github.com/klauspost/cpuid/v2": "v2.2.10",
    "github.com/mackerelio/go-osstat": "v0.2.8",
    "github.com/zeebo/xxh3": "v1.1.0",
    "golang.org/x/sync": "v0.25.0",
    "golang.org/x/sys": "v0.50.0",
    "golang.org/x/term": "v0.48.0",
    "golang.org/x/text": "v0.44.0",
}
TSC_INTEGRITY = "sha512-LSv/JtN5OWFCbptROBUlqgGaYF1f7oF8jDCvrZiGIUQJZZEfCWI6QPVzV3L/o8at0PavPSzrjVhfUPdpJvg0cg=="
TSC_SHA256 = "f76823e3c40a8aa7536129bb806afdc6d5c4ecde6d59cf5f275940ad5bc9176f"
TSC_SHA512 = ("03fcc407ae20de95f57e003b5d92673698a987d324dcb757a5f4dbde05a4b30c"
              "874a8c5f9c356d00c693b38ce809ca4cf65055b82b5aeeb8568169975449e7d0")
TSC_TARGET = f"home/node/.local/share/pnpm/store/v11/files/{TSC_SHA512[:2]}/{TSC_SHA512[2:]}-exec"


def tsc_id(name):
    version = TSC_GO[name]
    return name if version is None else f"{name}@{version}"


def tsc_ref(name):
    return "pkg:golang/" + tsc_id(name).lower()


def tsc_packages(row, *, isolated):
    if (row["Class"] != "lang-pkgs" or row["Type"] != "gobinary"
            or row["Target"] != ("tsc" if isolated else TSC_TARGET)
            or Counter(p["Name"] for p in row["Packages"]) != Counter(TSC_GO.keys())):
        raise ValueError("Incomplete TypeScript Go inventory")
    if len({p["Identifier"]["UID"] for p in row["Packages"]}) != len(TSC_GO):
        raise ValueError("Ambiguous TypeScript Go package UID")
    for package in row["Packages"]:
        name = package["Name"]
        root = name == TSC_ROOT
        children = [tsc_id(key) for key in TSC_GO if key != TSC_ROOT] if root else []
        identifier = package["Identifier"]
        if "FilePath" in package or "BOMRef" in package:
            raise ValueError("Unexpected TypeScript package location")
        if isolated:
            # Trivy scans a single file, not an image or a decoded BOM.
            relationship = {TSC_ROOT: "root", "stdlib": "direct"}.get(name)
            if (set(identifier) != {"PURL", "UID"} or "Layer" in package or "Digest" in package
                    or package.get("AnalyzedBy") != "gobinary" or package.get("Relationship") != relationship):
                raise ValueError("Unexpected isolated TypeScript package provenance")
        elif (set(identifier) != {"PURL", "UID", "BOMRef"} or identifier["BOMRef"] != tsc_ref(name)
              or set(package["Layer"]) != {"DiffID"} or "Relationship" in package):
            raise ValueError("Unexpected web TypeScript package provenance")
        if (package["ID"] != tsc_id(name) or identifier["PURL"] != tsc_ref(name)
                or not isinstance(identifier["UID"], str) or not identifier["UID"]
                or ("Version" in package) != (TSC_GO[name] is not None) or package.get("Version") != TSC_GO[name]
                or "Epoch" in package or "Release" in package
                or not isinstance(package.get("DependsOn", []), list)
                or sorted(package.get("DependsOn", [])) != sorted(children)):
            raise ValueError("Different TypeScript Go package or dependency")
    return {p["Name"]: p for p in row["Packages"]}


def trivy_property(component, key):
    value, = [item["value"] for item in component["properties"]
              if item["name"] == "aquasecurity:trivy:" + key]
    return value


def signed_go_components(sbom):
    occurrences = {}
    components = [c for c in sbom["components"] if c.get("purl", "").startswith("pkg:golang/")]
    if Counter(c["name"] for c in components) != Counter(TSC_GO.keys()):
        raise ValueError("Incomplete attested TypeScript inventory")
    app, = [c for c in sbom["components"] if c["type"] == "application" and c["name"] == TSC_TARGET]
    if trivy_property(app, "Type") != "gobinary" or trivy_property(app, "Class") != "lang-pkgs":
        raise ValueError("Different TypeScript application")
    refs = [c["bom-ref"] for c in sbom["components"]]
    image = sbom["metadata"]["component"]["bom-ref"]
    graph = {edge["ref"]: edge.get("dependsOn", []) for edge in sbom["dependencies"]}
    owned = {app["bom-ref"], *(tsc_ref(name) for name in TSC_GO)}
    incoming = Counter(child for children in graph.values() for child in children if child in owned)
    if (not all(isinstance(children, list) for children in graph.values())
            or len(graph) != len(sbom["dependencies"]) or len(set(refs + [image])) != len(refs) + 1
            or incoming != Counter(owned) or graph[image].count(app["bom-ref"]) != 1
            or graph[app["bom-ref"]] != [tsc_ref(TSC_ROOT)]):
        raise ValueError("Ambiguous TypeScript application graph")
    for c in components:
        name = c["name"]
        ref = tsc_ref(name)
        children = [tsc_ref(key) for key in TSC_GO if key != TSC_ROOT] if name == TSC_ROOT else []
        if (c["type"] != "library" or c["purl"] != ref or c["bom-ref"] != ref
                or ("version" in c) != (TSC_GO[name] is not None) or c.get("version") != TSC_GO[name]
                or trivy_property(c, "PkgType") != "gobinary" or trivy_property(c, "PkgID") != tsc_id(name)
                or sorted(graph[ref]) != sorted(children)):
            raise ValueError("Different attested TypeScript Go occurrence")
        digest = None
        if name in (TSC_ROOT, "stdlib"):
            if ("hashes" in c or any(prop["name"] == "aquasecurity:trivy:SourcedDigest" for prop in c["properties"])):
                raise ValueError("Unexpected TypeScript root or standard library digest")
        else:
            source, _, digest = trivy_property(c, "SourcedDigest").partition(":")
            if (source != "go-module-h1" or not re.fullmatch(DIGEST, digest)
                    or c["hashes"] != [{"alg": "SHA-256", "content": digest.removeprefix("sha256:")}]):
                raise ValueError("Different attested Go module checksum")
        occurrences[name] = trivy_property(c, "LayerDiffID"), digest
    return occurrences


def web_go_inventory(sbom, row):
    packages = tsc_packages(row, isolated=False)
    for name, (layer, digest) in signed_go_components(sbom).items():
        package = packages[name]
        if (package["Layer"]["DiffID"] != layer or
                (digest is None and ("Digests" in package or "Digest" in package)) or
                (digest is not None and (package["Digest"] != digest or
                 package["Digests"] != [{"Source": "go-module-h1", "Digest": digest}]))):
            raise ValueError("Different attested TypeScript Go occurrence")
    return Counter(("gobinary", p["Name"], p.get("Version"), p["Identifier"]["PURL"], p["Identifier"]["BOMRef"])
                   for p in packages.values())


def verify_install_layer(web, layers_used):
    # Four COPYs and the Vite build follow the frozen install.
    layers = web["image"]["layers"]
    image = web["sbom"]["metadata"]["component"]
    reference = trivy_property(image, "Reference")
    if (reference != "secpal-effective:web" or trivy_property(image, "RepoTag") != reference
            or len(layers) < 6 or not re.fullmatch(DIGEST, layers[-6])
            or layers.count(layers[-6]) != 1 or layers_used != {layers[-6]}):
        raise ValueError("Unbound TypeScript compiler layer")
    return reference


def verify_signed_compiler(web, version):
    sbom = web["sbom"]
    has_go = any(c.get("purl", "").startswith("pkg:golang/") for c in sbom.get("components", []))
    if version is not None and re.fullmatch(r"6\.0\.[0-9]+", version):
        if has_go:
            raise ValueError("Unexpected Go components for JavaScript compiler")
        return "not applicable (JavaScript compiler)"
    if version is None and not has_go:
        return "not evidenced (unknown published version, no Go components)"
    occurrences = signed_go_components(sbom)
    verify_install_layer(web, {layer for layer, _ in occurrences.values()})
    return "verified"


def verify_compiler_input(compiler, version, lock):
    if compiler["format"] == "javascript" and re.fullmatch(r"6\.0\.[0-9]+", version):
        if compiler["version"] != version:
            raise ValueError("Different JavaScript compiler version")
        return
    if (set(compiler) != {"format", "package", "version", "typescript_version", "path", "integrity", "sha256", "lock_sha256"}
            or compiler["format"] != "elf" or compiler["package"] != "@typescript/typescript-linux-x64"
            or version != "7.1.2" or compiler["version"] != version or compiler["typescript_version"] != version
            or compiler["path"] != (f"node_modules/.pnpm/@typescript+typescript-linux-x64@{version}/"
                                    "node_modules/@typescript/typescript-linux-x64/lib/tsc")
            or compiler["integrity"] != TSC_INTEGRITY or compiler["sha256"] != TSC_SHA256
            or compiler["lock_sha256"] != hashlib.sha256(lock).hexdigest()):
        raise ValueError("Unreviewed effective TypeScript compiler")


def verify_web_compiler(web, member):
    compiler = json.loads(member("inputs/typescript-compiler.json"))
    scan = json.loads(member("effective-web.json"))
    filesystem = json.loads(member("typescript-compiler.json"))
    if (filesystem["ArtifactName"] != "/inputs/typescript-rootfs" or filesystem["ArtifactType"] != "filesystem"
            or "Metadata" in filesystem or scan["ArtifactName"] != "/inputs/effective-web-sbom.json"
            or scan["ArtifactType"] != "cyclonedx"):
        raise ValueError("Different TypeScript scan inputs")
    go = [row for row in scan["Results"] if row["Type"] == "gobinary"]
    version = json.loads(member("inputs/recipe/package.json"))["devDependencies"]["typescript"]
    verify_compiler_input(compiler, version, member("inputs/pnpm-lock.yaml"))
    if compiler["format"] == "javascript":
        if go or any(row["Type"] == "gobinary" for row in filesystem["Results"]):
            raise ValueError("Unexpected TypeScript Go scan")
        return compiler
    row, = go
    source, = filesystem["Results"]
    installed = tsc_packages(row, isolated=False)
    isolated = tsc_packages(source, isolated=True)
    reference = verify_install_layer(web, {p["Layer"]["DiffID"] for p in installed.values()})
    layers = web["image"]["layers"]
    metadata = scan["Metadata"]
    if (set(metadata) != {"OS", "ImageID", "Reference", "RepoTags", "DiffIDs"}
            or metadata["Reference"] != reference or metadata["RepoTags"] != [reference]
            or metadata["ImageID"] != web["image"]["id"]
            or not isinstance(metadata["DiffIDs"], list) or Counter(metadata["DiffIDs"]) != Counter(layers)):
        raise ValueError("Unbound TypeScript compiler layer")
    for name in TSC_GO:
        if (("Digests" in installed[name]) != ("Digests" in isolated[name])
                or installed[name].get("Digests") != isolated[name].get("Digests")):
            raise ValueError("Different TypeScript Go module digests")
    return compiler


def package_scan(data, identity, stage, sbom=None):
    metadata = data["Metadata"]
    os = metadata.get("OS") or {}
    if (metadata.get("ImageID") != identity or not os.get("Family") or os.get("EOSL") or os.get("Eosl")
            or not any(row.get("Class") == "os-pkgs" and row.get("Packages") for row in data["Results"])):
        raise ValueError(f"Missing effective {stage} image identity or OS inventory")
    if stage == "web" and not any(row.get("Type") == "node-pkg" and row.get("Packages") for row in data["Results"]):
        raise ValueError("Missing effective frontend language inventory")
    if sbom is not None:
        family = "ubuntu" if stage in ("guard-validator", "runtime") else "alpine"
        # The same package can occur in multiple SDK tools and application manifests.
        expected = Counter()
        rows = data["Results"]
        actual = Counter()
        if stage == "web" and any(row["Type"] == "gobinary" for row in rows):
            go, = [row for row in rows if row["Type"] == "gobinary"]
            actual.update(web_go_inventory(sbom, go))
            rows = [row for row in rows if row is not go]
        for component in sbom["components"]:
            if stage == "web" and component.get("purl", "").startswith("pkg:golang/"):
                # Only the verified compiler root can have an absent version.
                expected[("gobinary", component["name"], component.get("version"),
                          component["purl"], component["bom-ref"])] += 1
                continue
            if not component.get("purl", "").startswith(("pkg:apk/", "pkg:deb/", "pkg:npm/", "pkg:nuget/")):
                if component.get("type") not in {"operating-system", "application"} or component.get("purl"):
                    raise ValueError("Unsupported or unidentified package in stage inventory")
                continue
            identity = NATIVE["component_identity"](component)
            expected[identity if stage == "runtime" else (*identity, component["bom-ref"])] += 1
        actual.update(NATIVE["package_identities"]({"Results": rows}, references=stage != "runtime"))
        verify_manifests(sbom, data, stage)
        required = {"web": {"musl", "node-gyp"}, "backend": {"musl", "npgsql"},
                    "guard-validator": {"linux-libc-dev", "libjpeg-turbo-progs", "libjpeg-turbo8", "g++"},
                    "runtime": {"libc6", "tzdata", "libjpeg-turbo-progs", "libjpeg-turbo8", "libsodium", "npgsql"}}[stage]
        if (os["Family"] != family or not required <= {item[1].lower() for item in expected}
                or expected != actual):
            raise ValueError(f"Incomplete {stage} inventory")
        return {(item[0], item[1].lower(), item[2]) for item in actual}
    return resolved_packages(data)


def verify_busybox(stage, base, entry, *, revision=None):
    sbom = entry["sbom"]
    if stage == "web" and revision in NODE_26_15_0_REVISIONS:
        digest, prefix = NODE_26_15_0_ROOTFS
    else:
        digest, prefix = BUILDER_ROOTFS[stage]
    # Trivy sorts DiffIDs. Take the order from the same image inspection
    # that records the image ID and check the complete inventory against it.
    layers = entry["image"].get("layers")
    inventory = [p["value"] for p in sbom["metadata"]["component"]["properties"]
                 if p["name"] == "aquasecurity:trivy:DiffID"]
    if (base.partition("@")[2] != digest or not isinstance(layers, list)
            or len(layers) <= len(prefix) or layers[:len(prefix)] != prefix
            or any(not isinstance(layer, str) or not re.fullmatch(DIGEST, layer) for layer in layers)
            or len(set(layers)) != len(layers) or Counter(layers) != Counter(inventory)):
        raise ValueError(f"Unverified {stage} root filesystem")
    upgrade = layers[len(prefix)]
    names = {"busybox", "busybox-binsh", "ssl_client"}
    packages = [c for c in sbom["components"] if c["name"] in names and c.get("purl", "").startswith("pkg:apk/")]
    if Counter(c["name"] for c in packages) != Counter(names):
        raise ValueError("Incomplete BusyBox package set")
    versions = set()
    for package in packages:
        kind, name, version, purl = NATIVE["component_identity"](package)
        properties = package["properties"]

        def prop(key):
            value, = [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:" + key]
            return value

        # Regression floor from the Alpine advisory in assessment 50263202174.
        # apk selects the current signed release, including later revisions.
        release = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)-r(\d+)", version)
        if (kind != "alpine" or prop("SrcName") != "busybox" or prop("SrcVersion") != version
                or not release or tuple(map(int, release.groups())) < (1, 38, 0, 12)
                or not re.fullmatch(re.escape(f"pkg:apk/alpine/{name}@{version}") + r"\?arch=x86_64&distro=3\.25\.\d+", purl)
                or prop("LayerDiffID") != upgrade
                or package.get("licenses") != [{"license": {"id": "GPL-2.0-only"}}]):
            raise ValueError("Unverified BusyBox upgrade")
        versions.add(version)
    if len(versions) != 1:
        raise ValueError("Mixed BusyBox source versions")
    return versions.pop()


def verify_identities(build, stages):
    identities = set()
    for stage in (*stages, "runtime"):
        entry = build["runtime"] if stage == "runtime" else build["stages"][stage]
        image = entry["image"]
        properties = entry["sbom"]["metadata"]["component"]["properties"]
        identity = image["id"]
        if (image["platform"] != "linux/amd64" or not re.fullmatch(DIGEST, identity)
                or identity in identities or (stage == "web" and image["user"] != "node")
                or (stage == "runtime" and image["user"] != "1654")
                or [p["value"] for p in properties if p["name"] == "aquasecurity:trivy:ImageID"] != [identity]):
            raise ValueError(f"Different {stage} image identity, platform or user")
        identities.add(identity)


def verify_images(build, *, revision=None):
    builders = (*STAGES, "ocr-builder") if build.get("qualification") == "document-ocr" else STAGES
    verify_identities(build, builders)
    if revision not in INHERITED_RUNTIME:
        NATIVE["verify_runtime_root"](build["native"], build["runtime"]["sbom"], vendor=revision not in BEFORE_PAGE)
    if revision != BEFORE_REFRESH:
        versions = {verify_busybox(stage, build["bases"][index], build["stages"][stage], revision=revision)
                    for index, stage in enumerate(("web", "backend"))}
        if len(versions) != 1:
            raise ValueError("Different BusyBox versions across builders")


def verify_compiler_inventory(web, member, inventory):
    compiler = verify_web_compiler(web, member)
    # The hosted report is still being built. On dispatch, read the very same
    # unique complete.json member from which the dispatcher took its targets.
    if inventory is None:
        inventory = json.loads(member("complete.json"))["targets"]
    if inventory["typescript-compiler"].get("compiler") != compiler:
        raise ValueError("Different TypeScript compiler summary")


def verify_current(build, spdx, member, revision, *, inventory=None):
    verify_images(build, revision=revision)
    verify_compiler_inventory(build["stages"]["web"], member, inventory)
    verify_native(build, spdx, member, revision)


def verify_native(build, spdx, member, revision):
    files = attested_inputs(revision, build["inputs"])
    NATIVE["verify"](build, spdx, lambda source: member("inputs/" + files[source]).decode(),
                     page=revision not in BEFORE_PAGE)


def verify_ocr_layers(build):
    reference = build["reference"]
    runtime = build["runtime"]["image"]
    validator = build["stages"]["guard-validator"]["image"]
    builder = build["stages"]["ocr-builder"]["image"]
    if (not re.fullmatch(DIGEST, reference["id"]) or reference["id"] == runtime["id"]
            or not reference["layers"] or runtime["layers"][:-1] != reference["layers"]
            or not validator["layers"] or len(builder["layers"]) <= len(validator["layers"])
            or builder["layers"][:len(validator["layers"])] != validator["layers"]
            or any(not re.fullmatch(DIGEST, layer) for layer in runtime["layers"] + builder["layers"])):
        raise ValueError("OCR did not extend the checked native builder and product")


def record(directory, revision, *, work=False, ocr=False):
    paths = set(checked_inputs(revision))
    if ocr:
        if work:
            raise ValueError("OCR is not a WORK dependency")
        paths.update(NATIVE["OCR_INPUTS"])
        paths.add("LICENSES/Apache-2.0.txt")
    if work:
        paths.add("src/SecPal/packages.work-qualification.lock.json")
        paths.add(".github/workflows/android-work.yml")
        paths.add("scripts/build-work-image")
    else:
        paths.add(PNPM_ARCHIVE)
    inputs = {path: digest(Path(path)) for path in sorted(paths)}
    stages = {}
    builders = ("guard-validator",) if work else STAGES
    if ocr:
        builders = (*builders, "ocr-builder")
    for stage in (*builders, "runtime"):
        sbom = json.loads((directory / f"{stage}.json").read_bytes())
        image = json.loads((directory / f"{stage}-identity.json").read_bytes())
        stages[stage] = {"image": image, "sbom": sbom}
    version, checksum = (directory / "guard-validator-linux-libc-dev.txt").read_text().splitlines()
    if not re.fullmatch(r"[a-zA-Z0-9.+~:-]+", version) or not re.fullmatch(r"[a-f0-9]{64}", checksum):
        raise ValueError("Invalid installed Linux header inventory")
    stages["guard-validator"]["linux_headers"] = {"version": version, "payload_sha256": checksum}
    bases = recipe(*(Path(f).read_text() for f in ("Dockerfile", "docker-bake.hcl", "global.json")))
    runtime = stages.pop("runtime")
    build = dict(revision=revision, inputs=inputs, bases=bases, stages=stages, runtime=runtime,
                 native=NATIVE["capture"](directory, linux_x64, work_revision=revision if work else None, ocr=ocr))
    if ocr:
        build["qualification"] = "document-ocr"
        build["reference"] = json.loads((directory / "reference.json").read_bytes())
        verify_ocr_layers(build)
    if work:
        # A qualification image is not a reference publication or its attestation.
        build["qualification"] = "android-work-server"
        build["bases"] = bases[1:]  # SDK CA roots, ASP.NET and native builder; no web stage.
        verify_identities(build, builders)
        NATIVE["verify_runtime_root"](build["native"], runtime["sbom"], vendor=True)
    else:
        verify_images(build)
    NATIVE["bindings"](build, lambda path: Path(path).read_text())
    return build


def ocr_scan(directory, reference):
    """Test the qualification artifact, not a second reference publication."""
    build = json.loads((directory / "effective-build.json").read_bytes())
    if (build.get("qualification") != "document-ocr" or build["revision"] != reference["revision"]
            or build["reference"]["id"] != reference["runtime"]["image"]["id"]
            or build["bases"] != reference["bases"]
            or set(build["inputs"]) != set(reference["inputs"]) | set(NATIVE["OCR_INPUTS"]) | {"LICENSES/Apache-2.0.txt"}
            or any(build["inputs"][path] != sha for path, sha in reference["inputs"].items())
            or any(build["stages"][stage]["image"]["id"] != reference["stages"][stage]["image"]["id"]
                   for stage in STAGES)):
        raise ValueError("Wrong OCR qualification parent")
    verify_ocr_layers(build)
    verify_images(build)
    builder = build["stages"]["ocr-builder"]
    package_scan(json.loads((directory / "builder-scan.json").read_bytes()),
                 builder["image"]["id"], "guard-validator", builder["sbom"])
    runtime = build["runtime"]
    package_scan(json.loads((directory / "image-scan.json").read_bytes()),
                 runtime["image"]["id"], "runtime", runtime["sbom"])
    document = json.loads((directory / "sbom.spdx.json").read_bytes())
    scan = json.loads((directory / "spdx-scan.json").read_bytes())
    NATIVE["verify"](build, document, lambda path: Path(path).read_text())
    NATIVE["verify_runtime_packages"](runtime["sbom"], document, scan, ocr=True)
    return NATIVE["inventory"](document, scan, ocr=True)


def validate_build(evidence, published):
    validate_bases(published, evidence["bases"])
    attested_inputs(published, evidence["inputs"])
    if (set(evidence["stages"]) != set(STAGES)
            or any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in evidence["inputs"].values())
            or evidence["revision"] != published):
        raise ValueError("Invalid attested effective-stage inputs")
    if published not in THREE_BASES:
        verify_images(evidence, revision=published)


def coverage(directory, revision, publication, targets, inventory):
    evidence = json.loads((directory / "inputs/effective-build.json").read_bytes())
    published = publication["revision"]
    validate_build(evidence, published)
    if (len(set(targets)) != len(targets)
            or {t for t in targets if t.startswith("effective-")} != set(TARGETS)
            or {t for t in targets if t.startswith("base-image-")} !=
            {f"base-image-{n+1}" for n in range(base_count(revision))}):
        raise ValueError("Incomplete effective-stage scan")
    installed = set()
    stages = {}
    for stage, target in zip(STAGES, TARGETS):
        image = evidence["stages"][stage]["image"]
        scan = json.loads((directory / f"{target}.json").read_bytes())
        if image["platform"] != "linux/amd64" or not re.fullmatch(DIGEST, image["id"]):
            raise ValueError(f"Invalid effective {stage} image")
        sbom = None
        if published not in THREE_BASES:
            sbom = evidence["stages"][stage]["sbom"]
            if json.loads((directory / f"inputs/{target}-sbom.json").read_bytes()) != sbom:
                raise ValueError("Different attested stage inventory")
        installed.update(package_scan(scan, image["id"], stage, sbom))
        stages[target] = image["id"]
    raw_bases = [inventory[target]["artifact"] for target in targets if target.startswith("base-image-")]
    matched = revision == evidence["revision"] and raw_bases == evidence["bases"]
    if published not in THREE_BASES:
        if not matched:
            verify_compiler_inventory(evidence["stages"]["web"], lambda path: (directory / path).read_bytes(), inventory)
        final = evidence["runtime"]
        document = json.loads((directory / "inputs/spdx.json").read_bytes())
        decoded = json.loads((directory / "spdx.json").read_bytes())
        NATIVE["verify_runtime_packages"](final["sbom"], document, decoded, page=published not in BEFORE_PAGE)
        inventory["spdx"]["native"] = NATIVE["inventory"](document, decoded, page=published not in BEFORE_PAGE)
        runtime_packages = package_scan(json.loads((directory / "secpal.json").read_bytes()),
                                        final["image"]["id"], "runtime", final["sbom"])
    if revision == published and not matched:
        raise ValueError("Wrong base image list")
    if matched:
        verify_recipe(published, evidence, lambda path: (directory / path).read_bytes())
        if published not in THREE_BASES:
            verify_current(evidence, json.loads((directory / "inputs/spdx.json").read_bytes()),
                           lambda path: (directory / path).read_bytes(), published, inventory=inventory)
        runtime = json.loads((directory / "secpal.json").read_bytes())
        if (inventory["secpal"]["artifact"] != publication["image"] or
                not any(row.get("Class") == "os-pkgs" and row.get("Packages") for row in runtime["Results"])):
            raise ValueError("Missing exact effective runtime inventory")
        installed.update(resolved_packages(runtime) if published in THREE_BASES else runtime_packages)
    return {"revision": evidence["revision"], "image": publication["image"], "stages": stages,
            "matched_upstream_inputs": matched,
            "linux_headers": evidence["stages"]["guard-validator"].get("linux_headers"),
            "evidence_sha256": digest(directory / "inputs/effective-build.json")}, installed


def linux_x64(deps, paths):
    framework = ".NETCoreApp,Version=v11.0"
    target = framework + "/linux-x64"
    sodium = NATIVE["SODIUM"]
    native = {path for path in paths if "/native/" in "/" + path or re.search(r"\.(so(\..*)?|dylib|a|node)$", path)}
    if (deps["runtimeTarget"]["name"] != target or set(deps["targets"]) != {framework, target}
            or deps["targets"][framework] or "SecPal.dll" not in paths or paths & {"SecPal", "SecPal.exe", "packages.work-qualification.lock.json"}
            or native != set(NATIVE["ASSETS"])
            or deps["libraries"][sodium]["sha512"] != "sha512-" + NATIVE["CONTENT_HASH"]):
        raise ValueError("Expected framework-dependent linux-x64 output and the locked libsodium asset")
    packages = deps["targets"][target]
    source = "runtimes/linux-x64/native/libsodium.so"
    if (any(item.get("runtimeTargets") for item in packages.values())
            or {key for key, item in packages.items() if item.get("native")} != {sodium}
            or set(packages[sodium]["native"]) != {source}
            or packages[sodium]["native"][source]["localPath"] != "libsodium.so"):
        raise ValueError("Unexpected native runtime asset")


def external_bases(revision, dockerfile):
    if revision in THREE_BASES:
        sources = [line.split()[1:] for line in dockerfile.read_text().splitlines()
                   if line.startswith("FROM ")]
        if ([row[1:] for row in sources] != [["AS", "web"], ["AS", "backend"], ["AS", "runtime"],
                                            ["AS", "guard-validator"], []]
                or [row[0] for row in sources[3:]] != ["runtime", "runtime"]):
            raise ValueError("Unexpected historical graph")
        bases = [row[0] for row in sources[:3]]
        validate_bases(revision, bases)
    else:
        bases = recipe(dockerfile.read_text(), dockerfile.with_name("docker-bake.hcl").read_text(),
                       dockerfile.with_name("global.json").read_text(), revision=revision)
    return bases


if __name__ == "__main__":
    if sys.argv[1] == "--linux-x64":
        for directory in map(Path, sys.argv[2:]):
            linux_x64(json.loads((directory / "SecPal.deps.json").read_bytes()),
                     {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()})
            for name, checksum in NATIVE["SODIUM_FILES"].items():
                if digest(directory / name.removeprefix("app/")) != checksum:
                    raise ValueError(f"Different NuGet asset {name}")
    elif sys.argv[1] == "--bases":
        print(*external_bases(sys.argv[2], Path(sys.argv[3])), sep="\n")
    elif sys.argv[1] == "--check":
        fresh_snapshot(Path("scripts/install-validator-dependencies").read_text(), datetime.now(timezone.utc))
        print(*recipe(*(Path(f).read_text() for f in ("Dockerfile", "docker-bake.hcl", "global.json"))), sep="\n")
    elif sys.argv[1] == "--ocr-scan":
        print(json.dumps(ocr_scan(Path(sys.argv[2]), json.loads(Path(sys.argv[3]).read_bytes()))))
    elif sys.argv[1] == "--ocr":
        print(json.dumps(record(Path(sys.argv[2]), sys.argv[3], ocr=True)))
    elif sys.argv[1] == "--work":
        print(json.dumps(record(Path(sys.argv[2]), sys.argv[3], work=True)))
    else:
        print(json.dumps(record(Path(sys.argv[1]), sys.argv[2])))
