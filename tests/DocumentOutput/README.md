<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Released document output

Server-only library, not an endpoint, grant or document store. Bind the callbacks
to **both** permitted source uses and current business rights for the precise
tenant, session, purpose, revision and complete ordered page set. Deny unknown
permissions. Do not bind these types from requests. Recheck authority at delivery
and discard obsolete results. Protect the returned bytes and text as derivatives;
do not log or cache them. No original access, signature or proof is implied.

* `ReleasedPage.FromLayout` takes the server renderer's final painted words in
  reading order, not source strings, annotations, client claims or PDF text.
  `FromSubmission` accepts only validated RGB8. For inadequate or mixed text,
  pass the final raster without candidate text and recognize the page as a whole.
  The caller must supply complete redaction areas in the same orientation as
  the pixels. Masks are burned into a private copy before recognition/compression;
  even a partial intersection drops a word. Flat-box filtering cannot establish
  semantic visibility or compensate for wrong boxes or incomplete redactions.
* Pages are 1-based with total count, each edge 1–1600 px, packed row-major RGB.
  Boxes are half-open from the top left. The export accepts at most 100 pages,
  128 MiB of RGB8 samples total, 100,000 words, 1,000,000 UTF-16 units and 8,192 distinct scalars.
  Per page: 256 masks, 4,096 words, 65,536 units, 256 units/word, cumulative box
  and mask areas each at most four page areas. Apply tighter workflow limits
  before allocating. Overflow or incompleteness fails the whole operation.
* `RecognizeAsync` returns a new snapshot when needed. One slot per process;
  busy leaves the page unchanged. Retry pending/failed work in the owning queue.
  OCR is always uncertain. No words is not a successful readability assessment.
  `CopyText` returns ordered words and boxes. `DocumentPdf.Export` requires
  export **and** text-copy rights even for pending pages. It returns PDF bytes
  and per-page states; display those states with the derivative. Never describe
  pending, failed or empty pages as searchable. Each pixel occupies one PDF
  point; the input supplies no physical paper size. No PDF/A or tagging claim.

## Offline qualification

Run only in a disposable, resource-limited offline Linux build environment with
reviewed inputs and the repository SDK. From a private source copy at its root,
use the existing Ubuntu amd64 native toolchain (CMake, C/C++, binutils,
Linux headers, Make or Ninja). No system Tesseract or Leptonica, package
installation, external downloads or runtime library search paths are needed.

`ARCHIVES` must contain the two locked GitHub legacy archives
`leptonica.tar.gz` and `tesseract.tar.gz` (commits, origin URLs and archive
hashes in `scripts/build-document-ocr`) and Ubuntu universe packages
`tesseract-ocr-{deu,eng}_4.1.0-2build1_all.deb` (snapshot and hashes in
`scripts/stage-ocr-models`). Use verified offline copies. Never mount a live
cache or credentials into the build. Check the actual output:

```sh
bash tests/DocumentOutput/models "$ARCHIVES"
bash scripts/build-document-ocr "$ARCHIVES" stage
sha256sum --strict -c stage/inputs.sha256
(cd stage && sha256sum --strict -c shipped.sha256)
mkdir empty-feed
dotnet restore tests/DocumentOutput --locked-mode --source empty-feed
dotnet build tests/DocumentOutput --no-restore -c Release
cp -r stage/app/. tests/DocumentOutput/bin/Release/net11.0/
python3 -s -P tests/DocumentOutput/check.py
```

Only `stage/app/` is application content. Keep `inputs.sha256`, the static
and model source TSVs (name, version, SPDX license, SHA-256, URL), static
archive hashes, model and shipped-file hashes and `needed` as build evidence.
The worker statically links both engines, uses only the existing loader and
C/C++ runtimes, and opens the two models relative to the application directory.
The shared Apache-2.0 text matches the Tesseract license byte for byte.
Both model notices are identical. Leptonica's notice is included verbatim.
No OSD, legacy engine, OpenMP, debug font, CLI, external image codecs, curl
or archive support. Debug image I/O calls are linked to fail-closed functions
to keep built-in readers and writers out too. For a reproducibility check build
again in a separate clean tree with the same toolchain; compare sorted tar
streams of the entire stage with numeric owner and group normalized to zero.

For a product check, use a fresh copy of the actual framework-dependent
linux-x64 Release publish as `APP`, not a recompilation of the document sources.
Build `tests/IdentityFixture` in Release against the same revision and locked
offline feed. As in the image crypto check, add **only** the fixture DLL to the
disposable copy. The probe resolves the published SecPal.dll via the product
deps file. Never ship this probe or the fixture's test files.

```sh
cp tests/IdentityFixture/bin/Release/net11.0/SecPal.IdentityFixture.dll "$APP/probe.dll"
python3 -s -P tests/DocumentOutput/check.py --published "$APP" --without-ocr
# In the isolated test copy only, add the built helper and model payload.
cp -r stage/app/. "$APP/"
python3 -s -P tests/DocumentOutput/check.py --published "$APP"
```

The check generates only synthetic data. It requires procfs, Python with Pillow,
DejaVu Sans and MuPDF's `mutool` (test only). It compares decoded PDF image
streams **and** rendered pixels, text, coordinates and order. To test missing
dependencies, repeat the fixture with argument `unavailable` after omitting the
worker or one model from the disposable copy.

The PDF writer uses only .NET. Optional OCR uses the Linux helper beside the
assembly, not a shell or the Tesseract CLI. Fixed local DE+EN models are loaded
before input. The existing page confinement policy then permits only stdin,
stdout and limited in-memory processing (no filesystem, sockets or subprocesses).
Limits include 256 MiB address space, 3 CPU seconds, an 8 s parent deadline,
256 KiB output, one page per worker. Wire fields are little-endian uint16:
width, height then RGB to EOF; reply echoes dimensions, then UTF-8 byte length,
left/top/width/height and bytes per word, zero length and final word count.

The native inputs are Tesseract 5.5.6 (Apache-2.0), Leptonica 1.87.0
(BSD-2-Clause) and tessdata_fast DE/EN 4.1.0-2build1 (Apache-2.0). Test-only
reader: MuPDF 1.27.0+ds1-3ubuntu2 (AGPL), Pillow 12.1.1-2ubuntu1.6 and DejaVu
2.37-8build1 in the offline lab; CI uses the Ubuntu runner's test readers.

## Optional product image qualification

The ordinary Bake group and the final Dockerfile target still build the product
without OCR. WORK takes only `document-tools`. Neither path depends on the OCR
builder. A missing helper or model reports failure without a download or a less
restricted fallback. Only the explicit `runtime-ocr` target adds the six files
from `/stage/app` to the product. This is not a feature grant or a release target.

In the Product verification job, after preparing the normal inputs and checking
the recipe and snapshot, use one Bake invocation for both variants:

```sh
docker buildx bake -f docker-bake.hcl --load default ocr-builder runtime-ocr
scripts/record-effective-build "$GITHUB_SHA" artifacts/reference/effective-build.json
# After the normal product tests, fixture restore and Trivy setup:
dotnet build tests/IdentityFixture -c Release --no-restore
bash tests/DocumentOutput/qualify-image
```

BuildKit checks the pinned source and data downloads. The offline native build
inherits the checked Ubuntu builder without installing more packages. The
qualification checks its layer ancestry and installed package inventory, the
additional product layer, the saved and reloaded image ID, loader resolution,
exported file hashes, owners and modes. The same fixture runs against the
unchanged product, the variant with a masked German model and the intact
variant. Only the disposable test container sees the fixture and synthetic I/O.

The same job then requires the [published USER browser check](../../docs/personal-documents.md#published-user-browser-check)
with the reloaded variant by ID. Keep the product job's restored projects, Web
dependencies, Playwright Chromium and Docker available (`CONTAINER_ENGINE=docker`).
The browser exercises the image's ordinary entrypoint, Web client and USER
server without a rebuild, fixture or application overlay. A separate invocation
of that image migrates each disposable database; the serving container gets
only runtime authority. The four browser runs require the same protected document
configuration as a regular USER deployment.

Keep the qualification JSON separate from `checked-reference`. It includes the
effective inputs, both static archives' digests, installed files, SPDX static
links and model dependencies, scanner reports and native coverage. The image
itself is neither uploaded nor published. Trivy does not necessarily assess
generic source builds. An inventory match is **not** advisory clearance. Review
both upstream revisions, the model packages and their licenses against current
upstream information on renewal and before any delivery. Recheck affected
evidence, including the saved image, after changes. Production use still needs
independent security qualification and publication-bound maintenance coverage.
