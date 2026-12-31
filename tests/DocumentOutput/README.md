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
  32 MP total, 100,000 words, 1,000,000 UTF-16 units and 8,192 distinct scalars.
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
reviewed inputs and the repository SDK. The dynamic library in the following
fixture is a **laboratory reference only**, never a delivery recipe. From a
private source copy at its root:

```sh
mkdir empty-feed
dotnet restore tests/DocumentOutput --locked-mode --source empty-feed
dotnet build tests/DocumentOutput --no-restore -c Release
bash tests/DocumentOutput/models "$ARCHIVES"
bash scripts/stage-ocr-models "$ARCHIVES" model-stage
cp -r model-stage/app/. tests/DocumentOutput/bin/Release/net11.0/
cc -std=c17 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -fPIE -pie -Wl,-z,now,-z,relro,-z,noexecstack scripts/document-ocr.c -l:libtesseract.so.5 \
  -o tests/DocumentOutput/bin/Release/net11.0/document-ocr
python3 -s -P tests/DocumentOutput/check.py
```

Set `ARCHIVES` to the verified offline input directory containing
`tesseract-ocr-{deu,eng}_4.1.0-2build1_all.deb` (Ubuntu universe). The staging
script checks both archives before extraction, the individual models and
notices before publishing, and emits `model-sources.tsv` and `models.sha256`
alongside the payload. Keep only the `app/` tree in the application. The
worker runs in the fixed application directory and loads only these adjacent
models; no CLI, optional OSD model or automatic language discovery is required.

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
cp tests/DocumentOutput/bin/Release/net11.0/document-ocr "$APP/"
cp -r model-stage/app/. "$APP/"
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

Tested inputs: Ubuntu 26.04 amd64 archive snapshot 20261219T120000Z,
`libtesseract5` 5.5.0-1build1 (Tesseract, Apache-2.0), `tesseract-ocr-deu`
and `-eng` 4.1.0-2build1 (tessdata_fast, Apache-2.0), `libleptonica6`
1.86.0-1 (Leptonica, BSD-style two-clause notice). Test reader MuPDF
1.27.0+ds1-3ubuntu2 (AGPL), Pillow 12.1.1-2ubuntu1.6 and DejaVu 2.37-8build1.
The distribution build also links archive, curl, image and transport libraries
even though the worker uses only the raw memory interface. No binaries, models
or runtime image changes here. Before deployment qualify a minimized, pinned
build and its full dependency graph, notices, sources, security inventory and
isolation in the actual runtime. Without the helper, OCR reports failure;
no download or unrestricted fallback.
