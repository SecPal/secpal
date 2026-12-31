<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Guard attachment page worker

`/app/guard-page pdf|jpeg|png PAGE` processes **one** original from a pipe (1–4,194,304 bytes) in a disposable Linux process. `PAGE` is canonical decimal 1–100. JPEG and PNG have only page 1. This is not a PDF/JPEG admission check: continue to require the existing application checks, confined QPDF and strict djpeg. For PNG run this worker successfully **before** admission. Never replace the stored original with a rendering.

Read stdout through a bounded pipe. Require EOF, exit 0, and exactly `[1, page, count, 3, width:u16be, height:u16be]` followed by `width * height * 3` row-major RGB8 bytes on white. Verify the requested page, page count (1–100), both dimensions (1–1600), and the exact length before use. Exit 2 means invalid or unsupported input, 125 means unavailable. Discard all output on any failure, including a signal, timeout, malformed response or partial write. Never fall back to displaying original bytes. The caller owns authorization, aggregate limits, cancellation, concurrency and the distinction between an unavailable view and the original document.

## Complete document conversion (separate from guard admission)

`SecPal.Documents.DocumentConverter` calls the same executable as
`guard-page convert pdf|jpeg|png|capture` with an empty environment. It selects a decoder
from the actual input prefix; no filename, password or client MIME assertion.
This mode is for the common document intake, **not** a new guard upload path.
It never calls an external PDF tool, djpeg, OCR or a network service. The single-page modes
and their original size and encryption rules remain separate.

One confined process reads one original (1 byte–32 MiB), then replies with
ASCII `SPC1` (`SPJ1` for capture sets) followed by the same RGB8 frames as
above for **all** pages, once in order, at most 128 MiB of samples in total.
The first count is binding for PDFs; individual images have exactly one page.
For [capture sets](personal-documents.md#several-photos-one-submission),
.NET independently checks the framing, JPEG boundaries and expected count.
The distinct reply prefix prevents an older converter's unknown-format
exit 2 from erasing a valid submission. Frames are provisional even when
individually complete. Require a complete input write, the protocol prefix, all frames,
consistent counts, exact dimensions and lengths, EOF, no diagnostics and
exit 0. Only .NET encodes the checked samples as zlib streams within the
`document-page.ts` bound. Do not retain partial output. The caller owns the
original and successful page buffers and must clear them after use.

- Reject unsupported content, explicit limits and decoder failures. A late
  failure may leave earlier frames in the pipe; exit 2 **after** the protocol
  prefix rejects the entire file. A legacy executable without the prefix,
  unavailable isolation, busy slot, broken protocol, signal or timeout means
  pending, not file rejection. The single slot is process-local; queueing,
  authorization, persistence and retry belong to the caller. Cancellation
  kills and reaps the worker before releasing the slot.
- Only after successful conversion and complete protocol validation can
  visible detail cause rejection. A single row or column, a 2×2 tile or
  a solid RGB8 field with at most one different pixel fails the whole
  submission. Evaluate the final raster, not source objects or metadata.
- Otherwise look for two strokes (four alternating edge directions within
  one channel) on at least two rows or two columns. An adjacent step must
  span at least 1/16 of the largest channel range on the page. This relative
  test keeps the faint 16×8 A1 and the mildly blurred capture, but not a
  single colour boundary or the severely defocused A1 even with one sharp
  rule. After successful exit and complete framing, insufficient evidence
  means **unclear legibility**, not a technical retry or a rejection. A later
  definitively blank page still rejects the entire submission. Keep all
  complete frames for [personal review](personal-documents.md#personal-legibility-check),
  not just the prefix preceding the first unclear page. The conversion
  fixture uses fixed synthetic MuPDF AES-256 vectors for unrestricted,
  password-required and restricted inputs (`tests/document-encryption.samples`).
  Counterexamples: a crisp black plus on white can lack the required edge
  changes; adding a second sharp horizontal rule to the blurred A1 can
  satisfy the check while the letters remain blurred. This is a detail
  heuristic, not proof of legibility. No OCR, additional frame buffer, change to guard admission,
  single-page display or reassessment of stored views.
- Capture: read each bounded JPEG with the same strict conversion checks,
  compose clockwise turns after EXIF (including mirrors) and render directly
  into the final orientation. Up to 100 images, 32 scans each, 25 million
  source pixels each and 200 million total before scaling. The whole set
  shares one process, 3 CPU seconds, an 8-second alarm and the 10-second
  parent timeout. No per-photo renewal of budgets.
- PDF: open once via MuPDF, render each page on white and release it before
  continuing. No separate PDF conformance test. Require no repairs, incomplete
  rendering, warnings or reported errors. Reject XFA. For encrypted PDFs
  accept only the standard handler opening without password entry and
  explicit unrestricted permissions (`P = -4`, checked against both source
  and library). This confers no application permission to copy, export or
  access the original. No claim of signature validity or exact font fidelity.
- The pinned viewer normally suppresses IJG warnings and can synthesize a
  last-resort font for missing resources. The link intercepts these two
  fallbacks for conversion only, including JPEG scans inside PDFs. Recheck
  both on upgrades. Standalone JPEG also requires one complete marker stream
  and at most 32 scans. The static PNG profile below applies unchanged.
- The Product integration test runs
  `python3 -B tests/guard-page --conversion "$SECPAL_TEST_FIXTURE_DLL"`
  against the installed worker, then a private fixture copy with a faulty
  pipe peer. The final image also exercises the conversion command.

## Legacy offline PDF admission

New logbook entries and supplements accept photos only. Historical PDF display and original recovery do not run QPDF. Outstanding PDF submissions under the old protected offline authority still require its full decision, including for late custody transfers. Only the separate `guard-validator` checks decide PDF validity after the application's input checks: require `pdf-encryption` exit 2, then `pdf-check` exit 0. MuPDF's detection of linearization does not validate the hint tables as QPDF does. A cumulative decoded-stream limit can also reject ordinary multi-page scans within the upload limit. Neither rendering success nor the view's resource limits are admission criteria. The regression tests include linearized documents and three different A4 JPEG pages at 300 dpi.

## Processing boundary

The worker closes inherited descriptors including stderr and installs the resource limits, no-new-privileges, Landlock (ABI 3 or newer, no allowed paths) and a separate in-process seccomp allowlist **before reading stdin**. No loader, file opens, sockets, child processes, executable mappings or temporary files are required after confinement. The launcher retains its distinct loader/file policy for QPDF and djpeg. Both policies are in `scripts/guard-confinement.h`. The renderer is limited to 256 MiB address space, three CPU seconds, an eight-second alarm and no core or regular-file output. Allow a shorter deadline in the caller. Use only a trusted executable and loader environment. Run the application unprivileged.

- Single-page PDF mode: explicit PDF handler, no JavaScript engine, requested page only. Reject encryption (including empty user passwords), XFA, repairs, rendering errors, warnings and incomplete work. Page count is limited to 100. The build includes Base 14 substitutes but not large fallback font packs. Embedded fonts are preferable; font substitution and scaling can affect fidelity. This is a view, not an assertion of completeness, a signature check or an archival conversion.
- Still images: at most 25 million source pixels. Interpret the eight EXIF IFD0 orientations, including PNG `eXIf`, separately from the decoder. No EXIF, text or other original metadata is included in the response. Visible information within the pixels is not redacted.
- PNG: validate framing, CRCs, ordering, palette and transparency, exact single zlib stream, scanline lengths, filter bytes and palette indices, including Adam7 passes. Limit inflated scanlines to 64 MiB. Supported ancillary chunks are `tRNS`, `sBIT`, `bKGD`, `pHYs`, `gAMA`, `cHRM`, `sRGB`, `tIME`, `tEXt`, `eXIf`. Other chunks, including APNG, compressed text and embedded PNG ICC profiles, are deliberately unsupported. Metadata is not a source of authority. This profile does not validate arbitrary TIFF subdirectories or guarantee calibrated color. Valid files outside the profile or the process budget can be refused.

## Sources, attribution and maintenance

The lock in `scripts/build-guard-page` lists name, ArtifexSoftware repository, full commit and SHA-256 of each GitHub legacy source tarball. The root is [MuPDF 1.28.7](https://github.com/ArtifexSoftware/mupdf/tree/7f219ad862f17bb33eb1f4f716a8c03c1b588d9e); the other five revisions are its `thirdparty/` Gitlinks. These are vendor trees, **not** substitute distribution packages or Python wheels. Version labels below are source baselines, not claims about patches in the forks.

| Source | Baseline | Redistribution terms / shipped notice |
| --- | --- | --- |
| MuPDF including Artifex ICC resources | 1.28.7 | AGPL-3.0-or-later, `COPYING` |
| Bundled URW Base 14 fonts | MuPDF tree | OFL-1.1, `resources/fonts/urw/OFL.txt` |
| FreeType | 2.14.3 | FTL, `docs/FTL.TXT` |
| Independent JPEG Group libjpeg | 10 | IJG, `README` |
| Ubuntu zlib (static) | same revision as `zlib1g` | Zlib, `zlib1g-dev/copyright` |
| jbig2dec | 0.20 | AGPL-3.0-or-later, `LICENSE` |
| OpenJPEG | 2.5.3 | BSD-2-Clause, `LICENSE` |
| Little CMS (lcms2mt) | 2.19 | MIT, `LICENSE` |

This software is based in part on the work of the FreeType Team. This software is based in part on the work of the Independent JPEG Group. The worker ships the notices in `guard-page-licenses/` next to the executable. Preserve them with the artifact. For distribution and network use, provide the complete corresponding source, including the exact third-party trees, Ubuntu sources and patches, and build instructions, under the applicable licenses; retain the input archives. A hash, a link to a moving upstream branch or an SBOM alone does not provide corresponding source.

The page worker uses Ubuntu's `zlib1g-dev` (already needed for QPDF). MuPDF and the strict PNG check use system headers and link `libz.a` together. This removes one source tree, build and update stream, **not** a copy of the code. QPDF still loads `libz.so.1`. The two programs run in different processes. Keep the page worker independent of both external codecs: a missing JPEG or zlib shared object may prevent validation but must not disable PNG admission or prevent viewing stored pages. No loader or library search after confinement.

Keep the JPEG inputs separate. QPDF and strict djpeg share Ubuntu libjpeg-turbo. MuPDF still uses the locked IJG library. Even a static link to the Ubuntu turbo archive with MuPDF's `SHARE_JPEG` adds a direct dependency on `ld-linux-x86-64.so.2` in the checked target (already the ELF interpreter). It also changes JPEG memory management. Do not widen the dependency check or infer equivalent quality, diagnostics or resource behavior from a successful link.

For a snapshot change, compare the `zlib1g-dev` DEB and contents with the signed Ubuntu index, including its pool path, license file and static archive. Review the library and notice hashes in `scripts/native_inventory.py`. Check the linker map for PNG and inflate inputs; repeat the final-image missing-library, compressed PDF, JPEG and PNG tests. The build inventory records the actual DEB and archive; the runtime SPDX component `zlib` identifies the linked portion by Ubuntu version, DEB URL and both hashes. It is not a second installed OS package. Assess `zlib1g-dev` in the builder and `zlib1g` in both OS inventories. Rebuild the worker on updates; replacing the shared object alone cannot update statically linked code.

On upgrades, reconcile the root tag, Gitlinks, vendored code, resources, terms, advisories and archive digests. Review the build options, `Dockerfile` downloads, `scripts/native_inventory.py` pins and license digests together. `scripts/effective_build.py` checks the recipe and binds the worker sources and shared headers. The final SPDX inventory records the linked components with `STATIC_LINK` relationships to the worker package, alongside the delivered file hashes. Generic entries can have **no automatic scanner mapping**. Review those sources and vendor patches explicitly in the normal assessment; a binary scan with no matches is not clearance. Keep the separately installed libjpeg-turbo validator, QPDF, build packages including GNU Make, and Linux headers in scope.

## Rebuild and check

The shared `document-tools` target uses the pinned Ubuntu amd64 validator stage, checksummed `ADD` instructions and separate offline build and staging steps. QPDF compiles before the worker inputs enter the stage. Neither compiler step depends on the runtime staging scripts or the application revision. `scripts/stage-validator` assembles and hashes the tool and notice files after compilation. `scripts/install-validator-dependencies` binds the signed snapshot, package archives and installed toolchain. `scripts/build-guard-page` builds **both** application workers. It compiles the Landlock/seccomp implementation once and links that object into each executable. The worker translation units see declarations only. Compiler dependency files check that neither pulls in the four Linux policy headers, even indirectly. This does not make the toolchain independent of Linux headers: the shared object code still needs the kernel ABI, and libc development headers can use other UAPI definitions. Keep the entire `linux-libc-dev` package in the measured build inventory. QPDF is a separate CMake build; removing the renderer would eliminate neither the QPDF/djpeg launcher's confinement nor the system development toolchain.

GNU Make builds both the QPDF CMake target and MuPDF. The manufacturer Makefile builds small static libraries with optional document/automation features disabled. The final link garbage-collects unused sections; `readelf` must report only libc and libm as dynamic dependencies.

For a standalone check in a disposable offline build environment with that toolchain, supply a read-only directory containing the six locked `<name>.tgz` inputs. Use an empty target, Python 3, cjpeg and the existing QPDF 12.4.4 installation. Example from the repository root:

```sh
bash scripts/build-guard-page /tmp/app /inputs
tests/guard-validator /tmp/app/guard-validator
tests/guard-page /tmp/app/guard-page
cc -std=c17 -O2 -Wall -Wextra -Werror tests/guard-page-probe.c -o /tmp/probe
/tmp/probe
python3 -B -m unittest discover -s scripts/tests -p test_container.py
```

Only the Product integration fixture still builds the standalone tools on Ubuntu 24.04. It needs host-compatible workers, QPDF for fixture generation, process interruption and limit checks. WORK uses `scripts/install-hosted-guard-dependencies --probe` for the C test parent and cjpeg, not for shipping binaries. Both jobs test the final image with `tests/guard-validator docker IMAGE` and `tests/guard-page --image IMAGE`, including generation of the linearized, object-stream and encrypted documents by that image's QPDF. A PR head and the Product test merge are separate builds. Never reuse their outputs in a protected build. Never substitute a less confined run when the kernel, container profile or source lock prevents a check.
