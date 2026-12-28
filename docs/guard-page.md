<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Guard attachment page worker

`/app/guard-page pdf|jpeg|png PAGE` processes **one** original from a pipe (1–4,194,304 bytes) in a disposable Linux process. `PAGE` is canonical decimal 1–100. JPEG and PNG have only page 1. This is not a PDF/JPEG admission check: continue to require the existing application checks, confined QPDF and strict djpeg. For PNG run this worker successfully **before** admission. Never replace the stored original with a rendering.

Read stdout through a bounded pipe. Require EOF, exit 0, and exactly `[1, page, count, 3, width:u16be, height:u16be]` followed by `width * height * 3` row-major RGB8 bytes on white. Verify the requested page, page count (1–100), both dimensions (1–1600), and the exact length before use. Exit 2 means invalid or unsupported input, 125 means unavailable. Discard all output on any failure, including a signal, timeout, malformed response or partial write. Never fall back to displaying original bytes. The caller owns authorization, aggregate limits, cancellation, concurrency and the distinction between an unavailable view and the original document.

## PDF admission comparison (not enabled in the application)

`guard-page pdf-check` takes the original on stdin, **no page number**, and emits no output. It runs under the in-process policy below with a five-second alarm. Only the differential tests call it. Do not use its result to accept an upload or as a fallback. The server still requires the separate `guard-validator pdf-encryption` (exit 2) and `pdf-check` (exit 0) results. JPEG and PNG admission are unchanged.

The candidate rejects encryption even with an empty password, repairs and diagnostics. It checks the cross-reference objects, stream lengths and terminators, reads the filtered streams to a discard buffer (64 MiB total output budget for that pass), and parses page content operands without drawing. Inline images use MuPDF's processor without a drawing device. Neither the 100-page view limit nor missing drawing resources by themselves define admission. Exit 0 is a **candidate** pass, 2 rejects, 3 marks an unqualified case and 125 indicates unavailability. Signals and timeouts never pass.

A valid linearized PDF produced with QPDF is a deliberate comparison case: QPDF checks linearization hints, while detecting linearization in MuPDF does not validate those hints. Return 3 rather than claiming coverage. Stream filters also differ (e.g. MuPDF's generic stream reader passes JPX data through), and object traversal alone does not establish parity with QPDF's checks of forms, attachments, labels and outlines. Do not retire the existing checks without resolving the differences and independent review.

## Processing boundary

The worker closes inherited descriptors including stderr and installs the resource limits, no-new-privileges, Landlock (ABI 3 or newer, no allowed paths) and a separate in-process seccomp allowlist **before reading stdin**. No loader, file opens, sockets, child processes, executable mappings or temporary files are required after confinement. The launcher retains its distinct loader/file policy for QPDF and djpeg. Both policies are in `scripts/guard-confinement.h`. The renderer is limited to 256 MiB address space, three CPU seconds, an eight-second alarm and no core or regular-file output. Allow a shorter deadline in the caller. Use only a trusted executable and loader environment. Run the application unprivileged.

- PDF: explicit PDF handler, no JavaScript engine, requested page only. Reject encryption (including empty user passwords), XFA, repairs, rendering errors, warnings and incomplete work. Page count is limited to 100. The build includes Base 14 substitutes but not large fallback font packs. Embedded fonts are preferable; font substitution and scaling can affect fidelity. This is a view, not an assertion of completeness, a signature check or an archival conversion.
- Still images: at most 25 million source pixels. Interpret the eight EXIF IFD0 orientations, including PNG `eXIf`, separately from the decoder. No EXIF, text or other original metadata is included in the response. Visible information within the pixels is not redacted.
- PNG: validate framing, CRCs, ordering, palette and transparency, exact single zlib stream, scanline lengths, filter bytes and palette indices, including Adam7 passes. Limit inflated scanlines to 64 MiB. Supported ancillary chunks are `tRNS`, `sBIT`, `bKGD`, `pHYs`, `gAMA`, `cHRM`, `sRGB`, `tIME`, `tEXt`, `eXIf`. Other chunks, including APNG, compressed text and embedded PNG ICC profiles, are deliberately unsupported. Metadata is not a source of authority. This profile does not validate arbitrary TIFF subdirectories or guarantee calibrated color. Valid files outside the profile or the process budget can be refused.

## Sources, attribution and maintenance

The lock in `scripts/build-guard-page` lists name, ArtifexSoftware repository, full commit and SHA-256 of each GitHub legacy source tarball. The root is [MuPDF 1.28.7](https://github.com/ArtifexSoftware/mupdf/tree/7f219ad862f17bb33eb1f4f716a8c03c1b588d9e); the other six revisions are its `thirdparty/` Gitlinks. These are vendor trees, **not** substitute distribution packages or Python wheels. Version labels below are source baselines, not claims about patches in the forks.

| Source | Baseline | Redistribution terms / shipped notice |
| --- | --- | --- |
| MuPDF including Artifex ICC resources | 1.28.7 | AGPL-3.0-or-later, `COPYING` |
| Bundled URW Base 14 fonts | MuPDF tree | OFL-1.1, `resources/fonts/urw/OFL.txt` |
| FreeType | 2.14.3 | FTL, `docs/FTL.TXT` |
| Independent JPEG Group libjpeg | 10 | IJG, `README` |
| zlib | 1.3.2 | Zlib, `LICENSE` |
| jbig2dec | 0.20 | AGPL-3.0-or-later, `LICENSE` |
| OpenJPEG | 2.5.3 | BSD-2-Clause, `LICENSE` |
| Little CMS (lcms2mt) | 2.19 | MIT, `LICENSE` |

This software is based in part on the work of the FreeType Team. This software is based in part on the work of the Independent JPEG Group. The worker ships the notices in `guard-page-licenses/` next to the executable. Preserve them with the artifact. For distribution and network use, provide the complete corresponding source, including the exact third-party trees and build instructions, under the applicable licenses; retain the input archives. A hash, a link to a moving upstream branch or an SBOM alone does not provide corresponding source.

On upgrades, reconcile the root tag, Gitlinks, vendored code, resources, terms, advisories and archive digests. Review the build options, `Dockerfile` downloads, `scripts/native_inventory.py` pins and license digests together. `scripts/effective_build.py` checks the recipe and binds the worker sources and shared headers. The final SPDX inventory records the linked components with `STATIC_LINK` relationships to the worker package, alongside the delivered file hashes. Generic entries can have **no automatic scanner mapping**. Review those sources and vendor patches explicitly in the normal assessment; a binary scan with no matches is not clearance. Keep the separately installed libjpeg-turbo validator, QPDF, build packages including GNU Make, and Linux headers in scope.

## Rebuild and check

The reference build uses the pinned Ubuntu amd64 validator stage, checksummed `ADD` instructions and offline `scripts/stage-validator`. `scripts/install-validator-dependencies` binds the signed snapshot, package archives and installed toolchain. `scripts/build-guard-page` builds **both** application workers. It compiles the Landlock/seccomp implementation once and links that object into each executable. The worker translation units see declarations only. Compiler dependency files check that neither pulls in the four Linux policy headers, even indirectly. This does not make the toolchain independent of Linux headers: the shared object code still needs the kernel ABI, and libc development headers can use other UAPI definitions. Keep the entire `linux-libc-dev` package in the measured build inventory. QPDF is a separate CMake build; removing the renderer would eliminate neither the QPDF/djpeg launcher's confinement nor the system development toolchain.

The manufacturer Makefile builds small static libraries with optional document/automation features disabled. The final link garbage-collects unused sections; `readelf` must report only libc and libm as dynamic dependencies.

For a standalone check in a disposable offline build environment with that toolchain, supply a read-only directory containing the seven locked `<name>.tgz` inputs. Use an empty target, Python 3, cjpeg and the existing QPDF 12.4.4 installation. Example from the repository root:

```sh
bash scripts/build-guard-page /tmp/app /inputs
tests/guard-validator /tmp/app/guard-validator
tests/guard-page /tmp/app/guard-page
cc -std=c17 -O2 -Wall -Wextra -Werror tests/guard-page-probe.c -o /tmp/probe
/tmp/probe
python3 -B -m unittest discover -s scripts/tests -p test_container.py
```

The hosted build also exercises `tests/guard-validator` and `tests/guard-page --image secpal-reference:checked` against the assembled image. Never substitute a less confined run when the kernel, container profile or source lock prevents a check.
