// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Only populated from our canvas encoder. Never classify an imported file
// as a capture based on its name, MIME type or contents.
export type CapturePage = {
  jpeg: Blob;
  width: number;
  height: number;
  turns: number;
};

export const maxPages = 100;
export const maxOriginalBytes = 32 * 1024 ** 2;

function framed(pages: CapturePage[]) {
  return pages.length !== 1 || pages[0]!.turns !== 0;
}

export function captureSize(pages: CapturePage[]) {
  if (!pages.length || pages.length > maxPages) return null;
  let bytes = framed(pages) ? 9 + 5 * pages.length : 0;
  let sourcePixels = 0;
  let rgb = 0;
  for (const { jpeg, width, height, turns } of pages) {
    if (
      jpeg.type !== "image/jpeg" ||
      !jpeg.size ||
      !Number.isInteger(turns) ||
      turns < 0 ||
      turns > 3 ||
      !Number.isInteger(width) ||
      !Number.isInteger(height) ||
      width < 1 ||
      height < 1 ||
      width * height > 16000000
    )
      return null;
    sourcePixels += width * height;
    if (sourcePixels > 200_000_000) return null;
    bytes += jpeg.size;
    // Match guard-page's single-precision image scale and rounding.
    // Quarter turns swap axes but do not change the pixel budget.
    const scale = Math.fround(Math.min(1, 1600 / Math.max(width, height)));
    const edge = (n: number) => Math.max(1, Math.round(Math.fround(n * scale)));
    rgb += 3 * edge(width) * edge(height);
  }
  return bytes <= maxOriginalBytes && rgb <= 128 * 1024 ** 2 ? bytes : null;
}

export function captureBody(pages: CapturePage[]) {
  if (captureSize(pages) === null) throw new RangeError();
  if (!framed(pages)) return pages[0]!.jpeg;
  const parts: BlobPart[] = ["SPCAP001", Uint8Array.of(pages.length)];
  for (const { jpeg, turns } of pages) {
    const header = new DataView(new ArrayBuffer(5));
    header.setUint8(0, turns);
    header.setUint32(1, jpeg.size, false);
    parts.push(header, jpeg);
  }
  return new Blob(parts, { type: "application/octet-stream" });
}
