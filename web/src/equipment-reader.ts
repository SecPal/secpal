// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  type ReadResult,
  prepareZXingModule,
  readBarcodes,
  purgeZXingModule,
} from "zxing-wasm/reader";
declare const EQUIPMENT_READER_BASE64: string;

// Never use the library's network loader, including when offline.
const bytes = Uint8Array.from(atob(EQUIPMENT_READER_BASE64), (c) =>
  c.charCodeAt(0),
);
const overrides = { wasmBinary: bytes.buffer };

// A defocused barcode may retain parallel bars after it stops decoding.
// Outside the QR, look for eight dark/light cycles shared by five parallel
// lines across about 6% of the short edge. This can only veto a selection.
function adjacentStripes(
  { data, width, height }: ImageData,
  position: ReadResult["position"],
) {
  const corners = [
    position.topLeft,
    position.topRight,
    position.bottomLeft,
    position.bottomRight,
  ];
  const gap = Math.max(1, Math.floor(Math.min(width, height) / 72));
  const contrast = 32;
  function scan(axis: "x" | "y") {
    const horizontal = axis === "x";
    const other = horizontal ? "y" : "x";
    const length = horizontal ? width : height;
    const across = horizontal ? height : width;
    const stride = horizontal ? 1 : width;
    const step = horizontal ? width : 1;
    const start = Math.min(...corners.map((p) => p[axis])) - gap;
    const end = Math.max(...corners.map((p) => p[axis])) + gap;
    const top = Math.min(...corners.map((p) => p[other])) - gap;
    const bottom = Math.max(...corners.map((p) => p[other])) + gap;
    for (let row = 0; row + 4 * gap < across; row += gap) {
      const overlaps = row <= bottom && row + 4 * gap >= top;
      let peak = 0,
        trough = 255,
        dark = false,
        cycles = 0;
      for (let col = 0; col < length; col += 2) {
        if (overlaps && col >= start && col <= end) {
          col = Math.ceil(end);
          peak = cycles = 0;
          dark = false;
          continue;
        }
        let low = 255,
          high = 0;
        for (let line = 0; line < 5; line++) {
          const i = 4 * ((row + line * gap) * step + col * stride);
          const light = (data[i]! + 2 * data[i + 1]! + data[i + 2]!) >> 2;
          low = Math.min(low, light);
          high = Math.max(high, light);
        }
        if (!dark) {
          peak = Math.max(peak, low);
          if (peak - high >= contrast) {
            dark = true;
            trough = high;
          }
        } else {
          trough = Math.min(trough, high);
          if (low - trough >= contrast) {
            if (++cycles >= 8) return true;
            dark = false;
            peak = low;
          }
        }
      }
    }
    return false;
  }
  return scan("x") || scan("y");
}

export async function decodeLabel(frame: ImageData) {
  prepareZXingModule({ overrides });
  try {
    const options = {
      maxNumberOfSymbols: 2,
      eanAddOnSymbol: "Read",
      returnErrors: false,
    } as const;
    const results = await readBarcodes(frame, options);
    if (results.length === 0) return;
    const r = results[0]!;
    if (
      results.length !== 1 ||
      !r.isValid ||
      r.sequenceSize !== -1 ||
      r.contentType !== "Text" ||
      r.bytes.length > 1024
    )
      throw Error();
    const value = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(r.bytes);
    const kind =
      r.symbology === "QRCode"
        ? "qr"
        : r.format === "Code128"
          ? "barcode"
          : r.format === "EAN13" && value.length === 13
            ? "ean13"
            : r.format === "EAN8" && value.length === 8
              ? "ean8"
              : null;
    if (!kind || !value.trim() || value.length > 256 || /\p{Cc}/u.test(value))
      throw Error();
    if (kind === "qr" && adjacentStripes(frame, r.position)) throw Error();
    // A soft linear code next to a sharp QR can be lost by local thresholding.
    // The second pass can veto a candidate, never supply one on its own.
    const alternate = await readBarcodes(frame, {
      ...options,
      binarizer: "FixedThreshold",
    });
    if (
      alternate.length > 1 ||
      alternate.some(
        (other) =>
          !other.isValid ||
          other.format !== r.format ||
          other.bytes.length !== r.bytes.length ||
          other.bytes.some((b, i) => b !== r.bytes[i]),
      )
    )
      throw Error();
    return { kind, value };
  } finally {
    frame.data.fill(0);
  }
}
export function disposeReader() {
  purgeZXingModule();
}
