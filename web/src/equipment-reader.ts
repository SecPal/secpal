// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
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
export async function decodeLabel(frame: ImageData) {
  prepareZXingModule({ overrides });
  try {
    const results = await readBarcodes(frame, {
      maxNumberOfSymbols: 2,
      eanAddOnSymbol: "Read",
      returnErrors: false,
    });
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
    return { kind, value };
  } finally {
    frame.data.fill(0);
  }
}
export function disposeReader() {
  purgeZXingModule();
}
