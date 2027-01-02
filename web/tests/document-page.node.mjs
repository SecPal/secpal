// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { deflateSync } from "node:zlib";
import {
  boundedBase64,
  decodeDocumentPage,
  findDocumentMatch,
  readPageResponse,
  validateDocumentPage,
} from "../src/document-page.ts";

const signal = new AbortController().signal;
const word = {
  text: "Tür",
  order: 0,
  left: 1,
  top: 2,
  width: 10,
  height: 6,
};
const textPage = {
  page: 1,
  pageCount: 2,
  width: 40,
  height: 10,
  rgb: new Uint8Array(1200),
  text: {
    status: "uncertain",
    words: [word, { ...word, text: "Ost", order: 1, left: 12 }],
  },
};

test("raster access never implicitly grants text, even with unexpected wire data", async () => {
  const page = await decodeDocumentPage(
    { ...sample, text: textPage.text },
    1,
    1,
    signal,
  );
  assert.equal(page.text, undefined);
  assert.equal(validateDocumentPage(textPage, 1, 2, false).text, undefined);
});

test("only bounded visible words on the requested RGB page can reach the viewer", () => {
  const check = (page) => validateDocumentPage(page, 1, 2, true);
  for (const change of [
    { page: 2 },
    { pageCount: 3 },
    { width: 1601 },
    { rgb: new Uint8Array(1199) },
    { rgb: new Uint16Array(1200) },
    { text: { ...textPage.text, status: "missing" } },
    { text: { ...textPage.text, status: "unknown" } },
    { text: { status: "recognized", words: [] } },
    { text: { status: "recognized", words: [word, word] } },
    { text: { status: "recognized", words: Array(4097).fill(word) } },
  ])
    assert.throws(() => check({ ...textPage, ...change }));
  for (const change of [
    { left: -1 },
    { top: 5 },
    { width: 40 },
    { height: 0 },
    { width: 2.5 },
    { order: -1 },
    { text: "" },
    { text: "\u202eabc" },
    { text: "x".repeat(257) },
  ])
    assert.throws(() =>
      check({
        ...textPage,
        text: {
          status: "recognized",
          words: [{ ...word, ...change }],
        },
      }),
    );
  const page = check(textPage);
  assert.equal(page.text.status, "uncertain");
  assert.deepEqual(findDocumentMatch(page.text, " TÜr   os ", 0), {
    first: 0,
    last: 1,
  });
  assert.equal(findDocumentMatch(page.text, "tür", 1), undefined);
  assert.equal(findDocumentMatch(page.text, ".*", 0), undefined);
  assert.equal(findDocumentMatch(undefined, "tür", 0), undefined);
});
const encode = (rgb) => deflateSync(rgb).toString("base64");
const sample = {
  page: 1,
  pageCount: 1,
  width: 2,
  height: 1,
  bytes: encode(Buffer.from([1, 2, 3, 4, 5, 6])),
};

test("one incompressible maximum-size page survives the wire bounds", async () => {
  const rgb = randomBytes(1600 * 1600 * 3);
  const body = Response.json({
    page: 100,
    pageCount: 100,
    width: 1600,
    height: 1600,
    bytes: encode(rgb),
  });
  const value = await readPageResponse(body, signal);
  const decoded = await decodeDocumentPage(value, 100, 100, signal);
  assert.ok(rgb.equals(decoded.rgb));
});

test("rejects wrong pages, changed counts, extra image pages and invalid dimensions", async () => {
  for (const change of [
    { page: 0 },
    { page: 2, pageCount: 2 },
    { pageCount: 0 },
    { pageCount: 101 },
    { pageCount: 1.5 },
    { width: 0 },
    { width: 1601 },
    { height: 1601 },
    { height: "1" },
    { width: 0.5 },
  ]) {
    await assert.rejects(
      decodeDocumentPage({ ...sample, ...change }, 1, undefined, signal),
    );
  }
  await assert.rejects(decodeDocumentPage(sample, 1, 2, signal));
  await assert.rejects(
    decodeDocumentPage({ ...sample, pageCount: 2 }, 1, 1, signal),
  );
});

test("rejects malformed, truncated and oversized compressed or expanded content", async () => {
  for (const bytes of [
    "",
    "!!!",
    sample.bytes.slice(0, -4),
    encode(Buffer.alloc(5)),
    encode(Buffer.alloc(7)),
    Buffer.alloc(20).toString("base64"),
    Buffer.from("%PDF-1.7").toString("base64"),
  ]) {
    await assert.rejects(
      decodeDocumentPage({ ...sample, bytes }, 1, 1, signal),
    );
  }
  await assert.rejects(
    decodeDocumentPage(
      {
        ...sample,
        width: 128,
        height: 128,
        bytes: encode(Buffer.alloc(8 << 20)),
      },
      1,
      1,
      signal,
    ),
  );
  await assert.rejects(
    readPageResponse(new Response(new Uint8Array(10_245_001)), signal),
    /Invalid document page/,
  );
  assert.throws(() => boundedBase64("AAAA", 2));
  assert.throws(() => boundedBase64("AA==\n", 4));
});

test("revocation interrupts a pending body and a page being inflated", async () => {
  const body = new AbortController();
  let cancelled = false;
  const response = new Response(
    new ReadableStream({
      cancel() {
        cancelled = true;
      },
    }),
  );
  const reading = readPageResponse(response, body.signal);
  body.abort();
  await assert.rejects(reading, { name: "AbortError" });
  assert.ok(cancelled);
  const page = new AbortController();
  const decoding = decodeDocumentPage(sample, 1, 1, page.signal);
  page.abort();
  await assert.rejects(decoding, { name: "AbortError" });
});
