// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// A single page of RGB8 samples, never an encoded image or a document.
export type DocumentPage = {
  page: number;
  pageCount: number;
  width: number;
  height: number;
  rgb: Uint8Array;
  // Only from the same authorized, visible rendition. Never from the original.
  text?: DocumentText;
};

export type DocumentText = {
  status: "recognized" | "uncertain" | "missing";
  retry?: boolean;
  words: {
    order: number;
    text: string;
    left: number;
    top: number;
    width: number;
    height: number;
  }[];
};

export type DocumentMatch = { first: number; last: number };

function requireValid(condition: boolean) {
  if (!condition) throw new Error("Invalid document page");
}

export function boundedBase64(value: string, limit: number) {
  requireValid(
    typeof value === "string" &&
      value.length > 0 &&
      value.length <= Math.ceil(limit / 3) * 4,
  );
  const binary = atob(value);
  requireValid(binary.length <= limit && btoa(binary) === value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < bytes.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function readBounded(
  stream: ReadableStream<Uint8Array>,
  limit: number,
  signal: AbortSignal,
) {
  const reader = stream.getReader();
  const abort = () => void reader.cancel().catch(() => {});
  signal.addEventListener("abort", abort, { once: true });
  const buffer = new Uint8Array(limit);
  let length = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) return buffer.subarray(0, length);
      requireValid(value.length <= limit - length);
      buffer.set(value, length);
      length += value.length;
    }
  } catch (error) {
    buffer.fill(0);
    abort();
    throw error;
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

export async function readPageResponse(
  response: Response,
  signal: AbortSignal = new AbortController().signal,
) {
  if (!response.body) throw new Error("Missing document page");
  // Includes Base64 and the JSON envelope. Also enforced by WorkTransport.
  const data = await readBounded(response.body, 10_245_000, signal);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
  } finally {
    data.fill(0);
  }
}

type PageSize = Omit<DocumentPage, "rgb" | "text">;

function validateSize(
  { page, pageCount, width, height }: PageSize,
  requested: number,
  expectedCount: number | undefined,
) {
  requireValid(
    Number.isInteger(page) &&
      page === requested &&
      Number.isInteger(pageCount) &&
      page >= 1 &&
      page <= pageCount &&
      pageCount <= 100 &&
      (expectedCount === undefined || pageCount === expectedCount) &&
      [width, height].every((n) => Number.isInteger(n) && n >= 1 && n <= 1600),
  );
}

// Validate even when a caller supplies already decoded pixels. A raster-only
// caller cannot activate the text layer via extra fields on a response.
export function validateDocumentPage(
  input: DocumentPage,
  requested: number,
  expectedCount: number | undefined,
  readText: boolean,
): DocumentPage {
  validateSize(input, requested, expectedCount);
  const { page, pageCount, width, height, rgb } = input;
  requireValid(rgb instanceof Uint8Array && rgb.length === width * height * 3);
  const result: DocumentPage = { page, pageCount, width, height, rgb };
  if (!readText || input.text === undefined) return result;
  const { status, words } = input.text;
  requireValid(
    ["missing", "recognized", "uncertain"].includes(status) &&
      Array.isArray(words) &&
      words.length <= 4096 &&
      (status === "missing") === (words.length === 0),
  );
  let previous = -1;
  let length = 0;
  for (const word of words) {
    length += word.text.length;
    requireValid(
      typeof word.text === "string" &&
        word.text.length > 0 &&
        word.text.length <= 256 &&
        length <= 65536 &&
        !/[\s\p{Cc}\p{Bidi_Control}]/u.test(word.text) &&
        Number.isSafeInteger(word.order) &&
        word.order > previous &&
        [word.left, word.top, word.width, word.height].every(
          Number.isInteger,
        ) &&
        word.left >= 0 &&
        word.top >= 0 &&
        word.width > 0 &&
        word.height > 0 &&
        word.left + word.width <= width &&
        word.top + word.height <= height,
    );
    previous = word.order;
  }
  result.text = {
    status,
    words,
    ...(input.text.retry === true ? { retry: true } : {}),
  };
  return result;
}

export function findDocumentMatch(
  text: DocumentText | undefined,
  query: string,
  start: number,
): DocumentMatch | undefined {
  if (!text || query.length > 128) return;
  const fold = (value: string) => value.normalize("NFC").toLowerCase();
  const needle = fold(query.trim().replace(/\s+/gu, " "));
  if (!needle) return;
  const words = text.words.slice(start).map((word) => fold(word.text));
  let offset = words.join(" ").indexOf(needle);
  if (offset < 0) return;
  let first = 0;
  while (offset >= words[first]!.length) offset -= words[first++]!.length + 1;
  let last = first;
  let remaining = offset + needle.length;
  while (remaining > words[last]!.length)
    remaining -= words[last++]!.length + 1;
  return { first: first + start, last: last + start };
}

export async function decodeDocumentPage(
  response: PageSize & { bytes: string },
  requested: number,
  expectedCount: number | undefined,
  signal: AbortSignal,
): Promise<DocumentPage> {
  signal.throwIfAborted();
  validateSize(response, requested, expectedCount);
  const { page, pageCount, width, height, bytes } = response;
  const size = width * height * 3;
  // zlib compressBound for the default window and memory settings.
  const input = boundedBase64(bytes, size + (size >> 12) + (size >> 14) + 13);
  let offset = 0;
  // Bound each inflater write too: one oversized compressed chunk could
  // otherwise expand in the stream's internal queue before our first read.
  const compressed = new ReadableStream<Uint8Array<ArrayBuffer>>({
    pull(controller) {
      if (offset >= input.length) controller.close();
      else {
        controller.enqueue(input.subarray(offset, offset + 1024));
        offset += 1024;
      }
    },
  });
  try {
    const rgb = await readBounded(
      compressed.pipeThrough(new DecompressionStream("deflate")),
      size,
      signal,
    );
    if (rgb.length !== size) {
      rgb.fill(0);
      throw new Error("Incomplete document page");
    }
    return { page, pageCount, width, height, rgb };
  } finally {
    input.fill(0);
  }
}

export function drawDocumentPage(
  canvas: HTMLCanvasElement,
  { width, height, rgb, text }: DocumentPage,
  turns: number,
  match?: DocumentMatch,
) {
  const rotated = turns % 2 !== 0;
  canvas.width = rotated ? height : width;
  canvas.height = rotated ? width : height;
  const context = canvas.getContext("2d", { alpha: false });
  if (!context) throw new Error("Canvas unavailable");
  const image = context.createImageData(canvas.width, canvas.height);
  const { data } = image;
  let source = 0;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const index = rotated ? x * height + height - 1 - y : y * width + x;
      let dest = (turns >= 2 ? width * height - 1 - index : index) * 4;
      data[dest++] = rgb[source++]!;
      data[dest++] = rgb[source++]!;
      data[dest++] = rgb[source++]!;
      data[dest] = 255;
    }
  }
  try {
    context.putImageData(image, 0, 0);
  } finally {
    data.fill(0);
  }
  if (!match || !text) return;
  // Apply the same quarter turns to pixel-edge coordinates, not CSS units.
  context.translate(canvas.width / 2, canvas.height / 2);
  context.rotate((turns * Math.PI) / 2);
  context.translate(-width / 2, -height / 2);
  context.fillStyle = "rgba(255, 195, 0, 0.45)";
  context.strokeStyle = "#b54700";
  for (const word of text.words.slice(match.first, match.last + 1)) {
    context.fillRect(word.left, word.top, word.width, word.height);
    context.strokeRect(word.left, word.top, word.width, word.height);
  }
}
