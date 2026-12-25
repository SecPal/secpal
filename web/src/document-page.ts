// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// A single page of RGB8 samples, never an encoded image or a document.
export type DocumentPage = {
  page: number;
  pageCount: number;
  width: number;
  height: number;
  rgb: Uint8Array;
};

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

export async function decodeDocumentPage(
  response: Omit<DocumentPage, "rgb"> & { bytes: string },
  requested: number,
  expectedCount: number | undefined,
  signal: AbortSignal,
): Promise<DocumentPage> {
  signal.throwIfAborted();
  const { page, pageCount, width, height, bytes } = response;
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
    requireValid(rgb.length === size);
    return { page, pageCount, width, height, rgb };
  } finally {
    input.fill(0);
  }
}

export function drawDocumentPage(
  canvas: HTMLCanvasElement,
  { width, height, rgb }: DocumentPage,
  turns: number,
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
  context.putImageData(image, 0, 0);
  data.fill(0);
}
