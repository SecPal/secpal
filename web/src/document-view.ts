// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  findDocumentMatch,
  validateDocumentPage,
  type DocumentMatch,
  type DocumentPage,
} from "./document-page";

export type PageLoader = (
  page: number,
  count: number | undefined,
  signal: AbortSignal,
  mode?: "overview" | "resume",
) => Promise<DocumentPage>;

export type PageSearch = (
  query: string,
  signal: AbortSignal,
) => Promise<ReadonlyMap<number, DocumentMatch>>;

export type ViewRequest = {
  page: number;
  count?: number;
  overview?: number;
  resume?: boolean;
  search?: { query: string; start: number; expected?: DocumentMatch };
};

export type DocumentView =
  | { kind: "page"; page: DocumentPage; match?: DocumentMatch }
  | { kind: "overview"; pages: DocumentPage[] };

export const groupSize = 4;

// Keep at most four small rasters, not four full pages or their text layers.
function thumbnail(page: DocumentPage): DocumentPage {
  const scale = Math.min(1, 200 / Math.max(page.width, page.height));
  const width = Math.max(1, Math.round(page.width * scale));
  const height = Math.max(1, Math.round(page.height * scale));
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) {
    const row = Math.floor((y * page.height) / height) * page.width;
    for (let x = 0; x < width; x++) {
      const source = (row + Math.floor((x * page.width) / width)) * 3;
      rgb.set(page.rgb.subarray(source, source + 3), (y * width + x) * 3);
    }
  }
  return { page: page.page, pageCount: page.pageCount, width, height, rgb };
}

// One request at a time; no retained index, results, blob URL or shared cache.
// A loader transfers ownership of a fresh buffer for every call.
export async function loadView(
  load: PageLoader,
  { page, count, overview, search, resume }: ViewRequest,
  readText: boolean,
  signal: AbortSignal,
  searchPages?: PageSearch,
): Promise<DocumentView> {
  const retained: Uint8Array[] = [];
  signal.addEventListener(
    "abort",
    () => {
      for (const buffer of retained) buffer.fill(0);
      retained.length = 0;
    },
    { once: true },
  );

  async function read(number: number) {
    signal.throwIfAborted();
    const value = await load(
      number,
      count,
      signal,
      overview
        ? "overview"
        : readText && resume && !search
          ? "resume"
          : undefined,
    );
    try {
      signal.throwIfAborted();
      return validateDocumentPage(value, number, count, readText && !overview);
    } catch (error) {
      if (value?.rgb instanceof Uint8Array) value.rgb.fill(0);
      throw error;
    }
  }

  if (overview && count) {
    const pages = [];
    const end = Math.min(count, overview + groupSize - 1);
    for (let number = overview; number <= end; number++) {
      const full = await read(number);
      try {
        signal.throwIfAborted();
        const small = thumbnail(full);
        retained.push(small.rgb);
        pages.push(small);
      } finally {
        full.rgb.fill(0);
      }
    }
    return { kind: "overview", pages };
  }

  // Search from the current word, wrap once, and return to the starting
  // page on a miss. Do not retain earlier pages while waiting for the next.
  const steps = search && count && !search.expected ? count : 0;
  // A released document supplies the first hit per page in a single request.
  // Never fall back to a raster scan on a failed or empty server search.
  const hits =
    steps && search && searchPages
      ? await searchPages(search.query, signal)
      : undefined;
  for (let step = 0; ; step++) {
    const number = step === 0 ? page : ((page - 1 + step) % steps) + 1;
    if (hits && step < steps && !hits.has(number)) continue;
    const current = await read(number);
    let keep = false;
    try {
      signal.throwIfAborted();
      const expected = search?.expected ?? hits?.get(number);
      const start = step === 0 && search ? search.start : 0;
      let match =
        search &&
        findDocumentMatch(current.text, search.query, hits ? 0 : start);
      // Verify the exact server range before highlighting or continuing
      // within a page. A changed hit must not silently become a different one.
      if (
        (hits || expected) &&
        (match?.first !== expected?.first || match?.last !== expected?.last)
      )
        throw new Error("Document match changed");
      if (hits && start && search)
        match = findDocumentMatch(current.text, search.query, start);
      if (match || step === steps) {
        retained.push(current.rgb);
        keep = true;
        return { kind: "page", page: current, match };
      }
    } finally {
      if (!keep) current.rgb.fill(0);
    }
  }
}
