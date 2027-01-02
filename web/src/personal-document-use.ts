// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { IdentityError, request } from "./identity-client";
import {
  readPageResponse,
  type DocumentText,
  type DocumentMatch,
} from "./document-page";
import {
  documentId,
  documentToken,
  loadPersonalPage,
  type PersonalDocument,
} from "./personal-document-client";

export type Grant = {
  item: PersonalDocument;
  viewId: string;
  export: boolean;
  binding: string;
};
export type Location = {
  grant: Grant;
  page: number;
  match?: DocumentMatch;
  retry?: boolean;
};

function requireCurrent(ok: unknown): asserts ok {
  if (!ok) throw new IdentityError(409);
}

async function useRequest(
  grant: Grant,
  signal: AbortSignal,
  path: string,
  write = false,
) {
  const { item } = grant;
  const headers = new Headers({
    "X-Document-Confirmation": item.confirmation,
    "X-Document-Use": grant.binding,
  });
  if (write) headers.set("X-CSRF-Token", await documentToken(signal));
  return request(`documents/${item.id}/use/${grant.viewId}/${path}`, {
    headers,
    signal,
    method: write ? "POST" : "GET",
  });
}

export async function permission(
  item: PersonalDocument,
  signal: AbortSignal,
): Promise<Grant> {
  requireCurrent(item.status === "accepted");
  const response = await request(`documents/${item.id}/use`, {
    headers: { "X-Document-Confirmation": item.confirmation },
    signal,
  });
  const grant = await response.json();
  requireCurrent(
    typeof grant?.viewId === "string" &&
      documentId.test(grant.viewId) &&
      typeof grant.export === "boolean" &&
      typeof grant.binding === "string" &&
      /^[A-F0-9]{64}$/.test(grant.binding),
  );
  return {
    item,
    viewId: grant.viewId,
    export: grant.export,
    binding: grant.binding,
  };
}

export async function verify(grant: Grant, signal: AbortSignal) {
  const latest = await permission(grant.item, signal);
  requireCurrent(
    latest.viewId === grant.viewId &&
      latest.export === grant.export &&
      latest.binding === grant.binding,
  );
}

export async function loadReleasedPage(
  grant: Grant,
  page: number,
  signal: AbortSignal,
  resume: boolean,
) {
  const raster = await loadPersonalPage(grant.item, page, signal, grant.viewId);
  try {
    const response = await useRequest(grant, signal, `pages/${page}`, resume);
    const text: DocumentText = await readPageResponse(response, signal);
    // Geometry and text bounds are checked against this raster by loadView.
    requireCurrent(
      (text.status === "missing" || text.status === "uncertain") &&
        typeof text.retry === "boolean" &&
        Array.isArray(text.words) &&
        text.words.every((word, index) => word.order === index),
    );
    return { ...raster, text };
  } catch (error) {
    raster.rgb.fill(0);
    throw error;
  }
}

export const searchLimit = 16;

async function searchRequest(
  selected: Grant[],
  signal: AbortSignal,
  query?: string,
) {
  const grants = new Map(selected.map((grant) => [grant.item.id, grant]));
  requireCurrent(
    grants.size === selected.length &&
      grants.size > 0 &&
      grants.size <= searchLimit &&
      (query === undefined || (query.trim() && query.length <= 128)),
  );
  const documents = Array.from(grants.values(), ({ item, viewId }) => ({
    id: item.id,
    confirmation: item.confirmation,
    viewId,
  }));
  const body = JSON.stringify({ query, documents });
  requireCurrent(new TextEncoder().encode(body).length <= 65536);
  const binding = selected.map((grant) => grant.binding).join(".");
  const path =
    query === undefined ? "documents/search/check" : "documents/search";
  const response = await request(path, {
    method: "POST",
    signal,
    body,
    headers: {
      "Content-Type": "application/json",
      "X-Document-Use": binding,
      "X-CSRF-Token": await documentToken(signal),
    },
  });
  return { grants, binding, result: await readPageResponse(response, signal) };
}

export async function verifySearch(selected: Grant[], signal: AbortSignal) {
  const { binding, result } = await searchRequest(selected, signal);
  requireCurrent(result?.binding === binding);
}

export async function searchDocuments(
  selected: Grant[],
  query: string,
  signal: AbortSignal,
) {
  const { grants, result } = await searchRequest(selected, signal, query);
  requireCurrent(Array.isArray(result?.hits) && Array.isArray(result.missing));
  const seen = new Set<string>();
  const locations: Location[] = [];
  for (const list of [result.hits, result.missing]) {
    for (const entry of list) {
      const { id, viewId, page, first, last, retry } = entry;
      const grant = grants.get(id);
      requireCurrent(
        grant &&
          grant.viewId === viewId &&
          Number.isInteger(page) &&
          page >= 1 &&
          page <= grant.item.pageCount,
      );
      const key = id + ":" + page;
      requireCurrent(!seen.has(key));
      seen.add(key);
      if (list === result.hits) {
        requireCurrent(
          Number.isInteger(first) &&
            Number.isInteger(last) &&
            first >= 0 &&
            first <= last &&
            last < 4096,
        );
        locations.push({ grant, page, match: { first, last } });
      } else {
        requireCurrent(typeof retry === "boolean");
        locations.push({ grant, page, retry });
      }
    }
  }
  return { locations, selected };
}

export async function downloadPdf(grant: Grant, signal: AbortSignal) {
  requireCurrent(grant.export);
  const response = await useRequest(grant, signal, "pdf", true);
  const status = response.headers.get("X-Document-Text");
  const size = Number(response.headers.get("Content-Length"));
  requireCurrent(
    response.status === 200 &&
      response.body &&
      /^application\/pdf(;|$)/i.test(
        response.headers.get("Content-Type") ?? "",
      ) &&
      /^attachment(;|$)/i.test(
        response.headers.get("Content-Disposition") ?? "",
      ) &&
      (status === "uncertain" || status === "incomplete"),
  );
  // Do not hand a partial stream or unverified response to the browser.
  const chunks: BlobPart[] = [];
  const reader = response.body.getReader();
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      length += value.byteLength;
      if (length > 128 * 1024 ** 2) throw new IdentityError(422);
      chunks.push(value);
    }
    requireCurrent(length > 0 && (!size || size === length));
  } finally {
    await reader.cancel().catch(() => {});
  }
  const file = new Blob(chunks, { type: "application/pdf" });
  await verify(grant, signal);
  signal.throwIfAborted();
  const link = document.createElement("a");
  link.download = "document.pdf";
  link.href = URL.createObjectURL(file);
  try {
    link.click();
  } finally {
    URL.revokeObjectURL(link.href);
  }
  return status;
}
