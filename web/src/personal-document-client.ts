// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { decodeDocumentPage, readPageResponse } from "./document-page";
import { IdentityError, request } from "./identity-client";
import {
  captureBody,
  maxOriginalBytes,
  type CapturePage,
} from "./personal-capture";

// USER requests are assigned by the server, not inferred from names, WORK
// memberships or employment history. Keep confirmations out of query caches.
export type PersonalDocument = {
  id: string;
  employer: string;
  purpose: "qualification";
  qualification: string;
  deleteAt: string;
  retentionUntil: string;
  status: "open" | "queued" | "retry" | "legibilityUnclear" | "accepted";
  pageCount: number;
  confirmation: string;
  reviewId?: string | null;
  attempt?: string;
  // Conservative local upper bound, never a substitute for server validation.
  validUntil: number;
};

export const documentId = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;

function parse(input: unknown, requestedAt = Date.now()): PersonalDocument {
  const item = input as PersonalDocument;
  if (
    !item ||
    typeof item.id !== "string" ||
    !documentId.test(item.id) ||
    item.purpose !== "qualification" ||
    typeof item.qualification !== "string" ||
    !item.qualification.trim() ||
    typeof item.employer !== "string" ||
    !item.employer.trim() ||
    typeof item.confirmation !== "string" ||
    !/^[\x21-\x7e]+$/.test(item.confirmation) ||
    typeof item.deleteAt !== "string" ||
    !(Date.parse(item.deleteAt) > Date.now()) ||
    typeof item.retentionUntil !== "string" ||
    !(Date.parse(item.retentionUntil) >= Date.parse(item.deleteAt)) ||
    !["open", "queued", "retry", "legibilityUnclear", "accepted"].includes(
      item.status,
    ) ||
    !Number.isInteger(item.pageCount) ||
    (item.attempt !== undefined && !documentId.test(item.attempt)) ||
    (item.status === "legibilityUnclear"
      ? !item.reviewId || !documentId.test(item.reviewId)
      : item.reviewId != null) ||
    (item.status === "accepted" || item.status === "legibilityUnclear"
      ? item.pageCount < 1 || item.pageCount > 100
      : item.pageCount !== 0)
  ) {
    throw new IdentityError(409);
  }
  // The ten-minute proof starts on the server while serving the request.
  item.validUntil = Math.min(Date.parse(item.deleteAt), requestedAt + 600_000);
  return item;
}

export function sameRequest(
  expected: PersonalDocument,
  actual?: PersonalDocument,
) {
  return (
    expected.id === actual?.id &&
    expected.employer === actual.employer &&
    expected.purpose === actual.purpose &&
    expected.qualification === actual.qualification &&
    expected.deleteAt === actual.deleteAt &&
    expected.retentionUntil === actual.retentionUntil &&
    expected.status === actual.status &&
    expected.reviewId === actual.reviewId &&
    expected.attempt === actual.attempt &&
    expected.pageCount === actual.pageCount
  );
}

export async function listDocuments(signal: AbortSignal) {
  const requestedAt = Date.now();
  const data: unknown = await (await request("documents", { signal })).json();
  if (!Array.isArray(data)) throw new IdentityError(409);
  const items = data.map((item) => parse(item, requestedAt));
  if (new Set(items.map((item) => item.id)).size !== items.length)
    throw new IdentityError(409);
  return items;
}

export async function checkDocument(
  item: PersonalDocument,
  signal: AbortSignal,
) {
  // Confirmations are time-limited, opaque and reissued on every read. Do
  // not compare their bytes or replace a selection's original binding. Only
  // the server can validate it. Submit always carries that proof itself.
  const latest = parse(
    await (
      await request(`documents/${item.id}`, {
        signal,
        headers: { "X-Document-Confirmation": item.confirmation },
      })
    ).json(),
  );
  signal.throwIfAborted();
  if (Date.now() >= item.validUntil || !sameRequest(item, latest))
    throw new IdentityError(409);
}

export function checkOriginal(file: Blob) {
  if (
    file.size < 1 ||
    file.size > maxOriginalBytes ||
    !["application/pdf", "image/jpeg", "image/png"].includes(file.type)
  ) {
    throw new IdentityError(415);
  }
}

export async function documentToken(signal: AbortSignal): Promise<string> {
  const { token } = await (await request("csrf", { signal })).json();
  if (typeof token !== "string" || !token) throw new IdentityError(403);
  return token;
}

export async function processDocument(
  item: PersonalDocument,
  signal: AbortSignal,
  original?: File | CapturePage[],
) {
  if (original) {
    if (!Array.isArray(original)) checkOriginal(original);
    if (item.status !== "open") throw new IdentityError(409);
  } else if (item.status !== "queued" && item.status !== "retry")
    throw new IdentityError(409);
  const token = await documentToken(signal);
  // Recheck after obtaining CSRF. Never silently replace the confirmed binding.
  await checkDocument(item, signal);
  signal.throwIfAborted();
  const response = await request(
    `documents/${item.id}/${original ? "submit" : "resume"}`,
    {
      method: "POST",
      signal,
      headers: {
        "X-CSRF-Token": token,
        "X-Document-Confirmation": item.confirmation,
        ...(original ? { "Content-Type": "application/octet-stream" } : {}),
      },
      body: Array.isArray(original) ? captureBody(original) : original,
    },
  );
  const result = parse(await response.json());
  if (
    result.id !== item.id ||
    result.employer !== item.employer ||
    result.qualification !== item.qualification ||
    result.retentionUntil !== item.retentionUntil ||
    result.attempt !== item.attempt ||
    result.status === "open"
  )
    throw new IdentityError(409);
  // The caller refreshes from the server; a successful upload is not acceptance.
}

export async function decideDocument(
  item: PersonalDocument,
  signal: AbortSignal,
  pages?: string[],
) {
  if (
    !item.reviewId ||
    item.status !== "legibilityUnclear" ||
    (pages && pages.length !== item.pageCount)
  )
    throw new IdentityError(409);
  const token = await documentToken(signal);
  await checkDocument(item, signal);
  signal.throwIfAborted();
  const response = await request(
    `documents/${item.id}/review/${item.reviewId}/${pages ? "readable" : "discard"}`,
    {
      method: "POST",
      signal,
      headers: {
        "X-CSRF-Token": token,
        "X-Document-Confirmation": item.confirmation,
        ...(pages ? { "Content-Type": "application/json" } : {}),
      },
      body: pages ? JSON.stringify(pages) : undefined,
    },
  );
  const result = parse(await response.json());
  if (
    result.id !== item.id ||
    result.employer !== item.employer ||
    result.qualification !== item.qualification ||
    result.retentionUntil !== item.retentionUntil ||
    result.status !== (pages ? "accepted" : "open")
  )
    throw new IdentityError(409);
}

export async function loadReviewPage(
  item: PersonalDocument,
  page: number,
  signal: AbortSignal,
) {
  if (
    item.status !== "legibilityUnclear" ||
    !item.reviewId ||
    page < 1 ||
    page > item.pageCount ||
    Date.now() >= item.validUntil
  )
    throw new IdentityError(409);
  const response = await request(
    `documents/${item.id}/review/${item.reviewId}/pages/${page}`,
    {
      signal,
      headers: { "X-Document-Confirmation": item.confirmation },
    },
  );
  const receipt = response.headers.get("X-Document-Review");
  if (response.headers.get("X-Document-View") !== item.reviewId || !receipt)
    throw new IdentityError(409);
  const raster = await decodeDocumentPage(
    await readPageResponse(response, signal),
    page,
    item.pageCount,
    signal,
  );
  return { raster, receipt };
}

export async function loadPersonalPage(
  item: PersonalDocument,
  page: number,
  signal: AbortSignal,
  viewId?: string,
) {
  if (item.status !== "accepted" || page < 1 || page > item.pageCount)
    throw new IdentityError(409);
  await checkDocument(item, signal);
  const response = await request(`documents/${item.id}/pages/${page}`, {
    signal,
  });
  if (viewId && response.headers.get("X-Document-View") !== viewId)
    throw new IdentityError(409);
  return decodeDocumentPage(
    await readPageResponse(response, signal),
    page,
    item.pageCount,
    signal,
  );
}
