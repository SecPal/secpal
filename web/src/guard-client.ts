// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type * as ApiModels from "./api.schema";

export type GuardRequest = <T>(
  operation: string,
  value?: unknown,
  signal?: AbortSignal,
) => Promise<T>;
export type GuardExport = (
  entryId: string,
  version: string,
  current: () => boolean,
) => Promise<"external" | "local" | void>;

export function guardDenied(error: Error | null) {
  return !!error && [401, 403, 404].includes(guardStatus(error));
}
export type Answers = Record<string, string | string[]>;

export const guardPermissions = [
  [2 ** 24, "guardReadPermission"],
  [2 ** 25, "guardCreatePermission"],
  [2 ** 26, "guardOwnPermission"],
  [2 ** 27, "guardOtherPermission"],
  [2 ** 28, "guardCancelPermission"],
  [2 ** 29, "guardFlagPermission"],
  [2 ** 30, "guardMatterPermission"],
  [2 ** 31, "guardReportPermission"],
  [2 ** 32, "guardRecipientPermission"],
  [2 ** 33, "guardBookPermission"],
  [2 ** 34, "guardTemplatePermission"],
  [2 ** 35, "guardHistoryPermission"],
  [2 ** 36, "guardExportPermission"],
  [2 ** 37, "guardRetentionPermission"],
  [2 ** 38, "guardRoutesPermission"],
  [2 ** 39, "guardOfflineReviewPermission"],
  [2 ** 40, "guardArchivePermission"],
] as const;

export const guardMask = guardPermissions.reduce(
  (mask, [value]) => mask | BigInt(value),
  0n,
);

export function guardCan(mask: number | string, bit: number) {
  return Boolean(BigInt(mask) & (1n << BigInt(bit)));
}

export function guardHasAny(mask: number | string) {
  return Boolean(BigInt(mask) & guardMask);
}

export function guardLabel(label: ApiModels.GuardLabel, language: string) {
  return (language.startsWith("de") ? label.de : label.en) || label.original;
}

export function requestId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const millis = BigInt(Date.now());
  const view = new DataView(bytes.buffer);
  for (let index = 0; index < 6; index++)
    view.setUint8(index, Number((millis >> BigInt((5 - index) * 8)) & 255n));
  view.setUint8(6, (view.getUint8(6) & 15) | 112);
  view.setUint8(8, (view.getUint8(8) & 63) | 128);
  const hex = Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}

export type GuardTimeValue = { local: string; offset: string };
export const emptyTime = { local: "", offset: "" };

export function guardTime(value: GuardTimeValue) {
  return value.local
    ? `${value.local}${value.local.length === 16 ? ":00" : ""}${value.offset}`
    : null;
}

export function currentGuardTime(): GuardTimeValue {
  const now = new Date();
  const minutes = -now.getTimezoneOffset();
  const absolute = Math.abs(minutes);
  const sign = minutes < 0 ? "-" : "+";
  const offset = `${sign}${String(Math.floor(absolute / 60)).padStart(2, "0")}:${String(absolute % 60).padStart(2, "0")}`;
  return {
    local: new Date(now.getTime() + minutes * 60_000)
      .toISOString()
      .slice(0, 19),
    offset,
  };
}

export function guardStatus(error: Error) {
  const status =
    "status" in error
      ? Number(error.status)
      : "code" in error
        ? Number(error.code)
        : 0;
  return Number.isFinite(status) ? status : 0;
}

// Capacitor copies PluginCall.reject's code onto the rejected Error.
// Cancellation and an unsuccessful check share the same authorization code.
export function offlineSignInIssue(error: unknown) {
  if (!error || typeof error !== "object" || !("code" in error)) return;
  if (error.code === "offline_authorization") return "offlineSignInIncomplete";
  if (error.code === "offline_authority") return "offlineSignInUnavailable";
}

export function guardUploadIssue(error: Error) {
  if (error.name === "AbortError") return "guardUploadInterrupted";
  if (guardStatus(error) === 429) return "guardUploadBusy";
  if (guardStatus(error) === 503) return "guardUploadUnavailable";
}

export function guardRetentionMissing(error: Error) {
  return (
    guardStatus(error) === 409 && guardReasonMatches(error, "guard_retention")
  );
}

export function guardReasonMatches(error: Error, reason: string) {
  return (
    ("reason" in error && error.reason === reason) ||
    ("data" in error &&
      typeof error.data === "object" &&
      error.data !== null &&
      "reason" in error.data &&
      error.data.reason === reason)
  );
}
