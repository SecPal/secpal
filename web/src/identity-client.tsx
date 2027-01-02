// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Text } from "@mantine/core";
import { useTranslation } from "react-i18next";

export class IdentityError extends Error {
  constructor(
    readonly status: number,
    readonly reason?: string,
  ) {
    super("Identity request failed");
  }
}

export async function request(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  return apiRequest(`/api/identity/${path}`, init);
}

export async function apiRequest(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const response = await fetch(path, {
    cache: "no-store",
    redirect: "error",
    ...init,
  });
  if (!response.ok) {
    const reason =
      (response.status === 403 || response.status === 409) &&
      response.headers.get("content-type")?.startsWith("application/json")
        ? (
            (await response.json().catch(() => null)) as {
              reason?: string;
            } | null
          )?.reason
        : undefined;
    throw new IdentityError(response.status, reason);
  }
  return response;
}

export function write(path: string, value?: unknown) {
  return apiWrite(`/api/identity/${path}`, value);
}

export async function apiWrite(
  path: string,
  value?: unknown,
  signal?: AbortSignal,
) {
  const { token } = (await (await request("csrf", { signal })).json()) as {
    token: string;
  };
  return apiRequest(path, {
    signal,
    method: "POST",
    headers: {
      "X-CSRF-Token": token,
      ...(value === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: value === undefined ? undefined : JSON.stringify(value),
  });
}

function requirePasskeys() {
  if (
    !window.isSecureContext ||
    typeof PublicKeyCredential === "undefined" ||
    typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.prototype.toJSON !== "function"
  ) {
    throw new IdentityError(501);
  }
}

export function IdentityFeedback({
  error,
  expired,
  forbidden,
  rejected,
  cancelled,
}: {
  error: Error | null;
  expired?: string;
  forbidden?: string;
  rejected?: string;
  cancelled?: string;
}) {
  const { t } = useTranslation();
  if (!error) return null;
  let message = t("identityFailed");
  if (error instanceof DOMException && error.name === "NotAllowedError") {
    message = cancelled ?? t("authenticatorCancelled");
  } else if (error instanceof IdentityError) {
    if (error.status === 401 && expired) message = expired;
    if (error.status === 403 && forbidden) message = forbidden;
    if (error.status === 422) message = rejected ?? t("authenticatorRejected");
    if (error.status === 409) message = t("identityChanged");
    if (error.status === 429) message = t("identityBusy");
    if (error.status === 501) message = t("passkeysUnsupported");
    if (error.status === 503) message = t("identityUnavailable");
  }
  return <Text role="alert">{message}</Text>;
}

export async function assertWithKey(path: string, value?: unknown) {
  requirePasskeys();
  const options = (await (
    await write(path, value)
  ).json()) as PublicKeyCredentialRequestOptionsJSON;
  return assertOptions(options);
}

export async function assertOptions(
  options: PublicKeyCredentialRequestOptionsJSON,
  signal?: AbortSignal,
) {
  requirePasskeys();
  const credential = await navigator.credentials.get({
    signal,
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  if (!(credential instanceof PublicKeyCredential)) throw new Error();
  return credential.toJSON();
}

export async function createWithKey(path: string, value?: unknown) {
  requirePasskeys();
  const options = (await (
    await write(path, value)
  ).json()) as PublicKeyCredentialCreationOptionsJSON;
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
  });
  if (!(credential instanceof PublicKeyCredential)) throw new Error();
  return credential.toJSON();
}
