// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Group, NativeSelect } from "@mantine/core";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import { readPageResponse } from "./document-page";
import type { GuardRequest } from "./guard-client";
import { apiRequest, apiWrite } from "./identity-client";
import { useTenantQuery } from "./tenant-client";

export function useGuardSite(path: string, available: boolean) {
  const { t } = useTranslation();
  const [site, setSite] = useState("");
  const [offset, setOffset] = useState(0);
  const sites = useTenantQuery<ApiModels.SiteDirectory>(
    `${path}/sites?state=active&offset=${offset}`,
    true,
    15000,
  );
  const request: GuardRequest = async (operation, value, signal) => {
    const company = operation.startsWith("company-");
    const route = company ? operation.slice(8) : operation;
    const target = company
      ? `${path}/guard-log/${route}`
      : `${path}/sites/${site}/guard-log/${route}`;
    const response =
      value === undefined
        ? await apiRequest(target)
        : await apiWrite(target, value, signal);
    if (operation === "attachment-page")
      return readPageResponse(response, signal);
    return response.status === 204 ? undefined : response.json();
  };
  const picker = (
    <>
      {available && !sites.isError && (
        <NativeSelect
          label={t("operationsSite")}
          value={site}
          onChange={(event) => setSite(event.currentTarget.value)}
          data={[
            { value: "", label: t("guardChoose") },
            ...(sites.data?.sites.map((entry) => ({
              value: entry.id,
              label: entry.name,
            })) ?? []),
          ]}
        />
      )}
      {available && !sites.isError && (
        <Group>
          {offset > 0 && (
            <Button
              variant="light"
              onClick={() => {
                setSite("");
                setOffset(offset - 50);
              }}
            >
              {t("guardPrevious")}
            </Button>
          )}
          {sites.data?.hasMore && (
            <Button
              variant="light"
              onClick={() => {
                setSite("");
                setOffset(offset + 50);
              }}
            >
              {t("guardNext")}
            </Button>
          )}
        </Group>
      )}
    </>
  );
  return { site, sites, request, picker };
}
