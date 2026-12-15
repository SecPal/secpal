// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Button, Paper, Stack, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EquipmentPanel, instant, useLanguage } from "./equipment";
import { useGuardSite } from "./guard-site";
import { useTenantProof } from "./tenant-account";
import { TenantFeedback } from "./tenant-client";

type Assignment = {
  item: string;
  name: string;
  loan: string;
  issued: number;
  now: number;
  zone: string;
  due?: number | null;
  case?: string | null;
  status: string;
  signed: boolean | null;
  passkey?: boolean;
};

type Props = { path: string; employee: string; hardware: boolean };

export function PersonalEquipment(props: Props) {
  const l = useLanguage();
  const [open, show] = useState(false);
  return (
    <Stack
      gap="sm"
      role="region"
      aria-label={l("Persönliche Überlassungen", "Personal assignments")}
    >
      <Button variant="light" aria-expanded={open} onClick={() => show(!open)}>
        {l("Persönliche Überlassungen", "Personal assignments")}
      </Button>
      {open && <Assignments {...props} />}
    </Stack>
  );
}

function Assignments({ path, employee, hardware }: Props) {
  const { t } = useTranslation();
  const l = useLanguage();
  const { site, sites, picker, request } = useGuardSite(path, true);
  const proof = useTenantProof();
  const [selected, select] = useState("");
  const loans = useQuery({
    queryKey: ["personal-equipment", path, employee, site],
    queryFn: () =>
      request<Assignment[]>("equipment-admin", {
        action: "personal",
        id: employee,
      }),
    enabled: !!site && sites.isSuccess,
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
  });
  return (
    <Stack gap="sm">
      <Text size="sm">
        {l(
          "Offene Rückgaben aus persönlichen Überlassungen am gewählten Objekt.",
          "Open returns from personal assignments at the selected site.",
        )}
      </Text>
      {picker}
      <TenantFeedback error={sites.error ?? loans.error ?? proof.error} />
      {site && sites.isSuccess && loans.isPending && (
        <Text role="status">{t("loading")}</Text>
      )}
      {site && sites.isSuccess && loans.isSuccess && (
        <>
          {!loans.data.length && (
            <Text role="status">
              {l(
                "Keine offenen persönlichen Überlassungen an diesem Objekt.",
                "No open personal assignments at this site.",
              )}
            </Text>
          )}
          {loans.data.map((row) => (
            <Paper key={row.loan} withBorder p="sm">
              <Stack gap="xs">
                <Text fw={600}>
                  {row.name} · {row.item.slice(-6)}
                </Text>
                <Text>
                  {l("Überlassen seit", "Assigned since")}{" "}
                  {instant(row.issued, row.zone)} ·{" "}
                  {row.due
                    ? l("Rückgabe bis ", "Due by ") + instant(row.due, row.zone)
                    : l("Ohne Frist", "No deadline")}
                </Text>
                {row.due && Number(row.due) <= Number(row.now) && (
                  <Text fw={600}>{l("Überfällig", "Overdue")}</Text>
                )}
                {(row.case || row.status === "uncertain") && (
                  <Text c="orange">{l("Klärung offen", "Review pending")}</Text>
                )}
                {row.signed === false && (
                  <Text>
                    {l(
                      "Keine Empfangsunterschrift hinterlegt",
                      "No receipt signature on file",
                    )}
                  </Text>
                )}
                {row.passkey && (
                  <Text>
                    {l(
                      "Empfang mit Passkey bestätigt",
                      "Passkey receipt on file",
                    )}
                  </Text>
                )}
                {row.signed && !row.passkey && (
                  <Text>
                    {l(
                      "Empfangsunterschrift vorhanden",
                      "Receipt signature on file",
                    )}
                  </Text>
                )}
                <Button
                  variant="default"
                  aria-expanded={selected === row.loan}
                  onClick={() => select(selected === row.loan ? "" : row.loan)}
                >
                  {l("Bestand und Aktionen", "Stock and actions")}
                </Button>
                {selected === row.loan && (
                  <>
                    {row.signed != null && !hardware && (
                      <Button
                        variant="light"
                        onClick={() => proof.mutate()}
                        loading={proof.isPending}
                      >
                        {t("tenantHardwareProve")}
                      </Button>
                    )}
                    <EquipmentPanel
                      scope={path + "/" + site}
                      request={request}
                      focus={{
                        item: row.item,
                        loan: row.loan,
                        showProof: row.signed != null && hardware,
                        refresh: async () => {
                          await loans.refetch();
                        },
                      }}
                    />
                  </>
                )}
              </Stack>
            </Paper>
          ))}
        </>
      )}
    </Stack>
  );
}
