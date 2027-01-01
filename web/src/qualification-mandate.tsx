// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Checkbox, Code, Stack, Text } from "@mantine/core";
import { useState } from "react";
import { useTranslation } from "react-i18next";

export type Mandate = {
  requestId: string;
  fingerprint: string;
  tenantId: string;
  tenantName: string;
  requesterId: string;
  requesterName: string;
  memberId: string;
  memberName: string;
  establishmentId: string;
  establishmentName: string;
  validUntil: string;
  state: "draft" | "pending" | "active";
  approveUntil: string | null;
};

export const uuid = (id: string) =>
  typeof id === "string" &&
  /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id) &&
  id !== "00000000-0000-0000-0000-000000000000";
export const fingerprint = (value: string) =>
  typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const utc = (value: string | null) =>
  typeof value === "string" &&
  /(?:Z|\+00:00)$/.test(value) &&
  Number.isFinite(Date.parse(value));

export function validateMandate(m: Mandate) {
  if (
    !fingerprint(m.fingerprint) ||
    ![
      m.requestId,
      m.tenantId,
      m.requesterId,
      m.memberId,
      m.establishmentId,
    ].every(uuid) ||
    m.requesterId === m.memberId ||
    ![m.tenantName, m.requesterName, m.memberName, m.establishmentName].every(
      (v) => typeof v === "string" && v.trim(),
    ) ||
    !utc(m.validUntil) ||
    !["draft", "pending", "active"].includes(m.state) ||
    (m.state === "pending" ? !utc(m.approveUntil) : m.approveUntil !== null)
  )
    throw new Error();
}

export function useGerman() {
  return useTranslation().i18n.resolvedLanguage === "de";
}

export function MandateError() {
  return (
    <Alert color="red" role="alert">
      {useGerman()
        ? "Keine verlässliche Bestätigung. Aktuellen Stand prüfen, nicht blind wiederholen. Bei Bedarf neu anmelden und erneut prüfen."
        : "No reliable confirmation. Check the current status before trying again. Sign in again if required and review afresh."}
    </Alert>
  );
}

export function MandateReference({
  requestId,
  fingerprint,
}: Pick<Mandate, "requestId" | "fingerprint">) {
  const de = useGerman();
  return (
    <Stack gap={4} style={{ overflowWrap: "anywhere" }}>
      <Text fw={600}>{de ? "Antrags-ID" : "Mandate request ID"}</Text>
      <Code>{requestId}</Code>
      <Text fw={600}>{de ? "Prüfsumme" : "Mandate fingerprint"}</Text>
      <Code>{fingerprint}</Code>
    </Stack>
  );
}

export function MandateDetails({ mandate: m }: { mandate: Mandate }) {
  const de = useGerman();
  return (
    <Stack gap="xs" style={{ overflowWrap: "anywhere" }}>
      <Text fw={700}>
        {de
          ? "Nutzung von Qualifikationsnachweisen verwalten"
          : "Manage use of qualification documents"}
      </Text>
      <Text>
        {de
          ? "Nicht weitergebbar. Die Leserechte für Personal, Beschäftigung und Qualifikationen sind separat erforderlich. Kein Dokumentenzugriff durch Bestätigung. Nach Wiederherstellung ist ein neuer Antrag nötig."
          : "Not delegable. Personnel, employment and qualification read permissions are required separately. Approval grants no document access. Apply again after recovery."}
      </Text>
      {[
        [de ? "Unternehmen" : "Organization", m.tenantName, m.tenantId],
        [de ? "Beantragt von" : "Requested by", m.requesterName, m.requesterId],
        [de ? "Zielmitglied" : "Target member", m.memberName, m.memberId],
        [
          de ? "Personalbereich" : "Personnel unit",
          m.establishmentName,
          m.establishmentId,
        ],
        [de ? "Gültig bis (UTC)" : "Valid until (UTC)", m.validUntil],
        ...(m.approveUntil
          ? [[de ? "Bestätigen bis (UTC)" : "Approve by (UTC)", m.approveUntil]]
          : []),
      ].map(([label, value, id]) => (
        <div key={label}>
          <Text fw={600}>{label}</Text>
          <Text component="bdi">{value}</Text>
          {id && (
            <div>
              <Code>{id}</Code>
            </div>
          )}
        </div>
      ))}
      <MandateReference {...m} />
    </Stack>
  );
}

export function CheckedAction({
  check,
  label,
  busy,
  onConfirm,
}: {
  check: string;
  label: string;
  busy: boolean;
  onConfirm: () => void;
}) {
  const [checked, setChecked] = useState(false);
  return (
    <>
      <Checkbox
        label={check}
        checked={checked}
        disabled={busy}
        onChange={(e) => setChecked(e.currentTarget.checked)}
      />
      <Button disabled={!checked} loading={busy} onClick={onConfirm}>
        {label}
      </Button>
    </>
  );
}
