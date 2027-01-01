// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  Code,
  NativeSelect,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { assertWithKey, IdentityFeedback, write } from "./identity-client";

const signInCopy = {
  en: {
    passkey: "Use your existing personal passkey.",
    continue: "Continue to SecPal WORK",
    personnel:
      "Request documents, manage their use or administer mandates (personal hardware security key required)",
    hint: "Check the WORK device reference. Personal verification lasts five minutes. After it expires, sign in again.",
    confirm: "Verify with security key",
    restart: "Start sign-in again",
  },
  de: {
    passkey: "Verwende deinen persönlichen Passkey.",
    continue: "Weiter zu SecPal WORK",
    personnel:
      "Qualifikationsnachweise anfordern, Nutzung oder Mandate verwalten (persönlicher Hardware-Sicherheitsschlüssel erforderlich)",
    hint: "Prüfe die Referenz des WORK-Geräts. Die persönliche Bestätigung gilt fünf Minuten. Melde dich danach erneut an.",
    confirm: "Mit Sicherheitsschlüssel bestätigen",
    restart: "Anmeldung neu starten",
  },
};

export function WorkBrowserSignIn() {
  const { t, i18n } = useTranslation();
  const copy = i18n.resolvedLanguage === "de" ? signInCopy.de : signInCopy.en;
  const [returnQuery, duplicate] = new URLSearchParams(location.search).getAll(
    "request",
  );
  const [personnel, setPersonnel] = useState(false);
  const proof = useMutation({
    mutationFn: async () =>
      write("work-sign-in/hardware/verify", {
        request: returnQuery,
        assertion: await assertWithKey("work-sign-in/hardware/options", {
          request: returnQuery,
        }),
      }),
  });
  const signIn = useMutation({
    mutationFn: async () =>
      write("work-sign-in/verify", {
        request: returnQuery,
        personnel,
        assertion: await assertWithKey("work-sign-in/options", {
          request: returnQuery,
        }),
      }),
  });
  if (
    duplicate !== undefined ||
    !returnQuery?.startsWith("?") ||
    returnQuery.length > 2048 ||
    /[#\r\n]/.test(returnQuery)
  )
    return <Alert>{t("notFound")}</Alert>;

  return (
    <Stack align="start">
      <Title order={1}>{t("workSignInTitle")}</Title>
      <Text>{copy.passkey}</Text>
      {!signIn.isSuccess ? (
        <>
          <Checkbox
            label={copy.personnel}
            checked={personnel}
            disabled={signIn.isPending}
            onChange={(event) => setPersonnel(event.currentTarget.checked)}
          />
          <Button loading={signIn.isPending} onClick={() => signIn.mutate()}>
            {t("signIn")}
          </Button>
        </>
      ) : personnel && !proof.isSuccess ? (
        <>
          <Text>{copy.hint}</Text>
          <Code style={{ overflowWrap: "anywhere" }}>
            {new URLSearchParams(returnQuery).get("endpoint")}
          </Code>
          <IdentityFeedback error={proof.error} />
          {proof.isError ? (
            <Button
              onClick={() => {
                proof.reset();
                signIn.reset();
              }}
            >
              {copy.restart}
            </Button>
          ) : (
            <Button loading={proof.isPending} onClick={() => proof.mutate()}>
              {copy.confirm}
            </Button>
          )}
        </>
      ) : (
        <Button component="a" href={`/work/oauth/authorize${returnQuery}`}>
          {copy.continue}
        </Button>
      )}
      <IdentityFeedback error={signIn.error} />
    </Stack>
  );
}

const emptyId = "00000000-0000-0000-0000-000000000000";
const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export function WorkBrowserApproval() {
  const { t } = useTranslation();
  const [mode, setMode] = useState("first");
  const bootstrap = mode === "first";
  const lost = mode === "lost";
  const installation = bootstrap || lost;
  const offline = mode === "offline";
  const [endpointId, setEndpoint] = useState("");
  const [membershipId, setMembership] = useState("");
  const [actorMembershipId, setActor] = useState("");
  const [action, setAction] = useState("approved");
  const [confirmed, setConfirmed] = useState(false);
  const [fingerprint, setFingerprint] = useState("");
  const [siteId, setSiteId] = useState("");
  const [hours, setHours] = useState("");
  const base = offline
    ? "tenants/work-endpoints/offline"
    : installation
      ? "tenant-establishment/work-endpoints"
      : "tenants/work-endpoints";
  const exact = {
    id: endpointId.trim(),
    fingerprint: fingerprint.trim().toLowerCase(),
  };
  const approval = {
    endpointId: exact.id,
    membershipId: lost ? emptyId : membershipId.trim(),
    fingerprint: exact.fingerprint,
    actorMembershipId: installation ? emptyId : actorMembershipId.trim(),
    action: installation ? (lost ? "revoke-installation" : "approved") : action,
  };
  const request = offline
    ? {
        endpointId: exact.id,
        fingerprint: exact.fingerprint,
        actorMembershipId: actorMembershipId.trim(),
        siteId: siteId.trim(),
        seconds: Number(hours) * 3600,
      }
    : approval;
  const inspect = useMutation({
    mutationFn: async () => (await write(`${base}/evidence`, exact)).json(),
  });
  const change = useMutation({
    mutationFn: async () =>
      write(`${base}/verify`, {
        request,
        assertion: await assertWithKey(`${base}/options`, request),
      }),
  });
  const validEndpoint =
    uuid.test(exact.id) && /^[0-9a-f]{64}$/.test(exact.fingerprint);
  const fields = [
    { label: "workEnrollmentId", value: endpointId, set: setEndpoint },
    { label: "workFingerprint", value: fingerprint, set: setFingerprint },
    ...(lost || offline
      ? []
      : [{ label: "workMember", value: membershipId, set: setMembership }]),
    ...(installation
      ? []
      : [{ label: "workActor", value: actorMembershipId, set: setActor }]),
    ...(offline
      ? [
          { label: "workOfflineSite", value: siteId, set: setSiteId },
          { label: "workOfflineHours", value: hours, set: setHours },
        ]
      : []),
  ];

  return (
    <Stack>
      <Title order={1}>{t("workApprovalTitle")}</Title>
      <NativeSelect
        label={t("workMode")}
        value={mode}
        data={[
          { value: "first", label: t("workFirst") },
          { value: "routine", label: t("workRoutine") },
          { value: "offline", label: t("workOfflineApproval") },
          { value: "lost", label: t("workLost") },
        ]}
        onChange={(event) => {
          setMode(event.currentTarget.value);
          setConfirmed(false);
          inspect.reset();
          change.reset();
        }}
      />
      {fields.map((field) => (
        <TextInput
          key={field.label}
          label={t(field.label)}
          value={field.value}
          autoComplete="off"
          onChange={(event) => {
            field.set(event.currentTarget.value);
            setConfirmed(false);
            inspect.reset();
            change.reset();
          }}
        />
      ))}
      {!installation && !offline && (
        <NativeSelect
          label={t("workAction")}
          value={action}
          data={[
            { value: "approved", label: t("workApprove") },
            { value: "suspended", label: t("workSuspend") },
            { value: "revoked", label: t("workRevoke") },
          ]}
          onChange={(event) => {
            setAction(event.currentTarget.value);
            setConfirmed(false);
            change.reset();
          }}
        />
      )}
      {bootstrap && (
        <Button
          variant="light"
          loading={inspect.isPending}
          disabled={!validEndpoint}
          onClick={() => inspect.mutate()}
        >
          {t("workInspect")}
        </Button>
      )}
      {inspect.isSuccess && (
        <Code block>{JSON.stringify(inspect.data, null, 2)}</Code>
      )}
      <Checkbox
        label={t(
          offline
            ? "workConfirmOffline"
            : lost
              ? "workConfirmLost"
              : "workConfirm",
        )}
        checked={confirmed}
        onChange={(event) => setConfirmed(event.currentTarget.checked)}
      />
      <Button
        loading={change.isPending}
        disabled={
          !validEndpoint ||
          (offline
            ? !uuid.test(siteId.trim()) ||
              !/^(?:0|[1-9]|1\d|2[0-4])$/.test(hours)
            : !uuid.test(approval.membershipId)) ||
          !uuid.test(approval.actorMembershipId) ||
          !confirmed ||
          (bootstrap && !inspect.isSuccess)
        }
        onClick={() => change.mutate()}
      >
        {t("workSave")}
      </Button>
      {change.isSuccess && <Text role="status">{t("workSaved")}</Text>}
      <IdentityFeedback error={change.error ?? inspect.error} />
    </Stack>
  );
}
