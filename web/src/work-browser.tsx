// SPDX-FileCopyrightText: 2026 SecPal Contributors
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
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  assertWithKey,
  IdentityFeedback,
  request as identityRequest,
  write,
} from "./identity-client";

const signInCopy = {
  en: {
    passkey: "Use your existing personal passkey.",
    continue: "Continue to SecPal WORK",
  },
  de: {
    passkey: "Verwende deinen persönlichen Passkey.",
    continue: "Weiter zu SecPal WORK",
  },
};

export function WorkBrowserSignIn() {
  const { t, i18n } = useTranslation();
  const copy = i18n.resolvedLanguage === "de" ? signInCopy.de : signInCopy.en;
  const [returnQuery, duplicate] = new URLSearchParams(location.search).getAll(
    "request",
  );
  const signIn = useMutation({
    mutationFn: async () =>
      write("work-sign-in/verify", {
        request: returnQuery,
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
      {signIn.isSuccess ? (
        <Button component="a" href={`/work/oauth/authorize${returnQuery}`}>
          {copy.continue}
        </Button>
      ) : (
        <Button loading={signIn.isPending} onClick={() => signIn.mutate()}>
          {t("signIn")}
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
  const nfc = mode === "nfc";
  const badgeSupport = useQuery({
    queryKey: ["work-static-nfc-support"],
    queryFn: async () => {
      try {
        return (
          (await identityRequest("tenants/work-endpoints/nfc/available"))
            .status === 204
        );
      } catch {
        return false;
      }
    },
  });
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
          ...(badgeSupport.data
            ? [{ value: "nfc", label: t("workNfcMode") }]
            : []),
          { value: "lost", label: t("workLost") },
        ]}
        onChange={(event) => {
          setMode(event.currentTarget.value);
          setConfirmed(false);
          inspect.reset();
          change.reset();
        }}
      />
      {nfc ? (
        <WorkStaticNfcManagement />
      ) : (
        <>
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
        </>
      )}
    </Stack>
  );
}

type NfcOption = { id: string; name: string };
type NfcEmployee = {
  membershipId: string;
  name: string;
  credentialId?: string | null;
  status?: string | null;
};
type NfcAction =
  "enable" | "disable" | "assign" | "suspend" | "resume" | "revoke";

function WorkStaticNfcManagement() {
  const { t } = useTranslation();
  const [endpoint, setEndpoint] = useState("");
  const [site, setSite] = useState<string>();
  const [employee, setEmployee] = useState("");
  const base = "tenants/work-endpoints/nfc";
  const selected = useQuery({
    queryKey: ["work-nfc-organization"],
    queryFn: async () => {
      const organizations = (await (
        await identityRequest("tenants")
      ).json()) as { membershipId: string; selected: boolean }[];
      return (
        organizations.find((organization) => organization.selected)
          ?.membershipId ?? ""
      );
    },
  });
  const actor = selected.data ?? "";
  const options = useQuery({
    queryKey: [base, actor],
    enabled: !!actor,
    queryFn: async () =>
      (await (await identityRequest(`${base}/${actor}`)).json()) as {
        endpoints: NfcOption[];
        sites: NfcOption[];
      },
  });
  const current = useQuery({
    queryKey: [base, actor, endpoint],
    enabled: !!actor && !!endpoint,
    queryFn: async () =>
      (await (
        await identityRequest(`${base}/${actor}/${endpoint}`)
      ).json()) as {
        enabled: boolean;
        site?: string | null;
        employees: NfcEmployee[];
      },
  });
  const [confirmed, setConfirmed] = useState<typeof current.data>();
  const configuredSite = current.data?.site ?? "";
  const target = site ?? configuredSite;
  const validSite = options.data?.sites.some((choice) => choice.id === target);
  const sameSite = validSite && target === configuredSite;
  const badge = sameSite
    ? current.data?.employees.find(
        (candidate) => candidate.membershipId === employee,
      )
    : undefined;
  const available =
    !!current.data &&
    !current.isFetching &&
    !current.isError &&
    !options.isError &&
    !selected.isError &&
    options.data?.endpoints.some((device) => device.id === endpoint);
  const ready = available && validSite && confirmed === current.data;
  const change = useMutation({
    mutationFn: async (action: NfcAction) => {
      const policyChange = action === "enable" || action === "disable";
      if (
        !ready ||
        (action !== "enable" && !sameSite) ||
        (!policyChange && !badge)
      )
        throw new Error("NFC selection changed");
      const request = {
        endpointId: endpoint,
        actorMembershipId: actor,
        siteId: target,
        action,
        membershipId: policyChange ? null : badge?.membershipId,
        credentialId: policyChange ? null : badge?.credentialId,
      };
      await write(`${base}/verify`, {
        request,
        assertion: await assertWithKey(`${base}/options`, request),
      });
      return action;
    },
    onSuccess: async () => {
      setConfirmed(undefined);
      await current.refetch();
    },
  });
  const choose = (update: (value: string) => void, value: string) => {
    update(value);
    setConfirmed(undefined);
    change.reset();
  };
  const action = (name: NfcAction, label: string, enabled: boolean) => (
    <Button
      variant={name === "revoke" ? "outline" : "light"}
      disabled={!enabled || !ready || change.isPending}
      onClick={() => change.mutate(name)}
    >
      {t(label)}
    </Button>
  );
  return (
    <Stack align="start">
      <Text>{t("workNfcAssurance")}</Text>
      {selected.isSuccess && !actor && (
        <Text>{t("workNfcChooseOrganization")}</Text>
      )}
      <NativeSelect
        label={t("workNfcDevice")}
        value={endpoint}
        disabled={change.isPending}
        onChange={(event) => {
          choose(setEndpoint, event.currentTarget.value);
          setSite(undefined);
          setEmployee("");
        }}
        data={[
          { value: "", label: t("workNfcChooseDevice") },
          ...(options.data?.endpoints ?? []).map((device) => ({
            value: device.id,
            label: `${t("workNfcDevice")} …${device.name}`,
          })),
        ]}
      />
      {endpoint && (
        <Button
          variant="default"
          disabled={change.isPending || current.isFetching}
          onClick={() => {
            change.reset();
            setConfirmed(undefined);
            void current.refetch();
          }}
        >
          {t("workNfcRefresh")}
        </Button>
      )}
      {current.data && (
        <>
          <NativeSelect
            label={t("workNfcSite")}
            value={validSite ? target : ""}
            disabled={change.isPending}
            onChange={(event) => {
              choose(setSite, event.currentTarget.value);
              setEmployee("");
            }}
            data={[
              { value: "", label: t("workNfcChooseSite") },
              ...(options.data?.sites ?? []).map((choice) => ({
                value: choice.id,
                label: choice.name,
              })),
            ]}
          />
          {sameSite && (
            <NativeSelect
              label={t("workNfcEmployee")}
              value={badge?.membershipId ?? ""}
              disabled={change.isPending}
              onChange={(event) =>
                choose(setEmployee, event.currentTarget.value)
              }
              data={[
                { value: "", label: t("workNfcChooseEmployee") },
                ...current.data.employees.map((person) => ({
                  value: person.membershipId,
                  label: person.status
                    ? `${person.name} · ${t(person.status === "suspended" ? "workSuspended" : "workNfcAssigned")}`
                    : person.name,
                })),
              ]}
            />
          )}
          {badge?.credentialId && <Text>{t("workNfcReplace")}</Text>}
          <Checkbox
            label={t("workNfcConfirm")}
            checked={confirmed === current.data}
            disabled={!available || !validSite || change.isPending}
            onChange={(event) =>
              setConfirmed(
                event.currentTarget.checked ? current.data : undefined,
              )
            }
          />
          {action(
            "enable",
            "workNfcEnable",
            !!validSite && (!current.data.enabled || !sameSite),
          )}
          {sameSite &&
            action("disable", "workNfcDisable", current.data.enabled)}
          {sameSite &&
            current.data.enabled &&
            !badge?.credentialId &&
            action("assign", "workNfcPrepare", !!badge)}
          {badge?.credentialId && (
            <>
              {badge.status === "suspended"
                ? action("resume", "workNfcResume", true)
                : action("suspend", "workSuspend", true)}
              {action("revoke", "workRevoke", true)}
            </>
          )}
        </>
      )}
      {change.isSuccess && (
        <Text role="status">
          {t(change.data === "assign" ? "workNfcPresent" : "workNfcSaved")}
        </Text>
      )}
      <IdentityFeedback
        error={change.error ?? current.error ?? options.error ?? selected.error}
      />
    </Stack>
  );
}
