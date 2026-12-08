// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import "@mantine/core/styles.css";
import { Capacitor, registerPlugin } from "@capacitor/core";
import {
  Alert,
  Button,
  Container,
  Group,
  Loader,
  MantineProvider,
  NativeSelect,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import {
  QueryClient,
  QueryClientProvider,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useState } from "react";
import { createRoot } from "react-dom/client";
import { useTranslation } from "react-i18next";
import type { components } from "./api.schema";
import { i18n, translations } from "./i18n";
import { GuardLogbook } from "./guard-logbook";
import { guardHasAny, guardDenied, type GuardRequest } from "./guard-client";
import { theme } from "./theme";

const messages = {
  en: {
    workTitle: "SecPal WORK",
    workEnroll: "Enroll this device",
    workEnrolling:
      "SecPal will verify this device’s hardware and software before your organization can approve it.",
    workApproval:
      "Ask your organization to approve this endpoint. Provide the reference and fingerprint below.",
    workRefresh: "Refresh approval status",
    workPending: "Awaiting approval",
    workSuspended: "Suspended",
    workRevoked: "Revoked",
    workApproved: "Approved",
    workTenant: "Organization",
    workChooseTenant: "Choose your organization",
    workSites: "Sites",
    workNoSites: "No active sites are available.",
    workMore: "More sites",
    workBack: "Back to sites",
    workDenied:
      "This endpoint or your current site permissions do not allow access.",
    workSignInAgain: "Sign in again to continue.",
    workFailed:
      "SecPal could not complete the request. Check your connection and try again.",
    workAndroidOnly: "Open the Android WORK app to use this screen.",
  },
  de: {
    workTitle: "SecPal WORK",
    workEnroll: "Dieses Gerät registrieren",
    workEnrolling:
      "SecPal prüft Hardware und Software dieses Geräts, bevor dein Unternehmen es freigeben kann.",
    workApproval:
      "Bitte dein Unternehmen, dieses Gerät freizugeben. Gib dazu die Referenz und den Fingerabdruck weiter.",
    workRefresh: "Freigabestatus aktualisieren",
    workPending: "Freigabe ausstehend",
    workSuspended: "Gesperrt",
    workRevoked: "Widerrufen",
    workApproved: "Freigegeben",
    workTenant: "Unternehmen",
    workChooseTenant: "Unternehmen auswählen",
    workSites: "Objekte",
    workNoSites: "Es sind keine aktiven Objekte verfügbar.",
    workMore: "Weitere Objekte",
    workBack: "Zurück zu den Objekten",
    workDenied:
      "Das Gerät oder deine aktuellen Objektberechtigungen erlauben keinen Zugriff.",
    workSignInAgain: "Melde dich erneut an, um fortzufahren.",
    workFailed:
      "SecPal konnte die Anfrage nicht abschließen. Prüfe deine Verbindung und versuche es erneut.",
    workAndroidOnly: "Öffne diese Ansicht in der Android-WORK-App.",
  },
};

type Tenant = {
  membershipId: string;
  legalName: string;
  approval: "pending" | "approved" | "suspended" | "revoked";
};
type Endpoint = { id: string; fingerprint: string };
type LocalEndpoint = Partial<Endpoint> & {
  signedIn?: boolean;
  sessionId?: string;
};
const native = registerPlugin<{
  localStatus(): Promise<LocalEndpoint>;
  enroll(): Promise<Endpoint>;
  signIn(): Promise<void>;
  signOut(): Promise<void>;
  status(): Promise<Endpoint & { tenants: Tenant[] }>;
  selectTenant(input: { membershipId: string }): Promise<void>;
  sites(input: {
    membershipId: string;
    offset: number;
  }): Promise<components["schemas"]["SiteDirectory"]>;
  guard<T>(input: {
    membershipId: string;
    siteId: string;
    operation: string;
    body?: unknown;
  }): Promise<T>;
  exportGuardEvidence(input: {
    membershipId: string;
    siteId: string;
    entryId: string;
    version: string;
  }): Promise<void>;
  site(input: {
    membershipId: string;
    siteId: string;
  }): Promise<components["schemas"]["SiteDetails"]>;
}>("WorkEndpoint");

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } },
});

function MobileWork() {
  const { t } = useTranslation();
  const query = useQueryClient();
  const [membershipId, setMembership] = useState("");
  const [offset, setOffset] = useState(0);
  const [siteId, setSite] = useState("");
  const local = useQuery({
    queryKey: ["endpoint"],
    queryFn: native.localStatus,
    refetchInterval: 5000,
  });
  const status = useQuery({
    queryKey: ["status", local.data?.sessionId],
    queryFn: native.status,
    refetchInterval: 15000,
    enabled: local.data?.signedIn === true,
  });
  const approved =
    status.data?.tenants.filter((tenant) => tenant.approval === "approved") ??
    [];
  const selected = approved.some(
    (tenant) => tenant.membershipId === membershipId,
  );
  const sites = useQuery({
    queryKey: ["sites", local.data?.sessionId, membershipId, offset],
    queryFn: () => native.sites({ membershipId, offset }),
    enabled: selected,
  });
  const site = useQuery({
    queryKey: ["site", local.data?.sessionId, membershipId, siteId],
    queryFn: () => native.site({ membershipId, siteId }),
    refetchInterval: 15000,
    enabled: selected && !!siteId,
  });
  const guardRequest: GuardRequest = (operation, body) =>
    native.guard({ membershipId, siteId, operation, body });
  const clearSites = () => {
    setMembership("");
    setSite("");
    setOffset(0);
    query.removeQueries({ queryKey: ["sites"] });
    query.removeQueries({ queryKey: ["site"] });
    query.removeQueries({ queryKey: ["guard"] });
  };
  const action = useMutation({
    mutationFn: async (run: () => Promise<unknown>) => run(),
    onSettled: async () => {
      await query.invalidateQueries({ queryKey: ["endpoint"] });
    },
  });
  const error =
    action.error ?? status.error ?? sites.error ?? site.error ?? local.error;
  const code = error && "code" in error ? error.code : null;
  const serverAvailable = !status.isError && !sites.isError && !site.isError;

  if (!Capacitor.isNativePlatform())
    return <Alert>{t("workAndroidOnly")}</Alert>;

  return (
    <Stack>
      <Title order={1}>{t("workTitle")}</Title>
      {local.isPending && <Loader aria-label={t("loading")} />}
      {local.data && !local.data.id && (
        <>
          <Text>{t("workEnrolling")}</Text>
          <Button
            loading={action.isPending}
            onClick={() => action.mutate(native.enroll)}
          >
            {t("workEnroll")}
          </Button>
        </>
      )}
      {local.data?.id && (
        <>
          {!selected && (
            <>
              <Text>{t("workApproval")}</Text>
              <Text size="sm" style={{ overflowWrap: "anywhere" }}>
                {local.data.id}
                <br />
                {local.data.fingerprint}
              </Text>
            </>
          )}
          {local.data.signedIn ? (
            <Group>
              <Button
                variant="default"
                onClick={() => {
                  clearSites();
                  void status.refetch();
                }}
              >
                {t("workRefresh")}
              </Button>
              <Button
                variant="default"
                onClick={() => {
                  clearSites();
                  query.removeQueries({ queryKey: ["status"] });
                  action.mutate(native.signOut);
                }}
              >
                {t("signOut")}
              </Button>
            </Group>
          ) : (
            <Button
              loading={action.isPending}
              onClick={() => action.mutate(native.signIn)}
            >
              {t("signIn")}
            </Button>
          )}
        </>
      )}
      {error && (
        <Alert color="red" role="alert">
          {t(
            code === "403"
              ? "workDenied"
              : code === "401"
                ? "workSignInAgain"
                : "workFailed",
          )}
        </Alert>
      )}
      {local.data?.signedIn && status.data && serverAvailable && (
        <>
          {!!approved.length && (
            <NativeSelect
              label={t("workTenant")}
              value={membershipId}
              data={[
                { value: "", label: t("workChooseTenant") },
                ...approved.map((tenant) => ({
                  value: tenant.membershipId,
                  label: tenant.legalName,
                })),
              ]}
              onChange={(event) => {
                const next = event.currentTarget.value;
                clearSites();
                if (next)
                  action.mutate(async () => {
                    await native.selectTenant({ membershipId: next });
                    setMembership(next);
                  });
              }}
              disabled={action.isPending}
            />
          )}
          {status.data.tenants
            .filter((tenant) => tenant.approval !== "approved")
            .map((tenant) => (
              <Text key={tenant.membershipId}>
                {tenant.legalName} ·{" "}
                {t(
                  tenant.approval === "pending"
                    ? "workPending"
                    : tenant.approval === "suspended"
                      ? "workSuspended"
                      : "workRevoked",
                )}
              </Text>
            ))}
        </>
      )}
      {serverAvailable && selected && !siteId && sites.data && (
        <>
          <Title order={2}>{t("workSites")}</Title>
          {!sites.data.sites.length && <Text>{t("workNoSites")}</Text>}
          {sites.data.sites.map((item) => (
            <Button
              variant="light"
              key={item.id}
              onClick={() => setSite(item.id)}
            >
              {item.name} · {item.city}
            </Button>
          ))}
          {sites.data.hasMore && (
            <Button variant="default" onClick={() => setOffset(offset + 50)}>
              {t("workMore")}
            </Button>
          )}
        </>
      )}
      {selected && siteId && (
        <>
          <Button variant="default" onClick={() => setSite("")}>
            {t("workBack")}
          </Button>
          {serverAvailable && site.data && (
            <>
              <Title order={2}>{site.data.site.name}</Title>
              <Text>{site.data.summary.customerName}</Text>
              <Text>
                {site.data.site.address.street}
                <br />
                {site.data.site.address.postalCode}{" "}
                {site.data.site.address.city}
              </Text>
              {site.data.site.location && (
                <Text>{site.data.site.location}</Text>
              )}
            </>
          )}
          {local.data?.signedIn &&
            site.data &&
            guardHasAny(site.data.permissions) &&
            !guardDenied(status.error) &&
            !guardDenied(site.error) && (
              <GuardLogbook
                key={`${local.data.sessionId}/${membershipId}/${siteId}`}
                scope={`${local.data.sessionId}/${membershipId}/${siteId}`}
                authorityAvailable={serverAvailable}
                request={guardRequest}
                exportProof={(entryId, version) =>
                  native.exportGuardEvidence({
                    membershipId,
                    siteId,
                    entryId,
                    version,
                  })
                }
              />
            )}
        </>
      )}
    </Stack>
  );
}

void translations.then(() => {
  for (const language of ["de", "en"] as const)
    i18n.addResourceBundle(
      language,
      "translation",
      messages[language],
      true,
      true,
    );
  const root = document.getElementById("root");
  if (!root) return;
  createRoot(root).render(
    <MantineProvider theme={theme} defaultColorScheme="auto">
      <QueryClientProvider client={queryClient}>
        <Container size="xs" py="xl">
          <MobileWork />
        </Container>
      </QueryClientProvider>
    </MantineProvider>,
  );
});
