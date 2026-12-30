// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import "@mantine/core/styles.css";
import {
  Capacitor,
  registerPlugin,
  type PluginListenerHandle,
} from "@capacitor/core";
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
import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import { i18n, translations } from "./i18n";
import { DutyEntry, type DutyDraft } from "./duty";
import { GuardLogbook } from "./guard-logbook";
import { GuardAttachmentDevice } from "./guard-attachments";
import { EquipmentPanel } from "./equipment";
import {
  guardCan,
  guardHasAny,
  guardDenied,
  offlineSignInIssue,
  type GuardRequest,
} from "./guard-client";
import { theme } from "./theme";
import {
  OfflineLogbook,
  offlineMessages,
  type OfflineRecord,
  type OfflineSnapshot,
  type OfflineStatus,
} from "./work-offline-logbook";

const messages = {
  en: {
    ...offlineMessages.en,
    workTitle: "SecPal WORK",
    workOfflineBadge: "Sign in offline with NFC badge",
    workBadge: "Sign in with NFC badge",
    workCheckBadge: "Check badge assignment",
    workNoAssignment: "No pending assignment.",
    workAssignmentChanged: "Assignment changed. Check again before scanning.",
    workAssignBadge: "Scan badge for assignment",
    workEnroll: "Enroll this device",
    workReplace: "Replace device registration",
    workResume: "Resume device registration",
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
    workNoNetwork: "No network available.",
    workNetworkAvailable: "Network available.",
    workEnrollmentOffline: "A network is required to register this device.",
    offlineSignInIncomplete: "Personal offline sign-in was not completed.",
    offlineSignInUnavailable:
      "Personal offline sign-in is currently unavailable.",
    workFailed:
      "SecPal could not complete the request. Check your connection and try again.",
    workAndroidOnly: "Open the Android WORK app to use this screen.",
  },
  de: {
    ...offlineMessages.de,
    workTitle: "SecPal WORK",
    workOfflineBadge: "Offline mit NFC-Ausweis anmelden",
    workBadge: "Mit NFC-Ausweis anmelden",
    workCheckBadge: "Ausweiszuordnung prüfen",
    workNoAssignment: "Keine offene Zuordnung.",
    workAssignmentChanged:
      "Zuordnung geändert. Prüfe sie vor dem Vorhalten erneut.",
    workAssignBadge: "Ausweis zur Zuordnung vorhalten",
    workEnroll: "Dieses Gerät registrieren",
    workReplace: "Gerät neu registrieren",
    workResume: "Geräteregistrierung fortsetzen",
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
    workNoNetwork: "Kein Netz verfügbar.",
    workNetworkAvailable: "Netz verfügbar.",
    workEnrollmentOffline: "Für die Registrierung ist ein Netz erforderlich.",
    offlineSignInIncomplete:
      "Die persönliche Offline-Anmeldung wurde nicht abgeschlossen.",
    offlineSignInUnavailable:
      "Die persönliche Offline-Anmeldung ist derzeit nicht verfügbar.",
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
  enrollmentPending?: boolean;
  signedIn?: boolean;
  sessionId?: string;
  noDefaultNetwork?: boolean;
  offline?: OfflineStatus;
  nfc?: { enabled?: boolean; enrollment?: string | null };
};
type Session = { sessionId: string };
type GuardSite = { siteId: string; viewId: string };
type GuardScope = Session & GuardSite & { membershipId: string };
const native = registerPlugin<{
  readEquipmentTag(
    input: Session & { siteId: string; request: string; enrollment?: string },
  ): Promise<{ digest: string }>;
  cancelEquipmentTag(input: { request: string }): Promise<void>;
  localStatus(): Promise<LocalEndpoint>;
  enroll(): Promise<Endpoint>;
  replaceEndpoint(input: { endpoint: string }): Promise<Endpoint | void>;
  signIn(): Promise<void>;
  signInNfc(): Promise<void>;
  refreshNfc(): Promise<{ enrollment?: string | null }>;
  enrollNfc(input: { enrollment: string }): Promise<void>;
  signOut(input: Session): Promise<void>;
  prepareOffline(): Promise<OfflineStatus>;
  signInOffline(
    input?: (GuardScope & { dutyDraft: DutyDraft }) | { method: "static-nfc" },
  ): Promise<OfflineStatus>;
  signOutOffline(input: Session): Promise<void>;
  offlineLogbook(input: Session): Promise<OfflineSnapshot>;
  importOfflineGuardOriginal(
    input: Session,
  ): Promise<{ type?: string; bytes?: string } | undefined>;
  recordOfflineGuardEntry(
    input: Session & { record: OfflineRecord },
  ): Promise<void>;
  addListener(
    event: "receiptStopped",
    listener: (event: { attempt: string }) => void,
  ): Promise<PluginListenerHandle>;
  addListener(
    event: "offlineChanged",
    listener: () => void,
  ): Promise<PluginListenerHandle>;
  status(input: Session): Promise<Endpoint & { tenants: Tenant[] }>;
  selectTenant(input: Session & { membershipId: string }): Promise<void>;
  openGuardView(input: GuardScope): Promise<void>;
  closeGuardView(input: Session & { viewId: string }): Promise<void>;
  sites(
    input: Session & {
      membershipId: string;
      offset: number;
    },
  ): Promise<ApiModels.SiteDirectory>;
  guard<T>(
    input: GuardScope & {
      operation: string;
      body?: unknown;
    },
  ): Promise<T>;
  exportGuardEvidence(
    input: GuardScope & {
      entryId: string;
      version: string;
    },
  ): Promise<void>;
  exportGuardAttachment(
    input: GuardScope &
      ApiModels.GuardAttachmentTarget & {
        type: string;
      },
  ): Promise<void>;
  site(
    input: Session & {
      membershipId: string;
      siteId: string;
    },
  ): Promise<ApiModels.SiteDetails>;
}>("WorkEndpoint");

function onReceiptStop(listener: (attempt: string) => void) {
  const handle = native.addListener("receiptStopped", ({ attempt }) =>
    listener(attempt),
  );
  return () => {
    void handle.then((h) => h.remove()).catch(() => undefined);
  };
}

function stockNfc(scope: Session | GuardScope) {
  return {
    read: (request: string, siteId: string, enrollment?: string) =>
      native.readEquipmentTag({ ...scope, siteId, request, enrollment }),
    cancel: (request: string) => native.cancelEquipmentTag({ request }),
  };
}

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } },
});

function MobileWork() {
  const { t } = useTranslation();
  const query = useQueryClient();
  const [retired, setRetired] = useState<string>();
  const [retiredOffline, setRetiredOffline] = useState<string>();
  const [checked, setChecked] = useState<string | null>();
  const local = useQuery({
    queryKey: ["endpoint"],
    networkMode: "always",
    queryFn: async ({ signal }) => {
      const current = await native.localStatus();
      signal.throwIfAborted();
      return current;
    },
    refetchInterval: 5000,
  });
  const refresh = () => query.invalidateQueries({ queryKey: ["endpoint"] });
  const retire = (sessionId: string) => {
    if (
      query.getQueryData<LocalEndpoint>(["endpoint"])?.sessionId === sessionId
    ) {
      setRetired(sessionId);
      void refresh();
    }
  };
  const action = useMutation({
    networkMode: "always",
    mutationFn: async (run: () => Promise<unknown>) => run(),
    onSettled: refresh,
  });
  const enrolled = local.data?.id;
  const pending = local.data?.nfc?.enrollment ?? null;
  useEffect(() => {
    if (!enrolled || !Capacitor.isNativePlatform()) return;
    let active = true;
    let refreshing = false;
    const update = () => {
      if (active) void query.invalidateQueries({ queryKey: ["endpoint"] });
    };
    const prepare = () => {
      if (!navigator.onLine || refreshing || document.hidden) return;
      refreshing = true;
      void native
        .prepareOffline()
        .catch(() => undefined)
        .finally(() => {
          refreshing = false;
          update();
        });
    };
    const onVisible = () => {
      if (document.hidden) return;
      update();
      // A signed-out transfer may have changed a notice while the app
      // was away. Only normal foreground preparation renews a grant.
      if (!query.getQueryData<LocalEndpoint>(["endpoint"])?.offline?.sessionId)
        prepare();
    };
    const listener = native.addListener("offlineChanged", () => {
      void query.cancelQueries({ queryKey: ["endpoint"] });
      query.setQueryData<LocalEndpoint>(["endpoint"], (current) =>
        current ? { ...current, offline: undefined } : current,
      );
      update();
    });
    const onOnline = () => {
      update();
      prepare();
    };
    window.addEventListener("offline", update);
    window.addEventListener("online", onOnline);
    document.addEventListener("visibilitychange", onVisible);
    const timer = window.setInterval(prepare, 60_000);
    prepare();
    return () => {
      active = false;
      window.removeEventListener("offline", update);
      window.removeEventListener("online", onOnline);
      document.removeEventListener("visibilitychange", onVisible);
      window.clearInterval(timer);
      void listener.then((handle) => handle.remove()).catch(() => undefined);
    };
  }, [enrolled, query]);

  if (!Capacitor.isNativePlatform())
    return <Alert>{t("workAndroidOnly")}</Alert>;

  const sessionId = local.data?.signedIn ? local.data.sessionId : undefined;
  const session = sessionId && sessionId !== retired ? sessionId : undefined;
  const snapshotLimit =
    local.data?.offline?.reason === "offline_snapshot_limit";
  const activeOffline = !snapshotLimit && local.data?.offline?.sessionId;
  const offlineSession =
    activeOffline && activeOffline !== retiredOffline
      ? activeOffline
      : undefined;
  const disconnected = local.data?.noDefaultNetwork ?? !navigator.onLine;
  // A last-moment network loss cancels the native launch. The settlement
  // refresh supplies the current choices, even if the network has returned.
  const cancelledLaunch =
    action.error &&
    "code" in action.error &&
    action.error.code === "work_no_network";
  const error = cancelledLaunch ? local.error : (action.error ?? local.error);
  const signInIssue = offlineSignInIssue(action.error);
  return (
    <Stack>
      <Title order={1}>{t("workTitle")}</Title>
      {local.isPending && <Loader aria-label={t("loading")} />}
      {error && (
        <Alert color="red" role="alert">
          {t(signInIssue ?? "workFailed")}
        </Alert>
      )}
      {snapshotLimit && (
        <Alert color="orange" role="alert">
          {t("offlineSnapshotLimit")}
        </Alert>
      )}
      {local.data &&
        !local.data.id &&
        (disconnected ? (
          <Text>{t("workEnrollmentOffline")}</Text>
        ) : (
          <>
            <Text>{t("workEnrolling")}</Text>
            <Button
              loading={action.isPending}
              onClick={() => action.mutate(native.enroll)}
            >
              {t(local.data.enrollmentPending ? "workResume" : "workEnroll")}
            </Button>
          </>
        ))}
      {local.data?.id &&
        (session ? (
          <MobileSession
            key={session}
            endpoint={local.data}
            sessionId={session}
            onExpired={() => retire(session)}
            onLogout={() => {
              setRetired(session);
              action.mutate(() => native.signOut({ sessionId: session }));
            }}
          />
        ) : offlineSession ? (
          <OfflineLogbook
            key={offlineSession}
            nfc={stockNfc({ sessionId: offlineSession })}
            sessionId={offlineSession}
            read={() => native.offlineLogbook({ sessionId: offlineSession })}
            importOriginal={async () => {
              const original = await native.importOfflineGuardOriginal({
                sessionId: offlineSession,
              });
              if (!original?.bytes) return;
              if (
                !original.type ||
                !["image/jpeg", "application/pdf"].includes(original.type)
              )
                throw new Error("Unsupported original");
              const bytes = Uint8Array.from(atob(original.bytes), (byte) =>
                byte.charCodeAt(0),
              );
              const file = new Blob([bytes], { type: original.type });
              bytes.fill(0);
              return file;
            }}
            record={(record) =>
              native.recordOfflineGuardEntry({
                sessionId: offlineSession,
                record,
              })
            }
            signOut={() => {
              setRetiredOffline(offlineSession);
              query.removeQueries({
                queryKey: ["offline-logbook", offlineSession],
              });
              action.mutate(() =>
                native.signOutOffline({ sessionId: offlineSession }),
              );
            }}
          />
        ) : (
          <>
            <Text>
              {t(disconnected ? "workNoNetwork" : "workNetworkAvailable")}
            </Text>
            {retired && !signInIssue && !disconnected && (
              <Text>{t("workSignInAgain")}</Text>
            )}
            {!disconnected && (
              <Button
                disabled={action.isPending}
                onClick={() => action.mutate(native.signIn)}
              >
                {t("signIn")}
              </Button>
            )}
            {!disconnected && local.data.nfc?.enabled && (
              <Button
                disabled={action.isPending}
                onClick={() => action.mutate(native.signInNfc)}
              >
                {t("workBadge")}
              </Button>
            )}
            {!snapshotLimit &&
              (local.data.offline?.ready ? (
                <Button
                  variant={disconnected ? "filled" : "light"}
                  disabled={action.isPending}
                  onClick={() => action.mutate(() => native.signInOffline())}
                >
                  {t("offlineSignIn")}
                </Button>
              ) : (
                !signInIssue &&
                !local.data.offline?.nfcReady &&
                disconnected && <Text>{t("offlineNoAuthority")}</Text>
              ))}
            {!disconnected && (
              <>
                <Button
                  variant="default"
                  disabled={action.isPending}
                  onClick={() => {
                    setChecked(undefined);
                    action.mutate(async () => {
                      const status = await native.refreshNfc();
                      setChecked(status.enrollment ?? null);
                    });
                  }}
                >
                  {t("workCheckBadge")}
                </Button>
                {!action.isPending &&
                  checked !== undefined &&
                  (checked && checked === pending ? (
                    <Button
                      variant="default"
                      onClick={() => {
                        setChecked(undefined);
                        action.mutate(() =>
                          native.enrollNfc({ enrollment: checked }),
                        );
                      }}
                    >
                      {t("workAssignBadge")}
                    </Button>
                  ) : (
                    <Text role="status">
                      {t(
                        checked === pending
                          ? "workNoAssignment"
                          : "workAssignmentChanged",
                      )}
                    </Text>
                  ))}
              </>
            )}
            {!disconnected && (
              <Button
                variant="subtle"
                disabled={action.isPending}
                onClick={() => {
                  if (enrolled)
                    action.mutate(() =>
                      native.replaceEndpoint({ endpoint: enrolled }),
                    );
                }}
              >
                {t(local.data.enrollmentPending ? "workResume" : "workReplace")}
              </Button>
            )}
            {!snapshotLimit && local.data.offline?.nfcReady && (
              <Button
                variant="light"
                disabled={action.isPending}
                onClick={() =>
                  action.mutate(() =>
                    native.signInOffline({ method: "static-nfc" }),
                  )
                }
              >
                {t("workOfflineBadge")}
              </Button>
            )}
          </>
        ))}
    </Stack>
  );
}

function MobileSession({
  endpoint,
  sessionId,
  onExpired,
  onLogout,
}: {
  endpoint: LocalEndpoint;
  sessionId: string;
  onExpired: () => void;
  onLogout: () => void;
}) {
  const { t } = useTranslation();
  const query = useQueryClient();
  const [membershipId, setMembership] = useState("");
  const [offset, setOffset] = useState(0);
  const [guardSite, setGuardSite] = useState<GuardSite | null>(null);
  const activeSite = useRef<GuardSite | null>(null);
  const siteId = guardSite?.siteId ?? "";
  const viewId = guardSite?.viewId ?? "";
  function closeSite() {
    const prior = activeSite.current;
    activeSite.current = null;
    if (prior)
      void native
        .closeGuardView({ sessionId, viewId: prior.viewId })
        .catch(() => undefined);
    setGuardSite(null);
  }
  async function openSite(siteId: string) {
    closeSite();
    const view = { siteId, viewId: crypto.randomUUID() };
    activeSite.current = view;
    try {
      await run(() =>
        native.openGuardView({ sessionId, membershipId, ...view }),
      );
      if (activeSite.current === view) setGuardSite(view);
    } catch (error) {
      if (activeSite.current === view) {
        closeSite();
        setSiteError(error as Error);
      }
    }
  }
  const [siteError, setSiteError] = useState<Error | null>(null);
  useEffect(
    () => () => {
      const prior = activeSite.current;
      activeSite.current = null;
      if (prior)
        void native
          .closeGuardView({ sessionId, viewId: prior.viewId })
          .catch(() => undefined);
    },
    [sessionId],
  );
  async function run<T>(operation: () => Promise<T>) {
    try {
      return await operation();
    } catch (error) {
      if (
        error &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "401"
      )
        onExpired();
      throw error;
    }
  }
  const status = useQuery({
    queryKey: ["status", sessionId],
    queryFn: () => run(() => native.status({ sessionId })),
    refetchInterval: 15000,
  });
  const approved =
    status.data?.tenants.filter((tenant) => tenant.approval === "approved") ??
    [];
  const selected = approved.some(
    (tenant) => tenant.membershipId === membershipId,
  );
  useEffect(() => {
    if (status.isSuccess && !selected) {
      setMembership("");
      closeSite();
      setOffset(0);
    }
  }, [status.isSuccess, selected]);
  const sites = useQuery({
    queryKey: ["sites", sessionId, membershipId, offset],
    queryFn: () => run(() => native.sites({ sessionId, membershipId, offset })),
    enabled: selected && status.isSuccess,
  });
  const site = useQuery({
    queryKey: ["site", sessionId, membershipId, siteId],
    queryFn: () => run(() => native.site({ sessionId, membershipId, siteId })),
    refetchInterval: 15000,
    enabled: selected && status.isSuccess && !!siteId,
  });
  const guardRequest: GuardRequest = (operation, body) =>
    run(() =>
      native.guard({
        sessionId,
        membershipId,
        siteId,
        viewId,
        operation,
        body,
      }),
    );
  const clearSites = () => {
    setMembership("");
    closeSite();
    setSiteError(null);
    setOffset(0);
    query.removeQueries({ queryKey: ["sites", sessionId] });
    query.removeQueries({ queryKey: ["site", sessionId] });
    query.removeQueries({
      queryKey: ["guard", `${sessionId}/${membershipId}/${siteId}`],
    });
  };
  const selection = useMutation({
    mutationFn: (next: string) =>
      run(() => native.selectTenant({ sessionId, membershipId: next })),
  });
  const error =
    selection.error ?? status.error ?? sites.error ?? site.error ?? siteError;
  const code = error && "code" in error ? error.code : null;
  const serverAvailable = !status.isError && !sites.isError && !site.isError;
  const revoked = guardDenied(status.error) || guardDenied(site.error);
  useEffect(() => {
    if (revoked) closeSite();
  }, [revoked]);

  return (
    <>
      {!selected && (
        <>
          <Text>{t("workApproval")}</Text>
          <Text size="sm" style={{ overflowWrap: "anywhere" }}>
            {endpoint.id}
            <br />
            {endpoint.fingerprint}
          </Text>
        </>
      )}
      <Group>
        <Button
          variant="default"
          disabled={selection.isPending}
          onClick={() => {
            void status.refetch();
          }}
        >
          {t("workRefresh")}
        </Button>
        <Button
          variant="default"
          onClick={() => {
            closeSite();
            onLogout();
          }}
        >
          {t("signOut")}
        </Button>
      </Group>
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
      {status.isSuccess && (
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
                  selection.mutate(next, {
                    onSuccess: () => setMembership(next),
                  });
              }}
              disabled={selection.isPending}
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
              onClick={() => {
                setSiteError(null);
                void openSite(item.id);
              }}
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
          <Button variant="default" onClick={closeSite}>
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
          {site.data &&
            Boolean(Number(site.data.dutyPermissions) & 1) &&
            !guardDenied(site.error) &&
            !guardDenied(status.error) && (
              <DutyEntry
                key={`duty/${viewId}`}
                stockDevice={{
                  nfc: stockNfc({ sessionId, membershipId, siteId, viewId }),
                  onReceiptStop,
                }}
                scope={sessionId + "/" + membershipId + "/" + siteId}
                request={guardRequest}
                available={serverAvailable && !endpoint.noDefaultNetwork}
                resume={
                  endpoint.noDefaultNetwork && endpoint.offline?.ready
                    ? async (dutyDraft) => {
                        await native.signInOffline({
                          sessionId,
                          membershipId,
                          siteId,
                          viewId,
                          dutyDraft,
                        });
                        await query.invalidateQueries({
                          queryKey: ["endpoint"],
                        });
                      }
                    : undefined
                }
                mobile
              />
            )}
          {serverAvailable &&
            site.data &&
            guardCan(site.data.permissions, 41) && (
              <EquipmentPanel
                onReceiptStop={onReceiptStop}
                key={viewId}
                nfc={stockNfc({ sessionId, membershipId, siteId, viewId })}
                scope={sessionId + "/" + membershipId + "/" + siteId}
                request={guardRequest}
              />
            )}
          {site.data &&
            guardHasAny(site.data.permissions) &&
            !guardDenied(status.error) &&
            !guardDenied(site.error) && (
              <GuardAttachmentDevice.Provider
                value={(target, type) =>
                  run(() =>
                    native.exportGuardAttachment({
                      sessionId,
                      membershipId,
                      siteId,
                      viewId,
                      ...target,
                      type,
                    }),
                  )
                }
              >
                <GuardLogbook
                  key={viewId}
                  scope={`${sessionId}/${membershipId}/${siteId}`}
                  authorityAvailable={serverAvailable}
                  onAuthorityDenied={closeSite}
                  request={guardRequest}
                  exportProof={(entryId, version) =>
                    run(() =>
                      native.exportGuardEvidence({
                        sessionId,
                        membershipId,
                        siteId,
                        viewId,
                        entryId,
                        version,
                      }),
                    )
                  }
                />
              </GuardAttachmentDevice.Provider>
            )}
        </>
      )}
    </>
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
