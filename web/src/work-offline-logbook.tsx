// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Group,
  Loader,
  NativeSelect,
  Stack,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type * as ApiModels from "./api.schema";
import {
  encodeGuardDraft,
  GuardFilePicker,
  useGuardAttachmentAuthority,
  type GuardDraftFile,
} from "./guard-attachments";
import { guardLabel, type Answers } from "./guard-client";
import {
  OfflineDuty,
  type DutySnapshot,
  OfflineDutyHistory,
  type PersonalDuty,
  type LocalDeclaration,
} from "./work-offline-duty";
import { Stock, type View } from "./equipment";
import { actions, ContentView, EditEntry, GuardFields } from "./guard-logbook";

export type OfflineStatus = {
  ready?: boolean;
  sessionId?: string;
  reason?: "offline_snapshot_limit";
};
type ChangeKind = "corrected" | "supplemented" | "cancelled" | "flagged";
type MatterKind = "opened" | "linked" | "closed" | "reopened";
type MatterEvent = Pick<ApiModels.GuardEntry, "occurredAt" | "content"> & {
  id?: string;
  bookId?: string;
  version?: string;
  templateVersion?: string;
  actions?: ChangeKind[];
  form?: ApiModels.GuardForm;
  cancelled?: boolean;
  ownChangePending?: boolean;
  pending?: boolean;
  operation?: { kind: MatterKind; reason?: string };
};
type Matter = MatterEvent & {
  id: string;
  bookId: string;
  templateVersion: string;
  version: string;
  after?: string;
  state: "open" | "closed";
  confirmedState?: "open" | "closed";
  confirmedVersion?: string;
  events: MatterEvent[];
};
type PdfStatus = {
  pdfCheck?: boolean;
  pdfAborted?: boolean;
};

export type OfflineSnapshot = PdfStatus & {
  duty?: DutySnapshot;
  personalDuty?: PersonalDuty;
  equipment?: View;
  matters?: Matter[];
  manageMattersForMillis?: number;
  changesForMillis?: number;
  mattersTruncated?: boolean;
  siteName: string;
  timeZone: string;
  attachments?: boolean;
  pngAttachments?: boolean;
  books: ApiModels.GuardBook[];
  templates: ApiModels.GuardTemplate[];
  entries: (Pick<
    ApiModels.GuardEntry,
    "id" | "bookId" | "occurredAt" | "content"
  > & {
    pending?: boolean;
    ownChangePending?: boolean;
    version?: string;
    form?: ApiModels.GuardForm;
    templateVersion?: string;
    actions?: ChangeKind[];
  })[];
  pending: {
    requestId: string;
    kind?: ChangeKind | MatterKind;
    entryId?: string;
    state:
      | "uncertain"
      | "pending"
      | "held"
      | "withheld"
      | "clarification"
      | "pdf-check"
      | "pdf-aborted"
      | "rejected";
  }[];
  privateChanges?: PdfStatus & {
    validForMillis: number;
    attachments: boolean;
    pngAttachments?: boolean;
    entries: OfflineSnapshot["entries"];
    pending: {
      kind: ChangeKind;
      state: OfflineSnapshot["pending"][number]["state"];
    }[];
  };
  privateMatters?: PdfStatus & {
    validForMillis: number;
    matters: Matter[];
    mattersTruncated: boolean;
    canManageMatters: boolean;
    templates: ApiModels.GuardTemplate[];
    pending: {
      kind: MatterKind;
      state: OfflineSnapshot["pending"][number]["state"];
    }[];
  };
  confidential?: PdfStatus & {
    canOpenMatter?: boolean;
    validForMillis: number;
    templates: ApiModels.GuardTemplate[];
    routes: ApiModels.GuardRouteChoice[];
    pending: boolean;
    held: boolean;
    uncertain?: boolean;
  };
};
export type OfflineRecord = {
  duty?: LocalDeclaration;
  movement?: ApiModels.Movement;
  dutyRevision?: string;
  bookId: string;
  templateVersion: string;
  title: string;
  notes: string;
  occurredAt?: string;
  privateChange?: boolean;
  privateMatter?: boolean;
  matter?:
    | { kind: "opened" }
    | {
        kind: Exclude<MatterKind, "opened">;
        entryId: string;
        expectedVersion: string;
        after?: string;
        reason?: string;
      };
  amendment?: Omit<ApiModels.OfflineAmendment, "reason"> & { reason?: string };
  route?: string;
  recipient?: string;
  answers?: Answers;
  attachments?: Awaited<ReturnType<typeof encodeGuardDraft>>;
};

export const offlineMessages = {
  en: {
    offlineManagementEnded: "Permission to manage ongoing matters has expired.",
    offlineDetachMatter: "Continue without a matter",
    offlinePrivateMatters: "Confidential matters addressed to me",
    offlineFollowUp: "Confidential follow-up · addressed to you",
    offlineChooseMatter: "Select an existing confidential matter",
    offlineMatterChanged:
      "The selected matter is no longer current. Review the list and choose again.",
    offlineMatters: "Ongoing matters across shifts",
    offlinePartial:
      "Only part of the list is stored here. Check the full history online.",
    offlineInbox: "Confidential entries addressed to me",
    offlineInboxLimit:
      "Local changes remain confidential and pending until confirmed. The server checks your access and the exact version on reconnect. A conflict stays sealed for separate custody.",
    offlinePrivateHeld:
      "Change held for confidential custody. It has not been applied.",
    offlineOwnChange:
      "Your change is awaiting confirmation. Sync and check the current version before making another change.",
    offlineConfirmed: "Last confirmed version",
    offlineSaveChange: "Save change on this device",

    offlineDiscard: "Discard change",
    offlineChangeUncertain:
      "Transfer unconfirmed. The change remains protected on this device.",
    offlineSignIn: "Sign in offline",
    offlineNoAuthority:
      "Offline work is unavailable. Connect to refresh this device’s approval.",
    offlineSnapshotLimit:
      "This site's data is too large for offline work. Use WORK online and contact your administrator. Pending records remain protected. WORK will retry while connected.",
    offlineBook: "Offline guard logbook",
    offlineSaved: "Saved on this device. Waiting for server confirmation.",
    offlinePending: "Your entries awaiting confirmation",
    offlineEntryPending: "Awaiting server confirmation",
    offlineHeld: "Your protected entries awaiting transfer for review",
    offlineWithheld: "Your entries received for authorized review",
    offlineClarification: "Your entries requiring clarification",
    offlinePdfSender: "Your confidential submission",
    offlinePdfCheck:
      "PDF transfer permanently cancelled. It is not yet clear whether this submission was already recorded. Only the status will be checked. No content will be sent.",
    offlinePdfAborted:
      "PDF submission cancelled. No part of this submission will be posted.",
    offlineAttachmentRejected:
      "The server rejected missing or invalid originals. Your entries stay protected on this device and need clarification.",
    offlineEnded: "Offline access ended. Sign in again to continue.",
    offlineRecord: "Save on this device",
    offlineEventTitle: "Event",
    offlineNotes: "Notes",
    offlineEventTime: "Earlier event time (optional, device time zone)",
    offlineCategory: "Category",
    offlineWhichBook: "Logbook",
    offlineAttachmentImportFailed:
      "This file could not be read in an allowed format.",
    offlinePngUnsupported:
      "This PNG was not added. Offline import requires a valid static PNG with at most 25 million pixels and 64 MiB of raw image data, without compressed metadata such as an embedded ICC profile. Choose another original.",
    offlineRecordFailed:
      "The entry could not be saved on this device. Check the original files and available storage, then try again.",
    offlineUncertain:
      "Transfer interrupted. The original remains sealed until the server confirms receipt. Receipt does not establish recipient access.",
    offlineConfidential: "Confidential report",
    offlineOrdinary: "Ordinary entry",
    offlineConfidentialRoute: "Recipient route last verified online",
    offlineConfidentialLimit:
      "This route was authorized at the last refresh. SecPal checks it again when connected. Saving here does not deliver the report.",
    offlineConfidentialSaved: "Confidential report sealed on this device.",
    offlineConfidentialPending:
      "You have a confidential report awaiting synchronization.",
    offlineConfidentialHeld:
      "A confidential report remains sealed on this device. The original route or evidence needs verification before server acceptance.",
    offlineConfidentialUnavailable:
      "Confidential reporting requires a refreshed route approval.",
  },
  de: {
    offlineManagementEnded:
      "Die Berechtigung zur Sachverhaltsverwaltung ist abgelaufen.",
    offlineDetachMatter: "Ohne Sachverhalt fortfahren",
    offlinePrivateMatters: "Vertrauliche Sachverhalte an mich",
    offlineFollowUp: "Vertrauliches Folgeereignis · an dich gerichtet",
    offlineChooseMatter: "Bestehenden vertraulichen Sachverhalt wählen",
    offlineMatterChanged:
      "Die Auswahl ist nicht mehr aktuell. Prüfe die Liste und wähle den Sachverhalt erneut.",
    offlineMatters: "Sachverhalte über Schichtgrenzen hinweg",
    offlinePartial:
      "Hier ist nur ein Teil der Liste gespeichert. Der vollständige Verlauf ist online verfügbar.",
    offlineInbox: "Vertrauliche Einträge an mich",
    offlineInboxLimit:
      "Lokale Änderungen bleiben vertraulich und bis zur Bestätigung ausstehend. Beim Wiederverbinden prüft der Server deinen Zugriff und die genaue Fassung. Konflikte bleiben zur getrennten Verwahrung versiegelt.",
    offlinePrivateHeld:
      "Änderung zur vertraulichen Verwahrung zurückgehalten. Sie wurde nicht angewendet.",
    offlineOwnChange:
      "Deine Änderung wartet auf Bestätigung. Synchronisiere und prüfe die aktuelle Fassung vor einer weiteren Änderung.",
    offlineConfirmed: "Zuletzt bestätigte Fassung",
    offlineSaveChange: "Änderung auf diesem Gerät speichern",

    offlineDiscard: "Änderung verwerfen",
    offlineChangeUncertain:
      "Übertragung unbestätigt. Die Änderung bleibt geschützt auf diesem Gerät.",
    offlineSignIn: "Offline anmelden",
    offlineNoAuthority:
      "Offline-Arbeit ist nicht verfügbar. Stelle eine Verbindung her, um die Gerätefreigabe zu aktualisieren.",
    offlineSnapshotLimit:
      "Die Daten dieses Objekts sind zu groß für die Offline-Arbeit. Nutze WORK online und informiere die Verwaltung. Ausstehende Einträge bleiben geschützt. WORK versucht die Aktualisierung bei bestehender Verbindung erneut.",
    offlineBook: "Offline-Wachbuch",
    offlineSaved: "Auf diesem Gerät gespeichert. Serverbestätigung steht aus.",
    offlinePending: "Deine Einträge ohne Serverbestätigung",
    offlineEntryPending: "Serverbestätigung steht aus",
    offlineHeld:
      "Deine geschützten Einträge warten auf Übertragung zur Prüfung",
    offlineWithheld:
      "Deine Einträge sind zur autorisierten Prüfung eingegangen",
    offlineClarification: "Zu deinen Einträgen ist eine Klärung erforderlich",
    offlinePdfSender: "Deine vertrauliche Meldung",
    offlinePdfCheck:
      "PDF-Versand endgültig abgebrochen. Ob der Vorgang bereits gebucht wurde, ist noch unklar. SecPal prüft nur den Status und sendet keine Inhalte.",
    offlinePdfAborted:
      "PDF-Vorgang abgebrochen. Kein Teil dieses Vorgangs wird gebucht.",
    offlineAttachmentRejected:
      "Der Server hat fehlende oder ungültige Originale abgelehnt. Deine Einträge bleiben geschützt auf diesem Gerät und müssen geklärt werden.",
    offlineEnded: "Der Offline-Zugriff ist beendet. Melde dich erneut an.",
    offlineRecord: "Auf diesem Gerät speichern",
    offlineEventTitle: "Ereignis",
    offlineNotes: "Notizen",
    offlineEventTime: "Frühere Ereigniszeit (optional, Gerätezeitzone)",
    offlineCategory: "Kategorie",
    offlineWhichBook: "Wachbuch",
    offlineAttachmentImportFailed:
      "Die Datei konnte nicht in einem erlaubten Format gelesen werden.",
    offlinePngUnsupported:
      "Diese PNG-Datei wurde nicht hinzugefügt. Offline ist nur ein gültiges statisches PNG mit höchstens 25 Millionen Pixeln und 64 MiB Bildrohdaten ohne komprimierte Metadaten wie ein eingebettetes ICC-Profil möglich. Wählen Sie ein anderes Original.",
    offlineRecordFailed:
      "Der Eintrag konnte nicht auf diesem Gerät gespeichert werden. Prüfe die Originale und den verfügbaren Speicher und versuche es erneut.",
    offlineUncertain:
      "Übertragung unbestätigt. Das Original bleibt bis zur Serverbestätigung versiegelt. Diese belegt keinen Zugriff durch den Empfänger.",
    offlineConfidential: "Vertrauliche Meldung",
    offlineOrdinary: "Regulärer Eintrag",
    offlineConfidentialRoute: "Zuletzt online bestätigter Empfängerweg",
    offlineConfidentialLimit:
      "Dieser Empfängerweg war bei der letzten Aktualisierung freigegeben. SecPal prüft ihn bei Verbindung erneut. Das Speichern stellt die Meldung noch nicht zu.",
    offlineConfidentialSaved:
      "Vertrauliche Meldung auf diesem Gerät versiegelt.",
    offlineConfidentialPending:
      "Eine vertrauliche Meldung wartet auf die Synchronisierung.",
    offlineConfidentialHeld:
      "Eine vertrauliche Meldung bleibt auf diesem Gerät versiegelt. Vor der Serverbestätigung müssen der ursprüngliche Empfängerweg oder die Nachweise geprüft werden.",
    offlineConfidentialUnavailable:
      "Für vertrauliche Meldungen muss die Freigabe des Empfängerwegs aktualisiert werden.",
  },
};

function PdfStatusAlerts({
  status,
  label,
}: {
  status?: PdfStatus;
  label?: string;
}) {
  const { t } = useTranslation();
  if (!status?.pdfCheck && !status?.pdfAborted) return null;
  return (
    <Alert role="status" title={label}>
      {status.pdfCheck && <Text>{t("offlinePdfCheck")}</Text>}
      {status.pdfAborted && <Text>{t("offlinePdfAborted")}</Text>}
    </Alert>
  );
}

export function OfflineLogbook({
  nfc,
  sessionId,
  read,
  record,
  importOriginal,
  signOut,
}: {
  nfc: import("./equipment-scan").EquipmentNfc;
  sessionId: string;
  read: () => Promise<OfflineSnapshot>;
  record: (input: OfflineRecord) => Promise<unknown>;
  importOriginal: () => Promise<Blob | undefined>;
  signOut: () => void;
}) {
  const { t, i18n } = useTranslation();
  const snapshot = useQuery({
    networkMode: "always",
    queryKey: ["offline-logbook", sessionId],
    queryFn: async ({ signal }) => {
      // Count the bridge round trip against the native remaining budget.
      const started = performance.now();
      const current = await read();
      signal.throwIfAborted();
      function live<T extends { validForMillis: number }>(scope?: T) {
        if (!scope) return;
        const until = started + scope.validForMillis;
        return until > performance.now() ? { ...scope, until } : undefined;
      }
      const stock = current.equipment;
      const stockUntil = stock ? started + (stock.validForMillis ?? 0) : 0;
      // Refresh at the next rule boundary or due date using a fresh native
      // interval. The browser only schedules the read, never grants authority.
      let nextStockRead = stockUntil;
      if (stock) {
        const earliest = Number(stock.now),
          latest = Number(stock.latest ?? stock.now);
        function boundary(
          at: number | string | null | undefined,
          base: number,
        ) {
          if (at != null && Number(at) > base)
            nextStockRead = Math.min(
              nextStockRead,
              started +
                (Number(at) - base) *
                  (base === latest ? 1000 / 1001 : 1001 / 1000),
            );
        }
        for (const row of stock.items) {
          boundary(row.current.due, earliest);
          for (const window of [
            ...row.rules.allowed,
            row.rules.emergency?.recipient,
          ]) {
            boundary(window?.from, earliest);
            boundary(window?.until, latest);
          }
        }
        if (stockUntil <= performance.now()) delete current.equipment;
      }
      const until = started + (current.manageMattersForMillis ?? 0);
      const changesUntil =
        current.changesForMillis === undefined
          ? undefined
          : started + current.changesForMillis;
      return {
        ...current,
        confidential: live(current.confidential),
        privateChanges: live(current.privateChanges),
        privateMatters: live(current.privateMatters),
        personalUntil: current.personalDuty
          ? started + current.personalDuty.validForMillis
          : 0,
        dutyUntil: started + (current.duty?.validForMillis ?? 0),
        stockUntil,
        nextStockRead,
        changesUntil,
        manageUntil: until > performance.now() ? until : 0,
      };
    },
  });
  const [confidential, setConfidential] = useState(false);
  const [personal, setPersonal] = useState(false);
  const [edit, setEdit] = useState<{
    id: string;
    personal: boolean;
    inMatter: boolean;
    version: string;
    kind: ChangeKind;
  }>();
  const [sending, setSending] = useState(false);
  const client = useQueryClient();
  const personalUntil = snapshot.data?.personalUntil;
  useEffect(() => {
    const key = ["offline-logbook", sessionId];
    if (!personalUntil) {
      const resume = () => {
        if (!document.hidden) void client.invalidateQueries({ queryKey: key });
      };
      document.addEventListener("visibilitychange", resume);
      return () => document.removeEventListener("visibilitychange", resume);
    }
    const renew = () => {
      client.setQueryData<typeof snapshot.data>(key, (current) =>
        current?.personalUntil === personalUntil
          ? { ...current, personalDuty: undefined, personalUntil: 0 }
          : current,
      );
      if (!document.hidden) void client.invalidateQueries({ queryKey: key });
    };
    const timer = window.setTimeout(
      renew,
      Math.max(0, personalUntil - performance.now()),
    );
    document.addEventListener("visibilitychange", renew);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", renew);
    };
  }, [client, personalUntil, sessionId]);
  const stockUntil = snapshot.data?.stockUntil;
  const nextStockRead = snapshot.data?.nextStockRead;
  useEffect(() => {
    if (!stockUntil) return;
    const key = ["offline-logbook", sessionId];
    const expiry = window.setTimeout(
      () => {
        client.setQueryData<typeof snapshot.data>(key, (current) => {
          if (current?.stockUntil !== stockUntil) return current;
          const { equipment: expired, ...rest } = current;
          return { ...rest, stockUntil: 0, nextStockRead: 0 };
        });
      },
      Math.max(0, stockUntil - performance.now()),
    );
    const boundary =
      nextStockRead && nextStockRead < stockUntil
        ? window.setTimeout(
            () => void client.invalidateQueries({ queryKey: key }),
            Math.max(100, nextStockRead - performance.now()),
          )
        : undefined;
    return () => {
      window.clearTimeout(expiry);
      window.clearTimeout(boundary);
    };
  }, [client, sessionId, stockUntil, nextStockRead]);
  const manageUntil = snapshot.data?.manageUntil;
  useEffect(() => {
    if (!manageUntil) return;
    const timer = window.setTimeout(
      () => {
        client.setQueryData<OfflineSnapshot & { manageUntil: number }>(
          ["offline-logbook", sessionId],
          (current) =>
            current?.manageUntil === manageUntil
              ? { ...current, manageUntil: 0 }
              : current,
        );
      },
      Math.max(0, manageUntil - performance.now()),
    );
    return () => window.clearTimeout(timer);
  }, [client, manageUntil, sessionId]);
  const changesUntil = snapshot.data?.changesUntil;
  useEffect(() => {
    if (changesUntil === undefined || changesUntil === 0) return;
    const timer = window.setTimeout(
      () => {
        client.setQueryData<typeof snapshot.data>(
          ["offline-logbook", sessionId],
          (current) =>
            current?.changesUntil === changesUntil
              ? { ...current, changesUntil: 0 }
              : current,
        );
        setEdit((current) => (current?.personal ? current : undefined));
      },
      Math.max(0, changesUntil - performance.now()),
    );
    return () => window.clearTimeout(timer);
  }, [client, changesUntil, sessionId]);
  const addressed = snapshot.data?.privateMatters;
  useEffect(() => {
    if (!addressed) return;
    const delay = Math.max(0, addressed.until - performance.now());
    const timer = window.setTimeout(() => {
      client.setQueryData<OfflineSnapshot>(
        ["offline-logbook", sessionId],
        (current) => {
          if (current?.privateMatters !== addressed) return current;
          const { privateMatters: expired, ...rest } = current;
          return rest;
        },
      );
      setEdit((current) =>
        current?.personal && current.inMatter ? undefined : current,
      );
      if (
        !client.getQueryData<OfflineSnapshot>(["offline-logbook", sessionId])
          ?.privateChanges
      )
        setPersonal(false);
    }, delay);
    return () => window.clearTimeout(timer);
  }, [client, addressed, sessionId]);
  const inbox = snapshot.data?.privateChanges;
  useEffect(() => {
    if (!inbox) return;
    const delay = Math.max(0, inbox.until - performance.now());
    const timer = window.setTimeout(() => {
      client.setQueryData<OfflineSnapshot>(
        ["offline-logbook", sessionId],
        (current) => {
          if (current?.privateChanges !== inbox) return current;
          const { privateChanges: expired, ...ordinary } = current;
          return ordinary;
        },
      );
      setEdit((current) => (current?.personal ? undefined : current));
      if (
        !client.getQueryData<OfflineSnapshot>(["offline-logbook", sessionId])
          ?.privateMatters
      )
        setPersonal(false);
    }, delay);
    return () => window.clearTimeout(timer);
  }, [client, inbox, sessionId]);
  const options = snapshot.data?.confidential;
  // A separate site assignment may expire before the ordinary session.
  // Remove the private draft and choices even without a network event.
  useEffect(() => {
    if (!options) return;
    const delay = Math.max(0, options.until - performance.now());
    const timer = window.setTimeout(() => {
      client.setQueryData<OfflineSnapshot>(
        ["offline-logbook", sessionId],
        (current) => {
          if (!current || current.confidential !== options) return current;
          const { confidential: expired, ...ordinary } = current;
          return ordinary;
        },
      );
    }, delay);
    return () => window.clearTimeout(timer);
  }, [client, options, sessionId]);
  const pending =
    snapshot.data?.pending.filter((item) => item.state === "pending").length ??
    0;
  const held =
    snapshot.data?.pending.filter((item) => item.state === "held").length ?? 0;
  const withheld =
    snapshot.data?.pending.filter((item) => item.state === "withheld").length ??
    0;
  const clarification =
    snapshot.data?.pending.filter((item) => item.state === "clarification")
      .length ?? 0;
  function privateStatus(state: OfflineSnapshot["pending"][number]["state"]) {
    switch (state) {
      case "pending":
        return "offlineEntryPending";
      case "uncertain":
        return "offlineChangeUncertain";
      case "rejected":
        return "offlineAttachmentRejected";
      case "pdf-check":
        return "offlinePdfCheck";
      case "pdf-aborted":
        return "offlinePdfAborted";
      default:
        return "offlinePrivateHeld";
    }
  }
  const rejected =
    snapshot.data?.pending.filter((item) => item.state === "rejected").length ??
    0;

  const matterEntries =
    (personal ? addressed?.matters : snapshot.data?.matters)?.flatMap((row) => [
      row,
      ...row.events,
    ]) ?? [];
  const selected =
    edit?.inMatter && edit.personal === personal
      ? matterEntries.find(
          (event) =>
            event.id === edit.id &&
            event.version === edit.version &&
            event.actions?.includes(edit.kind),
        )
      : undefined;
  const entries =
    selected?.id && selected.bookId
      ? [{ ...selected, id: selected.id, bookId: selected.bookId }]
      : ((personal ? inbox?.entries : snapshot.data?.entries) ?? []);
  function buttons(entry: MatterEvent, inMatter = false) {
    const { id, version, actions: allowed } = entry;
    if (
      edit ||
      confidential ||
      entry.ownChangePending ||
      entry.cancelled ||
      entry.pending ||
      !id ||
      !version ||
      !entry.form ||
      !entry.templateVersion ||
      !entry.bookId ||
      !allowed?.length ||
      (personal ? !inbox : changesUntil === 0)
    )
      return null;
    return (
      <Group>
        {allowed.map((kind) => (
          <Button
            variant="light"
            key={kind}
            onClick={() => setEdit({ personal, inMatter, id, version, kind })}
          >
            {t(actions[kind])}
          </Button>
        ))}
      </Group>
    );
  }

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={2}>{t("offlineBook")}</Title>
        <Button variant="default" onClick={signOut}>
          {t("signOut")}
        </Button>
      </Group>
      {snapshot.isPending && <Loader aria-label={t("loading")} />}
      {snapshot.isError && <Alert role="alert">{t("offlineEnded")}</Alert>}
      {snapshot.isSuccess && (
        <>
          <Text>{snapshot.data.siteName}</Text>
          <PdfStatusAlerts status={snapshot.data} />
          <PdfStatusAlerts status={options} label={t("offlinePdfSender")} />
          <PdfStatusAlerts status={inbox} label={t("offlineInbox")} />
          <PdfStatusAlerts
            status={addressed}
            label={t("offlinePrivateMatters")}
          />
          {snapshot.data.duty && (
            <div hidden={!!(personal || confidential || edit)}>
              <OfflineDuty
                reader={
                  snapshot.data.equipment
                    ? {
                        view: snapshot.data.equipment,
                        nfc,
                        reload: async () =>
                          (await snapshot.refetch({ throwOnError: true })).data
                            ?.equipment,
                      }
                    : undefined
                }
                action={
                  snapshot.data.equipment
                    ? (item, dutyRevision) => (
                        <Stock
                          initialItem={item}
                          key={item}
                          view={snapshot.data!.equipment!}
                          nfc={nfc}
                          reload={async () =>
                            (await snapshot.refetch({ throwOnError: true }))
                              .data?.equipment
                          }
                          refresh={async () => {
                            await snapshot.refetch();
                          }}
                          save={async (movement) => {
                            await record({
                              movement,
                              dutyRevision,
                              bookId: "",
                              templateVersion: "",
                              title: "",
                              notes: "",
                            });
                            await snapshot.refetch();
                          }}
                        />
                      )
                    : undefined
                }
                data={snapshot.data.duty}
                until={snapshot.data.dutyUntil}
                refresh={snapshot.refetch}
                save={(duty) =>
                  record({
                    duty,
                    bookId: "",
                    templateVersion: "",
                    title: "",
                    notes: "",
                  })
                }
              />
            </div>
          )}
          {snapshot.data.personalDuty &&
            !personal &&
            !confidential &&
            !edit && (
              <OfflineDutyHistory
                data={snapshot.data.personalDuty}
                until={snapshot.data.personalUntil}
                refresh={snapshot.refetch}
                save={(duty) =>
                  record({
                    duty,
                    bookId: "",
                    templateVersion: "",
                    title: "",
                    notes: "",
                  })
                }
              />
            )}
          {snapshot.data.equipment && !personal && !confidential && !edit && (
            <Stock
              view={snapshot.data.equipment}
              nfc={nfc}
              reload={async () =>
                (await snapshot.refetch({ throwOnError: true })).data?.equipment
              }
              refresh={async () => {
                await snapshot.refetch();
              }}
              save={async (movement) => {
                await record({
                  movement,
                  bookId: "",
                  templateVersion: "",
                  title: "",
                  notes: "",
                });
                await snapshot.refetch();
              }}
            />
          )}
          {(inbox || addressed) && !edit && !confidential && (
            <Button variant="light" onClick={() => setPersonal(!personal)}>
              {t(personal ? "offlineOrdinary" : "offlineInbox")}
            </Button>
          )}
          {personal && (inbox || addressed) && (
            <>
              <Alert>{t("offlineInboxLimit")}</Alert>
              {inbox?.pending.map((item, index) => (
                <Text key={index} role="status">
                  {t(actions[item.kind])} · {t(privateStatus(item.state))}
                </Text>
              ))}
            </>
          )}
          {personal && addressed && !edit && (
            <Stack>
              <Title order={3}>{t("offlinePrivateMatters")}</Title>
              {addressed.mattersTruncated && (
                <Alert>{t("offlinePartial")}</Alert>
              )}
              {addressed.pending.map((item, index) => (
                <Text key={index} role="status">
                  {t(privateStatus(item.state))}
                </Text>
              ))}
              {addressed.matters.map((row) => (
                <MatterRow
                  buttons={buttons}
                  key={row.id + row.version + row.after}
                  row={row}
                  privateMatter
                  manage={addressed.canManageMatters}
                  zone={snapshot.data.timeZone}
                  record={record}
                  saved={() => snapshot.refetch()}
                />
              ))}
              {addressed.canManageMatters &&
                addressed.matters.some((row) => !row.cancelled) &&
                addressed.templates.length > 0 && (
                  <OfflineDraft
                    snapshot={{ ...snapshot.data, ...addressed, pending: [] }}
                    confidential={false}
                    manage={addressed.canManageMatters}
                    followUp
                    record={record}
                    importOriginal={importOriginal}
                    saved={() => void snapshot.refetch()}
                  />
                )}
            </Stack>
          )}
          {!personal && (
            <>
              {snapshot.data.pending
                .filter((item) => item.state.startsWith("pdf-"))
                .map((item) => (
                  <Alert role="status" key={item.requestId}>
                    {t(privateStatus(item.state))} ·{" "}
                    {item.requestId.slice(0, 8)}
                  </Alert>
                ))}
              {held > 0 && (
                <Alert color="orange">
                  {t("offlineHeld")} ({held})
                </Alert>
              )}
              {withheld > 0 && (
                <Alert color="orange">
                  {t("offlineWithheld")} ({withheld})
                </Alert>
              )}
              {clarification > 0 && (
                <Alert color="orange">
                  {t("offlineClarification")} ({clarification})
                </Alert>
              )}
              {rejected > 0 && (
                <Alert color="orange">
                  {t("offlineAttachmentRejected")} ({rejected})
                </Alert>
              )}
              {pending > 0 && (
                <Text>
                  {t("offlinePending")} ({pending})
                </Text>
              )}
              {!edit &&
              !confidential &&
              (snapshot.data.matters?.length ||
                snapshot.data.mattersTruncated) ? (
                <Stack gap="xs">
                  <Title order={3}>{t("offlineMatters")}</Title>
                  {snapshot.data.mattersTruncated && (
                    <Alert>{t("offlinePartial")}</Alert>
                  )}
                  {snapshot.data.matters?.map((row) => (
                    <MatterRow
                      buttons={buttons}
                      key={row.id + row.version + row.after}
                      row={row}
                      manage={!!manageUntil}
                      zone={snapshot.data.timeZone}
                      record={record}
                      saved={() => snapshot.refetch()}
                    />
                  ))}
                </Stack>
              ) : null}
              {snapshot.data.pending
                .filter((item) => item.kind)
                .map((item) => {
                  const target =
                    matterEntries.find((row) => row.id === item.entryId) ??
                    snapshot.data.entries.find(
                      (entry) => entry.id === item.entryId,
                    );
                  const states = {
                    pending: "offlineEntryPending",
                    uncertain: "offlineChangeUncertain",
                    held: "offlineHeld",
                    withheld: "offlineWithheld",
                    clarification: "offlineClarification",
                    rejected: "offlineAttachmentRejected",
                    "pdf-check": "offlinePdfCheck",
                    "pdf-aborted": "offlinePdfAborted",
                  };
                  return (
                    <Text role="status" key={item.requestId}>
                      {t(actions[item.kind!])} ·{" "}
                      {target?.content.title ?? item.entryId?.slice(0, 8)} ·{" "}
                      {t(states[item.state])}
                    </Text>
                  );
                })}
            </>
          )}
          {entries.map((entry) => (
            <Stack key={entry.id} gap={4}>
              <Text fw={600}>{entry.content.title}</Text>
              {entry.pending && (
                <Text size="sm">{t("offlineEntryPending")}</Text>
              )}
              <Text size="sm">
                {new Intl.DateTimeFormat(i18n.language, {
                  dateStyle: "medium",
                  timeStyle: "short",
                  timeZone: snapshot.data.timeZone,
                }).format(new Date(entry.occurredAt))}
              </Text>
              {entry.form ? (
                <ContentView form={entry.form} content={entry.content} />
              ) : (
                entry.content.notes && <Text>{entry.content.notes}</Text>
              )}
              {entry.version && (
                <Text size="sm">
                  {t("offlineConfirmed")} · {entry.version.slice(0, 8)}
                </Text>
              )}
              {entry.ownChangePending && (
                <Text role="status">{t("offlineOwnChange")}</Text>
              )}
              {buttons(entry)}
              {edit &&
                edit.personal === personal &&
                edit.id === entry.id &&
                edit.version === entry.version &&
                entry.form &&
                entry.templateVersion && (
                  <>
                    <EditEntry
                      key={sessionId + edit.version + edit.kind}
                      kind={edit.kind}
                      entry={{
                        ...entry,
                        version: edit.version,
                        form: entry.form,
                      }}
                      onSending={() => setSending(true)}
                      onSaved={async () => {
                        await snapshot.refetch();
                        setEdit(undefined);
                      }}
                      offline={{
                        pngAttachments: personal
                          ? inbox?.pngAttachments
                          : snapshot.data.pngAttachments,
                        importOriginal: (
                          personal
                            ? inbox?.attachments
                            : snapshot.data.attachments
                        )
                          ? importOriginal
                          : undefined,
                        save: async (change, files, authority) => {
                          try {
                            const attachments = await encodeGuardDraft(
                              files,
                              authority,
                            );
                            authority.throwIfAborted();
                            await record({
                              bookId: entry.bookId,
                              templateVersion: entry.templateVersion!,
                              title: entry.content.title,
                              notes: change.content?.notes ?? "",
                              ...(change.content
                                ? {
                                    title: change.content.title,
                                    answers: change.content.answers as Answers,
                                  }
                                : {}),
                              occurredAt: change.occurredAt ?? undefined,
                              attachments: attachments.length
                                ? attachments
                                : undefined,
                              privateChange: personal || undefined,
                              amendment: {
                                entryId: edit.id,
                                expectedVersion: edit.version,
                                kind: edit.kind,
                                reason: change.reason?.trim() || undefined,
                              },
                            });
                          } finally {
                            setSending(false);
                          }
                        },
                      }}
                    />
                    <Button
                      variant="default"
                      disabled={sending}
                      onClick={() => setEdit(undefined)}
                    >
                      {t("offlineDiscard")}
                    </Button>
                  </>
                )}
            </Stack>
          ))}
          {!personal &&
            !edit &&
            (snapshot.data.confidential || confidential) && (
              <Button
                variant="subtle"
                onClick={() => setConfidential(!confidential)}
              >
                {t(confidential ? "offlineOrdinary" : "offlineConfidential")}
              </Button>
            )}
          {!personal && (
            <div hidden={!!edit}>
              {confidential && !snapshot.data.confidential ? (
                <Alert role="status">
                  {t("offlineConfidentialUnavailable")}
                </Alert>
              ) : (
                <OfflineDraft
                  key={confidential ? "confidential" : "ordinary"}
                  snapshot={snapshot.data}
                  confidential={confidential}
                  manage={
                    !!manageUntil && (!confidential || !!options?.canOpenMatter)
                  }
                  record={record}
                  importOriginal={importOriginal}
                  saved={() => void snapshot.refetch()}
                />
              )}
            </div>
          )}
        </>
      )}
    </Stack>
  );
}

function MatterRow({
  buttons,
  privateMatter,
  row,
  manage,
  zone,
  record,
  saved,
}: {
  buttons: (event: MatterEvent, inMatter: boolean) => ReactNode;
  privateMatter?: boolean;
  row: Matter;
  manage: boolean;
  zone: string;
  record: (input: OfflineRecord) => Promise<unknown>;
  saved: () => Promise<unknown>;
}) {
  const { t, i18n } = useTranslation();
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const kind = row.state === "open" ? "closed" : "reopened";
  const send = useMutation({
    networkMode: "always",
    gcTime: 0,
    mutationFn: () =>
      record({
        bookId: row.bookId,
        templateVersion: row.templateVersion,
        title: row.content.title,
        notes: "",
        privateMatter,
        matter: {
          kind,
          entryId: row.id,
          expectedVersion: row.version,
          after: row.after,
          reason: reason.trim() || undefined,
        },
      }),
    onSuccess: async () => {
      await saved();
    },
  });
  const date = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: zone,
  });
  return (
    <Stack gap={4}>
      <Text fw={600}>
        {row.content.title} ·{" "}
        {t(row.state === "open" ? "guardOpen" : "guardClosed")}
      </Text>
      {row.cancelled && <Text>{t("guardCancelled")}</Text>}
      {row.confirmedVersion && (
        <Text size="sm">
          {t("offlineConfirmed")} ·{" "}
          {t(row.confirmedState === "open" ? "guardOpen" : "guardClosed")} ·{" "}
          {row.confirmedVersion.slice(0, 8)}
        </Text>
      )}
      {row.ownChangePending && (
        <Text role="status">{t("offlineOwnChange")}</Text>
      )}
      {row.after && <Text role="status">{t("offlineEntryPending")}</Text>}
      <details>
        <summary>{t("guardMatterEvents")}</summary>
        {[row, ...row.events].map((event, index) => (
          <Stack key={index} gap={2} mt="xs">
            <Text fw={500}>
              {event.operation &&
              ["closed", "reopened"].includes(event.operation.kind)
                ? t(actions[event.operation.kind])
                : event.content.title}
            </Text>
            <Text size="sm">
              {date.format(new Date(event.occurredAt))} ·{" "}
              {t(event.pending ? "offlineEntryPending" : "offlineConfirmed")}
            </Text>
            {event.version && !event.pending && index > 0 && (
              <Text size="sm">
                {t("offlineConfirmed")} · {event.version.slice(0, 8)}
              </Text>
            )}
            {event.cancelled && <Text>{t("guardCancelled")}</Text>}
            {event.operation?.reason && <Text>{event.operation.reason}</Text>}
            {event.form ? (
              <ContentView form={event.form} content={event.content} />
            ) : (
              <Text>{event.content.notes}</Text>
            )}
            {index > 0 && event.ownChangePending && (
              <Text role="status">{t("offlineOwnChange")}</Text>
            )}
            {buttons(event, true)}
          </Stack>
        ))}
      </details>
      {!manage && confirm && !send.isPending && (
        <Alert role="status">{t("offlineManagementEnded")}</Alert>
      )}
      {manage &&
        !row.ownChangePending &&
        !row.cancelled &&
        (!confirm ? (
          <Button variant="light" onClick={() => setConfirm(true)}>
            {t(actions[kind])}
          </Button>
        ) : (
          <>
            <Textarea
              label={t("guardReason")}
              value={reason}
              onChange={(e) => setReason(e.currentTarget.value)}
              maxLength={2000}
            />
            <Button onClick={() => send.mutate()} loading={send.isPending}>
              {t(actions[kind])} · {t("offlineSaveChange")}
            </Button>
            <Button
              variant="subtle"
              disabled={send.isPending}
              onClick={() => {
                setReason("");
                setConfirm(false);
              }}
            >
              {t("offlineDiscard")}
            </Button>
            {send.isError && (
              <Alert role="alert">{t("offlineRecordFailed")}</Alert>
            )}
          </>
        ))}
    </Stack>
  );
}

function OfflineDraft({
  followUp = false,
  manage,
  snapshot,
  confidential,
  record,
  importOriginal,
  saved,
}: {
  followUp?: boolean;
  manage: boolean;
  snapshot: OfflineSnapshot;
  confidential: boolean;
  record: (input: OfflineRecord) => Promise<unknown>;
  importOriginal: () => Promise<Blob | undefined>;
  saved: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [relation, setRelation] = useState<OfflineRecord["matter"]>();
  const [book, setBook] = useState("");
  const [template, setTemplate] = useState("");
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [eventTime, setEventTime] = useState("");
  const [answers, setAnswers] = useState<Answers>({});
  const [route, setRoute] = useState("");
  const [files, setFiles] = useState<GuardDraftFile[]>([]);
  const authority = useGuardAttachmentAuthority(true, true, true);
  const bookId = book || snapshot.books[0]?.id;
  const options = confidential ? snapshot.confidential : undefined;
  const templates = options ? options.templates : snapshot.templates;
  const category = template
    ? templates.find((item) => item.version === template)
    : templates[0];
  const required = category?.form.attachmentsRequired;
  const roots = confidential
    ? []
    : (snapshot.matters?.filter((row) => !row.cancelled) ?? []);
  const staleRelation =
    relation !== undefined &&
    (!manage ||
      (relation.kind !== "opened" &&
        !roots.some(
          (row) =>
            row.id === relation.entryId &&
            row.version === relation.expectedVersion &&
            row.after === relation.after,
        )));
  const invalidRelation =
    (followUp && relation?.kind !== "linked") || staleRelation;
  // Bind the choice to both route and recipient. A refresh cannot substitute a
  // different person while the same route name remains selected.
  const choice = options?.routes.find(
    (item) => `${item.route}:${item.membershipId}` === route,
  );
  const save = useMutation({
    networkMode: "always",
    gcTime: 0,
    mutationFn: async () => {
      if (
        invalidRelation ||
        !authority ||
        !bookId ||
        !category ||
        (required && !files.length) ||
        (confidential && !choice)
      )
        throw new Error("Offline entry unavailable");
      const attachments = await encodeGuardDraft(files, authority);
      authority.throwIfAborted();
      return record({
        bookId,
        templateVersion: category.version,
        title,
        notes,
        occurredAt: eventTime ? new Date(eventTime).toISOString() : undefined,
        attachments: attachments.length ? attachments : undefined,
        ...(relation
          ? {
              matter: relation,
              privateMatter: confidential || followUp || undefined,
            }
          : {}),
        ...(Object.keys(answers).length ? { answers } : {}),
        ...(choice
          ? { route: choice.route, recipient: choice.membershipId, answers }
          : {}),
      });
    },
    onSuccess: () => {
      setTitle("");
      setNotes("");
      setAnswers({});
      setEventTime("");
      setRelation(undefined);
      setRoute("");
      setFiles([]);
      saved();
    },
  });
  // Only edits end the confirmation. Resetting fields after a successful
  // save and refreshing the snapshot must leave it visible.
  function clearConfirmation() {
    if (save.isSuccess) save.reset();
  }

  const blocked =
    invalidRelation ||
    !authority ||
    (!!required && !files.length) ||
    (confidential && !choice);

  if (!bookId || !category) return null;
  return (
    <form
      onChange={clearConfirmation}
      onSubmit={(event) => {
        event.preventDefault();
        if (!save.isPending && !blocked && title.trim()) save.mutate();
      }}
    >
      <Stack
        renderRoot={(props) => (
          <fieldset {...props} disabled={save.isPending} />
        )}
        style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
      >
        {followUp && <Title order={4}>{t("offlineFollowUp")}</Title>}
        {confidential && <Title order={3}>{t("offlineConfidential")}</Title>}
        {options?.pending && (
          <Text role="status">{t("offlineConfidentialPending")}</Text>
        )}
        {options?.uncertain && (
          <Text role="status">{t("offlineUncertain")}</Text>
        )}
        {options?.held && (
          <Alert role="status">{t("offlineConfidentialHeld")}</Alert>
        )}
        {options && (
          <>
            <Text size="sm">{t("offlineConfidentialLimit")}</Text>
            <NativeSelect
              label={t("offlineConfidentialRoute")}
              value={route}
              required
              onChange={(event) => setRoute(event.currentTarget.value)}
              data={[
                { value: "", label: t("guardChoose") },
                ...options.routes.map((item) => ({
                  value: `${item.route}:${item.membershipId}`,
                  label: `${t(item.route === "primary" ? "guardPrimary" : "guardAlternate")} · ${item.name}`,
                })),
              ]}
            />
          </>
        )}
        <NativeSelect
          label={t("offlineWhichBook")}
          value={bookId}
          onChange={(event) => setBook(event.currentTarget.value)}
          data={snapshot.books.map((item) => ({
            value: item.id,
            label: item.name,
          }))}
        />
        <NativeSelect
          label={t("offlineCategory")}
          value={category.version}
          onChange={(event) => {
            setTemplate(event.currentTarget.value);
            setAnswers({});
          }}
          data={templates.map((item) => ({
            value: item.version,
            label: guardLabel(item.form.label, i18n.language),
          }))}
        />
        {!manage && relation && (
          <Alert role="alert">
            {t("offlineManagementEnded")}
            <Button
              type="button"
              variant="subtle"
              onClick={() => setRelation(undefined)}
            >
              {t("offlineDetachMatter")}
            </Button>
          </Alert>
        )}
        {manage && (
          <NativeSelect
            label={t("guardMatter")}
            required={followUp}
            error={staleRelation ? t("offlineMatterChanged") : undefined}
            value={
              staleRelation
                ? "stale"
                : relation?.kind === "opened"
                  ? "opened"
                  : (relation?.entryId ?? "")
            }
            onChange={(event) => {
              const value = event.currentTarget.value;
              const root = roots.find((row) => row.id === value);
              setRelation(
                root
                  ? {
                      kind: "linked",
                      entryId: root.id,
                      expectedVersion: root.version,
                      after: root.after,
                    }
                  : value === "opened"
                    ? { kind: "opened" }
                    : undefined,
              );
            }}
            data={[
              ...(staleRelation
                ? [{ value: "stale", label: t("guardChoose"), disabled: true }]
                : []),
              {
                value: "",
                label: t(followUp ? "offlineChooseMatter" : "guardNoMatter"),
              },
              ...(followUp
                ? []
                : [{ value: "opened", label: t("guardOpenMatter") }]),
              ...roots.map((row) => ({
                value: row.id,
                label:
                  t("guardContribute") +
                  " · " +
                  row.content.title +
                  " · " +
                  t(row.state === "open" ? "guardOpen" : "guardClosed") +
                  " · " +
                  row.id.slice(0, 8),
              })),
            ]}
          />
        )}
        <TextInput
          label={t("offlineEventTitle")}
          value={title}
          onChange={(event) => setTitle(event.currentTarget.value)}
          maxLength={160}
          required
        />
        {(category.form.fields?.length ?? 0) > 0 && (
          <GuardFields
            form={category.form}
            answers={answers}
            onChange={(next) => {
              clearConfirmation();
              setAnswers(next);
            }}
          />
        )}
        <Textarea
          label={t("offlineNotes")}
          value={notes}
          onChange={(event) => setNotes(event.currentTarget.value)}
          maxLength={8000}
        />
        <TextInput
          label={t("offlineEventTime")}
          type="datetime-local"
          value={eventTime}
          onChange={(event) => setEventTime(event.currentTarget.value)}
        />
        {snapshot.attachments && (
          <GuardFilePicker
            files={files}
            onChange={(next) => {
              clearConfirmation();
              setFiles(next);
            }}
            required={required}
            offlineImport={importOriginal}
            offlinePng={snapshot.pngAttachments}
            disabled={save.isPending}
          />
        )}
        <Button type="submit" loading={save.isPending} disabled={blocked}>
          {t("offlineRecord")}
        </Button>
        {save.isSuccess && (
          <Text role="status">
            {t(
              confidential || followUp
                ? "offlineConfidentialSaved"
                : "offlineSaved",
            )}
          </Text>
        )}
        {save.isError && <Alert role="alert">{t("offlineRecordFailed")}</Alert>}
      </Stack>
    </form>
  );
}
