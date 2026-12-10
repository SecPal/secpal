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
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { components } from "./api.schema";

type Guard = components["schemas"];
export type OfflineStatus = {
  ready?: boolean;
  nfcReady?: boolean;
  sessionId?: string;
};
export type OfflineSnapshot = {
  siteName: string;
  timeZone: string;
  books: Guard["GuardBook"][];
  templates: Guard["GuardTemplate"][];
  entries: (Pick<
    Guard["GuardEntry"],
    "id" | "bookId" | "occurredAt" | "content"
  > & { pending?: boolean })[];
  pending: {
    requestId: string;
    state: "pending" | "held" | "withheld" | "clarification";
  }[];
};
export type OfflineRecord = {
  bookId: string;
  templateVersion: string;
  title: string;
  notes: string;
  occurredAt?: string;
};

export const offlineMessages = {
  en: {
    offlineSignIn: "Sign in offline",
    offlineNoAuthority:
      "Offline work is unavailable. Connect to refresh this device’s approval.",
    offlineBook: "Offline guard logbook",
    offlineSaved: "Saved on this device. Waiting for server confirmation.",
    offlinePending: "Your entries awaiting confirmation",
    offlineEntryPending: "Awaiting server confirmation",
    offlineHeld: "Your protected entries awaiting transfer for review",
    offlineWithheld: "Your entries received for authorized review",
    offlineClarification: "Your entries requiring clarification",
    offlineEnded: "Offline access ended. Sign in again to continue.",
    offlineRecord: "Save on this device",
    offlineEventTitle: "Event",
    offlineNotes: "Notes",
    offlineEventTime: "Earlier event time (optional, device time zone)",
    offlineCategory: "Category",
    offlineWhichBook: "Logbook",
  },
  de: {
    offlineSignIn: "Offline anmelden",
    offlineNoAuthority:
      "Offline-Arbeit ist nicht verfügbar. Stelle eine Verbindung her, um die Gerätefreigabe zu aktualisieren.",
    offlineBook: "Offline-Wachbuch",
    offlineSaved: "Auf diesem Gerät gespeichert. Serverbestätigung steht aus.",
    offlinePending: "Deine Einträge ohne Serverbestätigung",
    offlineEntryPending: "Serverbestätigung steht aus",
    offlineHeld:
      "Deine geschützten Einträge warten auf Übertragung zur Prüfung",
    offlineWithheld:
      "Deine Einträge sind zur autorisierten Prüfung eingegangen",
    offlineClarification: "Zu deinen Einträgen ist eine Klärung erforderlich",
    offlineEnded: "Der Offline-Zugriff ist beendet. Melde dich erneut an.",
    offlineRecord: "Auf diesem Gerät speichern",
    offlineEventTitle: "Ereignis",
    offlineNotes: "Notizen",
    offlineEventTime: "Frühere Ereigniszeit (optional, Gerätezeitzone)",
    offlineCategory: "Kategorie",
    offlineWhichBook: "Wachbuch",
  },
};

export function OfflineLogbook({
  sessionId,
  read,
  record,
  signOut,
}: {
  sessionId: string;
  read: () => Promise<OfflineSnapshot>;
  record: (input: OfflineRecord) => Promise<unknown>;
  signOut: () => void;
}) {
  const { t, i18n } = useTranslation();
  const snapshot = useQuery({
    networkMode: "always",
    queryKey: ["offline-logbook", sessionId],
    queryFn: async ({ signal }) => {
      const current = await read();
      signal.throwIfAborted();
      return current;
    },
  });
  const [book, setBook] = useState("");
  const [template, setTemplate] = useState("");
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [eventTime, setEventTime] = useState("");
  const bookId = book || snapshot.data?.books[0]?.id || "";
  const templateVersion =
    template || snapshot.data?.templates[0]?.version || "";
  const save = useMutation({
    networkMode: "always",
    mutationFn: () =>
      record({
        bookId,
        templateVersion,
        title,
        notes,
        occurredAt: eventTime ? new Date(eventTime).toISOString() : undefined,
      }),
    onSuccess: () => {
      setTitle("");
      setNotes("");
      setEventTime("");
      void snapshot.refetch();
    },
  });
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
          {pending > 0 && (
            <Text>
              {t("offlinePending")} ({pending})
            </Text>
          )}
          {snapshot.data.entries.map((entry) => (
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
              {entry.content.notes && <Text>{entry.content.notes}</Text>}
            </Stack>
          ))}
          {bookId && templateVersion && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (!save.isPending && title.trim()) save.mutate();
              }}
            >
              <Stack>
                <NativeSelect
                  label={t("offlineWhichBook")}
                  value={bookId}
                  onChange={(event) => setBook(event.currentTarget.value)}
                  data={snapshot.data.books.map((item) => ({
                    value: item.id,
                    label: item.name,
                  }))}
                />
                <NativeSelect
                  label={t("offlineCategory")}
                  value={templateVersion}
                  onChange={(event) => setTemplate(event.currentTarget.value)}
                  data={snapshot.data.templates.map((item) => ({
                    value: item.version,
                    label:
                      (i18n.language.startsWith("de")
                        ? item.form.label.de
                        : item.form.label.en) || item.form.label.original,
                  }))}
                />
                <TextInput
                  label={t("offlineEventTitle")}
                  value={title}
                  onChange={(event) => setTitle(event.currentTarget.value)}
                  maxLength={160}
                  required
                />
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
                <Button type="submit" loading={save.isPending}>
                  {t("offlineRecord")}
                </Button>
                {save.isSuccess && (
                  <Text role="status">{t("offlineSaved")}</Text>
                )}
                {save.isError && <Alert role="alert">{t("workFailed")}</Alert>}
              </Stack>
            </form>
          )}
        </>
      )}
    </Stack>
  );
}
