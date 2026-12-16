// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Group,
  NativeSelect,
  Paper,
  Radio,
  Stack,
  Text,
  Textarea,
  Title,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, useRef } from "react";
import { useTranslation } from "react-i18next";
import type {
  DutyBrief,
  DutyDocument,
  DutyInput,
  DutyView,
  GuardSetup,
} from "./api.schema";
import {
  guardDenied,
  guardStatus,
  requestId,
  type GuardRequest,
} from "./guard-client";
import { GuardFeedback } from "./guard-admin";

export function DutyEntry({
  scope,
  request,
  available,
  mobile = false,
}: {
  scope: string;
  request: GuardRequest;
  available: boolean;
  mobile?: boolean;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(!mobile);
  const setup = useQuery({
    queryKey: ["guard", scope, "duty-setup"],
    gcTime: 0,
    retry: false,
    enabled: open && available,
    refetchInterval: 15000,
    networkMode: "always",
    queryFn: () => request<GuardSetup>("setup"),
  });
  if (!open)
    return (
      <Button onClick={() => setOpen(true)} disabled={!available}>
        {t("dutyStart")}
      </Button>
    );
  if (guardDenied(setup.error) || !setup.data)
    return setup.error ? (
      <GuardFeedback error={setup.error} />
    ) : (
      <Text role="status">{t("loading")}</Text>
    );
  if (!(Number(setup.data.dutyPermissions) & 1))
    return <Text>{t("guardRevalidate")}</Text>;
  const ready = available && setup.isSuccess;
  return (
    <Stack>
      <Title order={2}>{t("dutyStart")}</Title>
      {!ready && <Alert role="status">{t("guardRevalidate")}</Alert>}
      <div hidden={!ready}>
        <DutyPanel
          key={setup.data.membershipId}
          scope={scope}
          request={request}
          setup={setup.data}
        />
      </div>
    </Stack>
  );
}

function DutyPanel({
  setup,
  scope,
  request,
}: {
  setup: GuardSetup;
  scope: string;
  request: GuardRequest;
}) {
  const { t } = useTranslation();
  const books = setup.books.filter((b) => !b.archived);
  const [selection, select] = useState("");
  const book =
    books.find((b) => b.id === selection)?.id ??
    (books.length === 1 ? books[0]!.id : "");
  return (
    <Stack>
      {books.length > 1 && (
        <NativeSelect
          label={t("dutyBook")}
          value={book}
          onChange={(event) => select(event.currentTarget.value)}
          data={[
            { value: "", label: t("guardChoose") },
            ...books.map((b) => ({
              value: b.id,
              label: b.general ? t("guardGeneral") : b.name,
            })),
          ]}
        />
      )}
      {(book || !books.length) && (
        <DutyForm
          key={book}
          book={book || null}
          scope={scope}
          request={request}
          rights={Number(setup.dutyPermissions)}
        />
      )}
    </Stack>
  );
}

function Brief({ brief }: { brief: DutyBrief }) {
  const { t } = useTranslation();
  return (
    <Stack gap="xs">
      <Text fw={700}>
        {[brief.company, brief.site, brief.book].filter(Boolean).join(" · ")}
      </Text>
      <Title order={3} size="h4">
        {t("dutyMatters")}
      </Title>
      {!brief.sources.length && <Text>{t("dutyEmpty")}</Text>}
      {brief.sources.map((s) => (
        <Text key={s.entry}>
          {s.title} · {s.occurred}
        </Text>
      ))}
    </Stack>
  );
}

function Receipt({ document }: { document: DutyDocument }) {
  const { t, i18n } = useTranslation();
  // Preserve the recorded civil time even if time zone rules later change.
  const local = document.localTime;
  const offset = local.endsWith("Z") ? "+00:00" : local.slice(-6);
  const civil = new Date(local.slice(0, 19) + "Z");
  const stamp = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: "medium",
    timeStyle: "medium",
    timeZone: "UTC",
  }).format(civil);
  return (
    <Paper p="sm" withBorder>
      <Text fw={700}>
        {t(
          document.statement.decision === "accepted"
            ? "dutyAccepted"
            : "dutyRefused",
        )}{" "}
        · <time dateTime={local}>{stamp}</time>
      </Text>
      <Text size="sm">
        <span style={{ whiteSpace: "nowrap" }}>UTC{offset}</span> ·{" "}
        {document.brief.zone}
      </Text>
      <Text>{document.statement.note}</Text>
      <details>
        <summary>{t("dutyReceipt")}</summary>
        <Text size="sm" style={{ overflowWrap: "anywhere" }}>
          {local}
        </Text>
        <Brief brief={document.brief} />
        <Text size="sm" style={{ overflowWrap: "anywhere" }}>
          {document.id}
        </Text>
      </details>
    </Paper>
  );
}

function DutyForm({
  scope,
  book,
  request,
  rights,
}: {
  scope: string;
  book: string | null;
  request: GuardRequest;
  rights: number;
}) {
  const { t, i18n } = useTranslation();
  const [pages, setPages] = useState<string[]>([]);
  const before = pages.at(-1) ?? null;
  const view = useQuery({
    queryKey: ["guard", scope, "duty", book, rights, before],
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
    networkMode: "always",
    queryFn: () => request<DutyView>("duty-view", { book, before }),
  });
  const [note, setNote] = useState("");
  const [decision, decide] = useState("");
  const [review, setReview] = useState<DutyInput | null>(null);
  const [receipt, setReceipt] = useState<DutyDocument | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const confirmation = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (receipt) confirmation.current?.focus();
  }, [receipt]);
  function clear() {
    setReview(null);
    decide("");
    setNote("");
    setError(null);
  }
  async function confirm(statement: DutyInput) {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    try {
      const result = await request<DutyDocument>("duty", statement);
      clear();
      setReceipt(result);
      void view.refetch();
    } catch (e) {
      const failure = e as Error;
      setError(failure);
      if (guardStatus(failure) === 409) {
        setReview(null);
        void view.refetch();
      }
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  if (view.isError || guardDenied(error))
    return <GuardFeedback error={view.error ?? error} />;
  if (!view.data) return <Text role="status">{t("loading")}</Text>;
  const { brief, asOf, history, revision } = view.data;
  const stale = review && review.revision !== revision;
  return (
    <Stack>
      {receipt && (
        <Alert
          ref={confirmation}
          tabIndex={-1}
          role="status"
          aria-label={t("dutySaved")}
          title={t("dutySaved")}
        >
          <Receipt document={receipt} />
        </Alert>
      )}
      <Brief brief={brief} />
      <Text size="sm">
        {t("dutyAsOf", {
          time:
            new Date(asOf).toLocaleString(i18n.language, {
              timeZone: brief.zone,
            }) +
            " " +
            brief.zone,
        })}
      </Text>
      {Boolean(rights & 2) && (
        <>
          {(stale || guardStatusOrZero(error) === 409) && (
            <Alert role="alert">{t("dutyChanged")}</Alert>
          )}
          {error && guardStatus(error) !== 409 && (
            <Alert role="alert">{t("dutyRetry")}</Alert>
          )}
          {review ? (
            <Paper p="md" withBorder>
              <Stack>
                <Text>{review.note}</Text>
                <Text fw={700}>
                  {t(
                    review.decision === "accepted"
                      ? "dutyAccept"
                      : "dutyRefuse",
                  )}
                </Text>
                <Text>{t("dutyScope")}</Text>
                <Group>
                  <Button
                    loading={busy}
                    disabled={!!stale && !error}
                    onClick={() => void confirm(review)}
                  >
                    {t("dutyConfirm")}
                  </Button>
                  <Button
                    variant="light"
                    disabled={busy || !!error}
                    onClick={() => setReview(null)}
                  >
                    {t("dutyEdit")}
                  </Button>
                </Group>
              </Stack>
            </Paper>
          ) : (
            <>
              <Textarea
                autosize
                minRows={2}
                maxLength={2000}
                label={t("dutyNote")}
                value={note}
                onChange={(e) => setNote(e.currentTarget.value)}
              />
              <Radio.Group
                value={decision}
                onChange={decide}
                label={t("dutyStart")}
                required
              >
                <Stack mt="xs">
                  <Radio value="accepted" label={t("dutyAccept")} />
                  <Radio value="refused" label={t("dutyRefuse")} />
                </Stack>
              </Radio.Group>
              <Button
                disabled={!decision}
                onClick={() => {
                  setReceipt(null);
                  setError(null);
                  setReview({
                    requestId: requestId(),
                    book,
                    revision,
                    decision,
                    note: note || null,
                    confirmed: true,
                  });
                }}
              >
                {t("dutyReview")}
              </Button>
            </>
          )}
          <Button
            variant="subtle"
            disabled={busy || !!(review && error)}
            onClick={clear}
          >
            {t("dutyCancel")}
          </Button>
        </>
      )}
      <Title order={3}>{t("dutyHistory")}</Title>
      <Group>
        {before && (
          <Button variant="light" onClick={() => setPages(pages.slice(0, -1))}>
            {t("guardPrevious")}
          </Button>
        )}
        {view.data.next && (
          <Button
            variant="light"
            onClick={() => setPages([...pages, view.data.next!])}
          >
            {t("guardNext")}
          </Button>
        )}
      </Group>
      {history
        .filter((d) => d.id !== receipt?.id)
        .map((d) => (
          <Receipt key={d.id} document={d} />
        ))}
    </Stack>
  );
}
function guardStatusOrZero(error: Error | null) {
  return error ? guardStatus(error) : 0;
}
