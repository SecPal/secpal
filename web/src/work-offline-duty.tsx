// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Group,
  NativeSelect,
  Radio,
  Stack,
  Text,
  Textarea,
  Title,
} from "@mantine/core";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { DutyBrief, DutyInput } from "./api.schema";
import { Brief, type DutyDraft } from "./duty";

export type LocalDeclaration = { statement: DutyInput; active: string[] };
export type DutySnapshot = {
  prepared: number;
  validForMillis: number;
  areas: { book?: string | null; brief: DutyBrief; revision?: string | null }[];
  draft?: DutyDraft;
  pending: { requestId: string; decision: string; state: string }[];
};

export function OfflineDuty({
  data,
  until,
  refresh,
  save,
}: {
  data: DutySnapshot;
  until: number;
  refresh: () => Promise<unknown>;
  save: (value: LocalDeclaration) => Promise<unknown>;
}) {
  const { t, i18n } = useTranslation();
  const [open, setOpen] = useState(!!data.draft);
  const [selection, select] = useState(data.draft?.book ?? "");
  const [note, setNote] = useState(data.draft?.note ?? "");
  const [decision, decide] = useState(data.draft?.decision ?? "");
  const [review, setReview] = useState<LocalDeclaration>();
  const [saved, setSaved] = useState<string>();
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const submitting = useRef(false);
  const receipt = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (saved) receipt.current?.focus();
  }, [saved]);
  useEffect(() => {
    const next = () => {
      setChecking(true);
      if (!document.hidden) void refresh().finally(() => setChecking(false));
    };
    const timer = window.setTimeout(
      next,
      Math.max(1, until - performance.now()),
    );
    document.addEventListener("visibilitychange", next);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", next);
    };
  }, [until, refresh]);
  if (!open)
    return <Button onClick={() => setOpen(true)}>{t("dutyStart")}</Button>;
  const area =
    data.areas.length === 1
      ? data.areas[0]
      : data.areas.find((a) => a.book === selection);
  const active = area?.brief.notices?.map((n) => n.id) ?? [];
  const stale =
    review &&
    (review.statement.revision !== area?.revision ||
      review.active.join() !== active.join());
  const expired = checking || performance.now() >= until;
  function reset() {
    decide("");
    setNote("");
    setReview(undefined);
    setFailed(false);
  }
  async function confirm(value: LocalDeclaration) {
    if (
      submitting.current ||
      document.hidden ||
      checking ||
      performance.now() >= until ||
      stale
    )
      return;
    submitting.current = true;
    setBusy(true);
    try {
      await save(value);
      reset();
      setSaved(value.statement.decision);
      await refresh();
    } catch {
      setFailed(true);
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  return (
    <Stack>
      <Title order={3}>{t("dutyStart")}</Title>
      {saved && (
        <Alert role="status" ref={receipt} tabIndex={-1} title={t("dutyLocal")}>
          {t(saved === "accepted" ? "dutyAccepted" : "dutyRefused")}
        </Alert>
      )}
      <Alert>{t("dutyOffline")}</Alert>
      {data.pending.map((item) => (
        <Text key={item.requestId}>
          {t(item.decision === "accepted" ? "dutyAccepted" : "dutyRefused")} ·{" "}
          {t(item.state === "pending" ? "dutyLocal" : "dutyHeld")}
        </Text>
      ))}
      {expired ? (
        <Text role="status">{t("dutyUpdating")}</Text>
      ) : (
        <>
          {data.areas.length > 1 && (
            <NativeSelect
              label={t("dutyBook")}
              disabled={!!(review || decision || note)}
              value={selection}
              data={[
                { label: t("guardChoose"), value: "" },
                ...data.areas.map((a) => ({
                  value: a.book ?? "",
                  label: a.brief.book ?? t("dutySiteWide"),
                })),
              ]}
              onChange={(event) => select(event.currentTarget.value)}
            />
          )}
          {(!data.areas.length || (area && !area.revision)) && (
            <Alert role="alert">{t("dutyLimit")}</Alert>
          )}
          {area?.revision && (
            <>
              <Text>
                {t("dutyPrepared")} ·{" "}
                {new Date(data.prepared).toLocaleString(i18n.language, {
                  timeZone: area.brief.zone,
                })}{" "}
                · {area.brief.zone}
              </Text>
              <Brief brief={area.brief} />
              {stale && <Alert role="alert">{t("dutyChanged")}</Alert>}
              {failed && <Alert role="alert">{t("dutyStorage")}</Alert>}
              {review ? (
                <Stack>
                  <Text>{review.statement.note}</Text>
                  <Text fw={700}>
                    {t(decision === "accepted" ? "dutyAccept" : "dutyRefuse")}
                  </Text>
                  <Text>{t("dutyScope")}</Text>
                  <Group>
                    <Button
                      loading={busy}
                      disabled={!!stale}
                      onClick={() => void confirm(review)}
                    >
                      {t("dutyConfirm")}
                    </Button>
                    <Button
                      variant="light"
                      disabled={busy || (failed && !stale)}
                      onClick={() => {
                        setFailed(false);
                        setReview(undefined);
                      }}
                    >
                      {t("dutyEdit")}
                    </Button>
                  </Group>
                </Stack>
              ) : (
                <>
                  <Textarea
                    label={t("dutyNote")}
                    value={note}
                    maxLength={2000}
                    onChange={(event) => setNote(event.currentTarget.value)}
                  />
                  <Radio.Group
                    label={t("dutyStart")}
                    required
                    value={decision}
                    onChange={decide}
                  >
                    <Stack mt="xs">
                      <Radio value="accepted" label={t("dutyAccept")} />
                      <Radio value="refused" label={t("dutyRefuse")} />
                    </Stack>
                  </Radio.Group>
                  <Button
                    disabled={!decision}
                    onClick={() => {
                      if (!area.revision || performance.now() >= until) return;
                      setSaved(undefined);
                      setReview({
                        statement: {
                          requestId: crypto.randomUUID(),
                          book: area.book ?? null,
                          revision: area.revision,
                          note: note || null,
                          decision,
                          confirmed: true,
                        },
                        active,
                      });
                    }}
                  >
                    {t("dutyReview")}
                  </Button>
                </>
              )}
              <Button
                variant="subtle"
                disabled={busy || failed}
                onClick={reset}
              >
                {t("dutyCancel")}
              </Button>
            </>
          )}
        </>
      )}
    </Stack>
  );
}
