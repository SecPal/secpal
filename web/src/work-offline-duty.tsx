// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Radio,
  Stack,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { DutyBrief, DutyInput, DutyObservation } from "./api.schema";
import {
  CapturedGuardPhoto,
  DutyPhotoPicker,
  encodeGuardDraft,
  useGuardAttachmentAuthority,
  type GuardDraftFile,
} from "./guard-attachments";
import {
  DutyChecks,
  currentChecks,
  readyChecks,
  remapPhotos,
  type CheckDraft,
} from "./duty-checks";
import {
  DutyInventoryPanel,
  currentReadings,
  readyReadings,
  type StockReader,
  type Survey,
} from "./duty-inventory";
import {
  Brief,
  DeclarationOverview,
  DutyTime,
  useReviewFocus,
  type DutyDraft,
} from "./duty";

export type LocalDeclaration = {
  stockRevision?: string;
  statement: DutyInput;
  active: string[];
  observations: string[];
  outdatedNotices?: boolean;
  shared: boolean;
  attachments?: DutyDraft["attachments"];
};
export type DutySnapshot = {
  canDeclare?: boolean;
  canWriteNotice?: boolean;
  stockRevision?: string;
  photos?: boolean;
  share?: boolean;
  prepared: number;
  validForMillis: number;
  areas: {
    book?: string | null;
    brief: DutyBrief;
    provisional?: DutyObservation[];
    outdatedNotices?: boolean;
    revision?: string | null;
  }[];
  draft?: DutyDraft;
  pending: {
    requestId: string;
    decision: string;
    state: string;
    site?: string;
    book?: string;
    zone?: string;
    earliest?: number;
    latest?: number;
    photos?: number;
    shared?: boolean;
  }[];
};

function LocalReceipt({ item }: { item: DutySnapshot["pending"][number] }) {
  const { t } = useTranslation();
  const status =
    item.state === "pending"
      ? "dutyLocal"
      : item.state === "stored"
        ? "dutyStored"
        : item.state === "withheld"
          ? "dutyAwaitingReview"
          : item.state === "rejected"
            ? "dutyRejected"
            : "dutyHeld";
  return (
    <Stack gap="xs">
      <Text fw={700}>
        {t(
          item.decision === "notice"
            ? "dutyNoticeStored"
            : item.decision === "withdrawn"
              ? "dutyWithdrawalStored"
              : item.decision === "accepted"
                ? "dutyTakenOver"
                : "dutyTakeoverRefused",
        )}
      </Text>
      <Text>{t(status)}</Text>
      {item.site && (
        <Text>
          {item.site} · {item.book ?? t("dutySiteWide")}
        </Text>
      )}
      {item.zone && item.earliest != null && item.latest != null && (
        <Text>
          {t("dutyCapture")} ·{" "}
          <DutyTime
            iso={new Date(item.earliest).toISOString()}
            zone={item.zone}
          />{" "}
          –{" "}
          <DutyTime
            iso={new Date(item.latest).toISOString()}
            zone={item.zone}
          />
        </Text>
      )}
      {!!item.photos && (
        <Text>
          {t("dutyPhotos")} · {item.photos}
        </Text>
      )}
      {item.shared && <Text>{t("dutyShared")}</Text>}
      <Text size="sm" style={{ overflowWrap: "anywhere" }}>
        {t("dutyReceipt")} · {item.requestId}
      </Text>
    </Stack>
  );
}

export function OfflineDuty({
  reader,
  action,
  data,
  until,
  refresh,
  save,
}: {
  data: DutySnapshot;
  reader?: StockReader;
  action?: (item: string) => React.ReactNode;
  until: number;
  refresh: () => Promise<unknown>;
  save: (value: LocalDeclaration) => Promise<unknown>;
}) {
  const { t } = useTranslation();
  const [survey, setSurvey] = useState<Survey>(data.draft?.survey ?? {});
  useEffect(() => {
    if (!data.stockRevision) setSurvey({});
  }, [data.stockRevision]);
  const [checks, setChecks] = useState<CheckDraft>(data.draft?.checks ?? {});
  const [files, setFiles] = useState<GuardDraftFile[]>(
    () =>
      data.draft?.attachments?.map((f) => ({
        file: new Blob(
          [Uint8Array.from(atob(f.bytes), (b) => b.charCodeAt(0))],
          { type: "image/jpeg" },
        ),
        capturedAt: f.capturedAt,
        source: "captured",
      })) ?? [],
  );
  const upload = useGuardAttachmentAuthority(!!data.photos, true, true);
  const [pickerEpoch, resetPicker] = useState(0);
  const [open, setOpen] = useState(!!data.draft);
  const [selection, select] = useState(data.draft?.book ?? "");
  const [note, setNote] = useState(data.draft?.note ?? "");
  const [shared, setShared] = useState(false);
  const [target, setTarget] = useState(data.draft?.target);
  const [minutes, setMinutes] = useState(data.draft?.minutes ?? "");
  const [reason, setReason] = useState(data.draft?.reason ?? "");
  const [decision, decide] = useState(data.draft?.decision ?? "");
  const notice = decision === "notice" || decision === "withdrawn";
  const canWrite =
    !!data.canWriteNotice &&
    !decision &&
    !note &&
    !files.length &&
    !Object.keys(survey).length &&
    !Object.keys(checks).length;
  function changeNotice(action: string, id?: string, text = "") {
    reset();
    setSaved(undefined);
    decide(action);
    setTarget(id);
    setNote(text);
  }
  const [review, setReview] = useState<LocalDeclaration>();
  const focus = useReviewFocus(!!review);
  const [saved, setSaved] = useState<{ requestId: string; decision: string }>();
  const currentReceipt = data.pending.find(
    (p) => p.requestId === saved?.requestId,
  );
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
  // A local write can outlive the bridge reply. The authenticated queue
  // is the authority for whether this exact request was persisted.
  useEffect(() => {
    if (!failed || busy || !review) return;
    const { requestId, decision } = review.statement;
    if (
      data.pending.some(
        (p) => p.requestId === requestId && p.decision === decision,
      )
    ) {
      reset();
      setSaved({ requestId, decision });
    }
  }, [failed, busy, review, data.pending]);
  if (!open)
    return (
      <Stack gap="xs">
        <Button onClick={() => setOpen(true)}>{t("dutyStart")}</Button>
        {!!data.pending.length && performance.now() < until && (
          <Text role="status">
            {t("dutyQueue")} · {data.pending.length}
          </Text>
        )}
      </Stack>
    );
  const area =
    data.areas.length === 1
      ? data.areas[0]
      : data.areas.find((a) => a.book === selection);
  const answers = currentChecks(area?.brief, checks);
  const readings = currentReadings(area?.brief.stock, survey);
  const active = area?.brief.notices?.map((n) => n.id) ?? [];
  const observations = notice
    ? []
    : (area?.provisional?.map((o) =>
        o.action ? o.request + "/" + o.action : o.request,
      ) ?? []);
  const targetNotice = area?.brief.notices?.find((n) => n.id === target);
  const title =
    decision === "withdrawn"
      ? "dutyWithdraw"
      : target
        ? "dutyReplace"
        : "dutyNew";
  const lostRight = notice ? !data.canWriteNotice : data.canDeclare === false;
  const blocked =
    lostRight || (!!target && (!targetNotice || !!area?.outdatedNotices));
  const inactiveDraft =
    lostRight &&
    !!(
      decision ||
      note ||
      files.length ||
      Object.keys(checks).length ||
      Object.keys(survey).length
    );
  const showSaved =
    saved &&
    (["notice", "withdrawn"].includes(saved.decision)
      ? data.canWriteNotice
      : data.canDeclare !== false);
  const canShare = !!data.share && !!note.trim() && note.length <= 500;
  const stale =
    review &&
    (blocked ||
      (!notice && review.stockRevision !== data.stockRevision) ||
      review.statement.revision !== area?.revision ||
      !!review.outdatedNotices !== !!area?.outdatedNotices ||
      review.active.join() !== active.join() ||
      review.observations.join() !== observations.join() ||
      (review.shared && !canShare));
  const expired = checking || performance.now() >= until;
  function reset() {
    resetPicker((value) => value + 1);
    decide("");
    setTarget(undefined);
    setMinutes("");
    setReason("");
    setShared(false);
    setNote("");
    setChecks({});
    setSurvey({});
    setFiles([]);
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
      if (files.length) {
        if (!upload) return;
        const attachments = await encodeGuardDraft(files, upload);
        if (performance.now() >= until) return;
        await save({ ...value, attachments });
      } else await save(value);
      reset();
      setSaved({
        requestId: value.statement.requestId,
        decision: value.statement.decision,
      });
      await refresh();
    } catch {
      setFailed(true);
      await refresh();
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  return (
    <Stack>
      <Title order={3}>{t("dutyStart")}</Title>
      {showSaved && saved && !expired && (
        <Alert
          role="status"
          ref={receipt}
          tabIndex={-1}
          title={t("dutyReceipt")}
        >
          <LocalReceipt
            item={currentReceipt ?? { ...saved, state: "stored" }}
          />
        </Alert>
      )}
      <Alert>{t("dutyOffline")}</Alert>
      {!expired &&
        data.pending
          .filter((p) => p.requestId !== saved?.requestId)
          .map((item) => (
            <Alert key={item.requestId} title={t("dutyQueue")} role="group">
              <LocalReceipt item={item} />
            </Alert>
          ))}
      {expired ? (
        <Text role="status">{t("dutyUpdating")}</Text>
      ) : (
        <>
          {data.areas.length > 1 && (
            <NativeSelect
              label={t("dutyBook")}
              disabled={
                !!(
                  review ||
                  decision ||
                  note ||
                  files.length ||
                  Object.keys(survey).length ||
                  Object.keys(checks).length
                )
              }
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
                <DutyTime
                  iso={new Date(data.prepared).toISOString()}
                  zone={area.brief.zone}
                />
              </Text>
              {area.outdatedNotices && (
                <Alert role="alert">{t("dutyOutdatedNotices")}</Alert>
              )}
              <Brief
                prepared
                provisional={area.provisional}
                brief={area.brief}
                change={
                  canWrite && !area.outdatedNotices ? changeNotice : undefined
                }
              />
              {canWrite && (
                <Button variant="light" onClick={() => changeNotice("notice")}>
                  {t("dutyNew")}
                </Button>
              )}
              {notice && !lostRight && (
                <Alert title={t(title)}>
                  {t("dutyOfflineNotice")}
                  {targetNotice && (
                    <Text>
                      {t("dutyTarget")} · {targetNotice.text}
                    </Text>
                  )}
                </Alert>
              )}
              {blocked && !inactiveDraft && !!decision && (
                <Alert role="alert">{t("dutyChanged")}</Alert>
              )}
              {stale && review && !inactiveDraft && (
                <Alert role="alert">
                  <Text>{t("dutyChanged")}</Text>
                  {review.active.join() !== active.join() && (
                    <Text>{t("dutyActive")}</Text>
                  )}
                  {!notice && review.stockRevision !== data.stockRevision && (
                    <Text>{t("dutyStockChanges")}</Text>
                  )}
                  {review.statement.revision !== area.revision && (
                    <Text>{t("dutyBook")}</Text>
                  )}
                  {(review.observations.join() !== observations.join() ||
                    (review.shared && !canShare)) && (
                    <Text>{t("dutyObservationsChanged")}</Text>
                  )}
                </Alert>
              )}
              {failed && <Alert role="alert">{t("dutyStorage")}</Alert>}
              {inactiveDraft ? (
                <Alert role="alert">{t("dutyRightEnded")}</Alert>
              ) : review ? (
                <Stack>
                  <Title order={4} ref={focus.title} tabIndex={-1}>
                    {t(notice ? "dutyCheckNotice" : "dutySummary")}
                  </Title>
                  {!notice && !stale && (
                    <DeclarationOverview
                      offline
                      brief={area.brief}
                      statement={review.statement}
                    />
                  )}
                  {!stale && review.statement.checks && (
                    <DutyChecks
                      offline
                      brief={area.brief}
                      answers={review.statement.checks}
                    />
                  )}
                  {!notice && !stale && (
                    <DutyInventoryPanel
                      stock={area.brief.stock}
                      plan={area.brief.plan}
                      readings={review.statement.readings}
                    />
                  )}
                  {(notice || stale) && <Text>{review.statement.note}</Text>}
                  {review.statement.reason && (
                    <Text>
                      {t("dutyReason")} · {review.statement.reason}
                    </Text>
                  )}
                  {review.statement.minutes && (
                    <Text>
                      {t("dutyOfflineMinutes")} · {review.statement.minutes}
                    </Text>
                  )}
                  {review.shared && <Alert>{t("dutyShare")}</Alert>}
                  {files.map(({ file }, i) => (
                    <CapturedGuardPhoto
                      key={i}
                      file={file}
                      authority={upload}
                    />
                  ))}
                  {(notice || stale) && (
                    <Text fw={700}>
                      {t(
                        notice
                          ? title
                          : decision === "accepted"
                            ? "dutyAccept"
                            : "dutyRefuse",
                      )}
                    </Text>
                  )}
                  {!notice && <Text>{t("dutyScope")}</Text>}
                  <Group>
                    <Button
                      loading={busy}
                      disabled={!!stale}
                      onClick={() => void confirm(review)}
                    >
                      {t(notice ? "dutyConfirmNotice" : "dutyConfirm")}
                    </Button>
                    <Button
                      variant="light"
                      disabled={busy || (failed && !stale)}
                      onClick={() => {
                        focus.returning.current = true;
                        setFailed(false);
                        setReview(undefined);
                      }}
                    >
                      {t("dutyEdit")}
                    </Button>
                  </Group>
                </Stack>
              ) : notice ? (
                <Stack>
                  {decision === "notice" && (
                    <>
                      <Textarea
                        required
                        label={t("dutyNoticeText")}
                        maxLength={500}
                        value={note}
                        onChange={(e) => setNote(e.currentTarget.value)}
                      />
                      <TextInput
                        label={t("dutyOfflineMinutes")}
                        type="number"
                        min={1}
                        max={525600}
                        value={minutes}
                        onChange={(e) => setMinutes(e.currentTarget.value)}
                      />
                    </>
                  )}
                  {target && (
                    <Textarea
                      required
                      label={t("dutyReason")}
                      value={reason}
                      maxLength={500}
                      onChange={(e) => setReason(e.currentTarget.value)}
                    />
                  )}
                  <Button
                    ref={focus.trigger}
                    disabled={
                      blocked ||
                      (!!target && !reason.trim()) ||
                      (decision === "notice" && !note.trim()) ||
                      (!!minutes &&
                        (!/^\d+$/.test(minutes) ||
                          Number(minutes) < 1 ||
                          Number(minutes) > 525600))
                    }
                    onClick={() => {
                      if (
                        !area.revision ||
                        performance.now() >= until ||
                        blocked
                      )
                        return;
                      setReview({
                        statement: {
                          requestId: crypto.randomUUID(),
                          book: area.book ?? null,
                          revision: area.revision,
                          decision,
                          confirmed: true,
                          note: decision === "notice" ? note : null,
                          target,
                          reason: target ? reason : undefined,
                          minutes: minutes || undefined,
                        },
                        shared: false,
                        active,
                        observations: [],
                        outdatedNotices: area.outdatedNotices,
                      });
                    }}
                  >
                    {t("dutyCheckNotice")}
                  </Button>
                </Stack>
              ) : (
                data.canDeclare !== false && (
                  <>
                    <DutyChecks
                      offline
                      brief={area.brief}
                      answers={answers}
                      draft={checks}
                      change={setChecks}
                      files={files}
                    />
                    <DutyInventoryPanel
                      stock={area.brief.stock}
                      plan={area.brief.plan}
                      readings={readings}
                      reader={reader}
                      action={action}
                      edit={{ draft: survey, change: setSurvey }}
                    />
                    <Textarea
                      label={t("dutyNote")}
                      value={note}
                      maxLength={2000}
                      onChange={(event) => {
                        setShared(false);
                        setNote(event.currentTarget.value);
                      }}
                    />
                    {data.share && (
                      <Checkbox
                        label={t("dutyShare")}
                        disabled={!canShare}
                        checked={shared && canShare}
                        onChange={(event) =>
                          setShared(event.currentTarget.checked)
                        }
                      />
                    )}
                    {data.photos && (
                      <DutyPhotoPicker
                        key={pickerEpoch}
                        photoMode="offline"
                        files={files}
                        onChange={(next) => {
                          setChecks(remapPhotos(checks, files, next));
                          setFiles(next);
                        }}
                      />
                    )}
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
                      ref={focus.trigger}
                      disabled={
                        !decision ||
                        !readyChecks(area.brief, answers, checks) ||
                        !readyReadings(area.brief.stock, readings, survey)
                      }
                      onClick={() => {
                        if (!area.revision || performance.now() >= until)
                          return;
                        setSaved(undefined);
                        setReview({
                          statement: {
                            requestId: crypto.randomUUID(),
                            book: area.book ?? null,
                            revision: area.revision,
                            note: note || null,
                            decision,
                            confirmed: true,
                            ...(answers.length ? { checks: answers } : {}),
                            ...(readings.length ? { readings } : {}),
                          },
                          stockRevision: data.stockRevision,
                          active,
                          observations,
                          outdatedNotices: area.outdatedNotices,
                          shared: shared && canShare,
                        });
                      }}
                    >
                      {t("dutyReview")}
                    </Button>
                  </>
                )
              )}
              {(data.canDeclare !== false || notice || inactiveDraft) && (
                <Button
                  variant="subtle"
                  disabled={busy || (failed && !inactiveDraft)}
                  onClick={reset}
                >
                  {t("dutyCancel")}
                </Button>
              )}
            </>
          )}
        </>
      )}
    </Stack>
  );
}
