// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  NativeSelect,
  Paper,
  Stack,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { DutyGroup, DutyPeriod, DutySchedule } from "./api.schema";
import {
  guardReasonMatches,
  guardStatus,
  requestId,
  type GuardRequest,
} from "./guard-client";
import { GuardFeedback } from "./guard-admin";

const purposes = [
  "all",
  "declaration",
  "notice",
  "photo",
  "report",
  "movement",
  "proof",
];
function validDays(text: string) {
  return /^[1-9]\d{0,4}$/.test(text) && Number(text) <= 36500;
}

export function DutyRetention({
  request,
  scope,
  book,
  rights,
  stamp,
}: {
  request: GuardRequest;
  scope: string;
  book: string | null;
  rights: number;
  stamp: (value: string) => string;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [company, setCompany] = useState(false);
  const [purpose, setPurpose] = useState("declaration");
  const [days, setDays] = useState("");
  const [inherit, setInherit] = useState(false);
  const [erase, setErase] = useState<DutyGroup | null>(null);
  const [selected, select] = useState<DutyGroup | null>(null);
  const [reviewDays, setReviewDays] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const [error, setError] = useState<Error | null>(null);
  const [retry, setRetry] = useState<{
    operation: string;
    input: object;
  } | null>(null);
  const list = useQuery({
    queryKey: ["guard", scope, "duty-schedule", book, rights],
    enabled: open,
    gcTime: 0,
    retry: false,
    networkMode: "always",
    queryFn: () => request<DutySchedule>("duty-schedule", { book }),
  });
  const purposeLabel = (value: string) => t("period_" + value);
  const version = (p: DutyPeriod) =>
    t("periodVersion", {
      scope: t(p.company ? "periodCompany" : "periodSite"),
      purpose: purposeLabel(p.purpose),
      version: p.ordinal,
      days: p.days ?? t("periodInherit"),
    });
  const data = list.data;
  const previous = data?.periods.find(
    (p) => p.company === company && p.purpose === purpose,
  );
  const mayInherit = !company || purpose !== "all";
  const canHold = !!(rights & 4096) && !!(rights & 32);
  const active = selected?.holds.at(-1);
  function reset() {
    setErase(null);
    select(null);
    setReason("");
    setReviewDays("");
  }
  async function submit(operation: string, input: object) {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setError(null);
    try {
      await request(operation, input);
      setRetry(null);
      reset();
      setDays("");
      setInherit(false);
      await list.refetch();
    } catch (e) {
      const problem = e as Error;
      setError(problem);
      if (![400, 403, 404, 409, 422].includes(guardStatus(problem)))
        setRetry({ operation, input });
      else {
        setRetry(null);
        if (guardStatus(problem) !== 422) {
          reset();
          await list.refetch();
        }
      }
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t("periodTitle")}</summary>
      {open &&
        (list.error ? (
          <GuardFeedback error={list.error} />
        ) : !data ? (
          <Text>{t("loading")}</Text>
        ) : (
          <Stack gap="sm">
            {error && guardStatus(error) === 422 ? (
              <Alert color="red" role="alert">
                {t(
                  guardReasonMatches(error, "duty_photo_period")
                    ? "photoPeriodConflict"
                    : "periodConflict",
                )}
              </Alert>
            ) : (
              <GuardFeedback error={error} writing />
            )}
            {retry && (
              <Button
                disabled={busy}
                onClick={() => submit(retry.operation, retry.input)}
              >
                {t("guardRetry")}
              </Button>
            )}
            <fieldset
              disabled={busy || !!retry || list.isFetching}
              style={{ minWidth: 0, border: 0, padding: 0 }}
            >
              <Stack>
                {!!(rights & 128) && (
                  <Paper withBorder p="sm">
                    <Stack gap="xs">
                      <Text>{t("periodHelp")}</Text>
                      <Text>{t("photoPeriodHelp")}</Text>
                      {data.periods.map((p) => (
                        <Text key={p.version}>
                          {version(p)} · {stamp(p.effective)}
                        </Text>
                      ))}
                      {data.company && (
                        <Checkbox
                          label={t("periodCompany")}
                          checked={company}
                          onChange={(e) => {
                            setCompany(e.currentTarget.checked);
                            setDays("");
                            setInherit(false);
                          }}
                        />
                      )}
                      <NativeSelect
                        label={t("periodPurpose")}
                        value={purpose}
                        data={purposes.map((value) => ({
                          value,
                          label: purposeLabel(value),
                        }))}
                        onChange={(e) => {
                          setPurpose(e.currentTarget.value);
                          setDays("");
                          setInherit(false);
                        }}
                      />
                      {mayInherit && previous?.days && (
                        <Checkbox
                          label={t("periodInherit")}
                          checked={inherit}
                          onChange={(e) => setInherit(e.currentTarget.checked)}
                        />
                      )}
                      <TextInput
                        label={t("periodDays")}
                        disabled={inherit}
                        inputMode="numeric"
                        value={days}
                        onChange={(e) => setDays(e.currentTarget.value)}
                      />
                      <Button
                        disabled={
                          inherit
                            ? !mayInherit || !previous?.days
                            : !validDays(days)
                        }
                        onClick={() =>
                          submit("duty-period", {
                            requestId: requestId(),
                            company,
                            purpose,
                            previous: previous?.ordinal ?? 0,
                            days: inherit ? null : Number(days),
                          })
                        }
                      >
                        {t("periodApply")}
                      </Button>
                    </Stack>
                  </Paper>
                )}
                {data.groups.map((group) => {
                  const last = group.holds.at(-1);
                  const current = selected?.original === group.original;
                  return (
                    <Paper key={group.original} withBorder p="sm">
                      <Stack gap="xs">
                        <Text fw={700}>
                          {group.withheld && t("lifeCustody") + " · "}
                          {purposeLabel(group.deadlines[0]!.purpose)} ·{" "}
                          {stamp(group.started)} · {group.original.slice(-8)}
                        </Text>
                        {group.withheld && (
                          <Text>
                            {t(
                              group.latest
                                ? "lifeReviewed"
                                : "lifeReviewPending",
                            )}
                          </Text>
                        )}
                        {group.notice && (
                          <Text>
                            {t("lifeVersion", { number: group.notice.count })} ·{" "}
                            {stamp(group.notice.version)}
                            <br />
                            {t("life_" + group.notice.state)}{" "}
                            {group.notice.end && stamp(group.notice.end)}
                          </Text>
                        )}
                        <Text>
                          {group.latest
                            ? t("periodStart") + " · " + stamp(group.latest)
                            : t("lifeNotStarted")}
                        </Text>
                        {last?.reviewAt && (
                          <Alert color="orange">{t("lifeHeld")}</Alert>
                        )}
                        {group.awaitingReceipt && (
                          <Text>{t("lifeReceipt")}</Text>
                        )}
                        {group.stockPending && <Text>{t("lifeStock")}</Text>}
                        {group.disposal?.authorityPending && (
                          <Text>{t("lifeAuthority")}</Text>
                        )}
                        {group.deadlines.map((d) => (
                          <Text key={d.purpose}>
                            {purposeLabel(d.purpose)} ·{" "}
                            {d.period
                              ? version(d.period) +
                                (d.until ? " · " + stamp(d.until) : "")
                              : t("periodMissing")}
                          </Text>
                        ))}
                        {group.photosErased && (
                          <Text>
                            {t("dutyPhotosErased")} ·{" "}
                            {stamp(group.photosErased)}
                          </Text>
                        )}
                        {group.disposal?.photosOnly && (
                          <Text fw={700}>{t("erasePhotosOnly")}</Text>
                        )}
                        {group.holds.map((h) => (
                          <Text key={h.ordinal}>
                            {t(h.reviewAt ? "holdPlaced" : "holdReleased")} ·{" "}
                            {stamp(h.recorded)} {h.reason}{" "}
                            {h.reviewAt &&
                              " · " + t("holdReview") + " " + stamp(h.reviewAt)}
                          </Text>
                        ))}
                        {group.disposal?.pending &&
                          !group.notice &&
                          !group.awaitingReceipt &&
                          !group.stockPending && (
                            <Text>{t("erasePending")}</Text>
                          )}
                        {group.disposal?.ordered && (
                          <Alert role="status">{t("eraseRequested")}</Alert>
                        )}
                        {group.disposal?.revision &&
                          !group.disposal.ordered &&
                          !selected &&
                          (erase?.original === group.original ? (
                            <>
                              <Alert color="red">
                                {t(
                                  group.disposal.photosOnly
                                    ? "erasePhotoScope"
                                    : group.withheld
                                      ? "eraseCustody"
                                      : "eraseScope",
                                )}
                              </Alert>
                              <Button
                                color="red"
                                disabled={
                                  erase.disposal?.revision !==
                                  group.disposal.revision
                                }
                                onClick={() =>
                                  submit("duty-erasure", {
                                    requestId: requestId(),
                                    book,
                                    original: group.original,
                                    withheld: group.withheld,
                                    revision: erase.disposal!.revision,
                                    confirmed: true,
                                  })
                                }
                              >
                                {t(
                                  group.disposal.photosOnly
                                    ? "erasePhotoConfirm"
                                    : "eraseConfirm",
                                )}
                              </Button>
                              <Button variant="light" onClick={reset}>
                                {t("dutyCancel")}
                              </Button>
                            </>
                          ) : (
                            <Button
                              color="red"
                              variant="light"
                              disabled={!!erase}
                              onClick={() => setErase(group)}
                            >
                              {t(
                                group.disposal.photosOnly
                                  ? "erasePhotoRequest"
                                  : "eraseRequest",
                              )}
                            </Button>
                          ))}
                        {canHold && !current && !erase && (
                          <Button
                            variant="light"
                            disabled={!!selected}
                            onClick={() => select(group)}
                          >
                            {t(last?.reviewAt ? "holdRelease" : "holdPlace")}
                          </Button>
                        )}
                        {current && (
                          <>
                            <Alert>
                              {t(group.withheld ? "holdCustody" : "holdScope")}
                            </Alert>
                            {!active?.reviewAt && (
                              <TextInput
                                inputMode="numeric"
                                label={t("holdDays")}
                                value={reviewDays}
                                onChange={(e) =>
                                  setReviewDays(e.currentTarget.value)
                                }
                              />
                            )}
                            <Textarea
                              required
                              label={t("dutyReason")}
                              maxLength={500}
                              value={reason}
                              onChange={(e) => setReason(e.currentTarget.value)}
                            />
                            <Button
                              disabled={
                                !reason.trim() ||
                                (!active?.reviewAt && !validDays(reviewDays))
                              }
                              onClick={() =>
                                submit("duty-hold", {
                                  requestId: requestId(),
                                  book,
                                  original: group.original,
                                  withheld: group.withheld,
                                  previous: active?.ordinal ?? 0,
                                  reviewDays: active?.reviewAt
                                    ? null
                                    : Number(reviewDays),
                                  reason: reason.trim(),
                                })
                              }
                            >
                              {t(
                                active?.reviewAt
                                  ? "holdConfirmRelease"
                                  : "holdConfirm",
                              )}
                            </Button>
                            <Button variant="subtle" onClick={reset}>
                              {t("dutyCancel")}
                            </Button>
                          </>
                        )}
                      </Stack>
                    </Paper>
                  );
                })}
              </Stack>
            </fieldset>
          </Stack>
        ))}
    </details>
  );
}
