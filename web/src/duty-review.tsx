// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Paper,
  Radio,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { DutyHeld, DutyResolution, DutyReviewInput } from "./api.schema";
import { GuardFeedback } from "./guard-admin";
import {
  guardDenied,
  guardStatus,
  requestId,
  type GuardRequest,
} from "./guard-client";

function HeldCase({
  item,
  request,
  refresh,
}: {
  item: DutyHeld;
  request: GuardRequest;
  refresh: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [outcome, setOutcome] = useState("");
  const [reason, setReason] = useState("");
  const [result, setResult] = useState<DutyResolution | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<DutyReviewInput | null>(null);
  const sending = useRef(false);
  const [busy, setBusy] = useState(false);
  const resolution = item.resolution ?? result;
  const stamp = (iso: string) =>
    new Date(iso).toLocaleString(i18n.language, {
      timeZone: item.zone,
      timeZoneName: "longOffset",
    });
  const disposition = (value: string) =>
    t(value === "excluded" ? "heldExclude" : "heldRecheck");
  async function save() {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setError(null);
    const input = (pending.current ??= {
      requestId: requestId(),
      book: item.book,
      digest: item.digest,
      outcome,
      reason: reason.trim(),
    });
    try {
      setResult(await request<DutyResolution>("duty-review", input));
      pending.current = null;
    } catch (e) {
      const problem = e as Error;
      if (guardDenied(problem) || guardStatus(problem) === 409) refresh();
      if (guardStatus(problem) === 400) pending.current = null;
      setError(problem);
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  if (guardDenied(error)) return <GuardFeedback error={error} />;
  return (
    <Paper withBorder p="sm">
      <Stack gap="xs">
        <Text fw={700}>
          {t("heldServer")} ·{" "}
          {t(
            item.cause === "target-changed"
              ? "dutyTargetChanged"
              : item.cause === "capture-time"
                ? "heldClock"
                : item.cause === "expired"
                  ? "heldExpired"
                  : "heldAuthority",
          )}
        </Text>
        <Text>
          {t(
            item.decision === "corrected"
              ? "dutyCorrect"
              : item.decision === "supplemented"
                ? "dutySupplement"
                : item.decision === "cancelled"
                  ? "dutyCancelRecord"
                  : item.decision === "notice"
                    ? "dutyNoticeStored"
                    : item.decision === "withdrawn"
                      ? "dutyWithdrawalStored"
                      : item.decision === "accepted"
                        ? "heldAccepted"
                        : "heldRefused",
          )}
        </Text>
        <Text>
          {t("dutyCapture")} · {item.zone}
          <br />
          {stamp(item.earliest)} – {stamp(item.latest)}
        </Text>
        <Text>
          {t("heldUntil")} · {stamp(item.expires)}
        </Text>
        <Text>
          {t("heldReceived")} · {stamp(item.received)}
        </Text>
        <details>
          <summary>{t("heldReference")}</summary>
          <Text style={{ overflowWrap: "anywhere" }}>{item.digest}</Text>
        </details>
        {resolution ? (
          <Alert role="status" title={disposition(resolution.outcome)}>
            {resolution.reason} · {stamp(resolution.recorded)}
          </Alert>
        ) : (
          <>
            <Radio.Group
              label={t("heldDecision")}
              value={outcome}
              onChange={setOutcome}
            >
              <Stack gap="sm" mt="xs">
                {["excluded", "recheck"].map((value) => (
                  <Radio
                    key={value}
                    value={value}
                    disabled={!!pending.current}
                    size="md"
                    styles={{
                      body: { alignItems: "center" },
                      labelWrapper: { flex: 1 },
                      label: {
                        display: "flex",
                        alignItems: "center",
                        minHeight: 48,
                        cursor: "pointer",
                      },
                    }}
                    label={disposition(value)}
                  />
                ))}
              </Stack>
            </Radio.Group>
            <Textarea
              label={t("dutyReason")}
              value={reason}
              onChange={(e) => setReason(e.currentTarget.value)}
              maxLength={500}
              required
              disabled={!!pending.current}
            />
            <GuardFeedback error={error} writing />
            <Button
              onClick={save}
              disabled={!outcome || !reason.trim() || busy}
            >
              {t(error && pending.current ? "guardRetry" : "heldSave")}
            </Button>
          </>
        )}
      </Stack>
    </Paper>
  );
}

export function DutyReviews({
  request,
  book,
  scope,
}: {
  request: GuardRequest;
  book: string | null;
  scope: string;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const list = useQuery({
    queryKey: ["guard", scope, "duty-held", book],
    enabled: open,
    gcTime: 0,
    retry: false,
    networkMode: "always",
    refetchInterval: 15000,
    queryFn: () => request<DutyHeld[]>("duty-held", { book }),
  });
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t("heldTitle")}</summary>
      {open && (
        <Stack>
          <Alert>{t("heldBoundary")}</Alert>
          {list.error ? (
            <GuardFeedback error={list.error} />
          ) : !list.data ? (
            <Text>{t("loading")}</Text>
          ) : !list.data.length ? (
            <Text>{t("heldNone")}</Text>
          ) : (
            list.data.map((item) => (
              <HeldCase
                key={item.digest}
                item={item}
                request={request}
                refresh={() => void list.refetch()}
              />
            ))
          )}
        </Stack>
      )}
    </details>
  );
}
