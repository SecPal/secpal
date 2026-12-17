// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Group,
  Loader,
  NativeSelect,
  Paper,
  Radio,
  Stack,
  Text,
  Textarea,
  TextInput,
  Title,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect, useState, useRef } from "react";
import { useTranslation } from "react-i18next";
import type {
  DutyBrief,
  DutyDocument,
  DutyInput,
  DutyObservation,
  DutyPlanInput,
  DutyReportStatus,
  DutyStockReview,
  DutySource,
  DutySourceDetail,
  DutyView,
  GuardSetup,
} from "./api.schema";
import {
  guardDenied,
  guardLabel,
  guardStatus,
  offlineSignInIssue,
  requestId,
  type GuardRequest,
} from "./guard-client";
import {
  CapturedGuardPhoto,
  DutyPhotoPicker,
  encodeGuardDraft,
  useGuardAttachmentAuthority,
  type GuardDraftFile,
} from "./guard-attachments";
import {
  DutyChecks,
  PlanEditor,
  currentChecks,
  checklistReview,
  readyChecks,
  remapPhotos,
  type CheckDraft,
} from "./duty-checks";
import { DutyRetention } from "./duty-retention";
import { DutyReviews } from "./duty-review";
import { DutyChanges } from "./duty-change";
import {
  DutyInventoryPanel,
  currentReadings,
  inventoryReview,
  readyReadings,
  type Survey,
} from "./duty-inventory";
import { EquipmentPanel, type View } from "./equipment";
import type { EquipmentNfc } from "./equipment-scan";
import type { ReceiptStop } from "./equipment-receipt";
import { ContentView } from "./guard-logbook";
import { GuardFeedback } from "./guard-admin";
const labels: Record<string, string> = {
  accepted: "dutyAccepted",
  refused: "dutyRefused",
  notice: "dutyNotice",
  withdrawn: "dutyWithdrawn",
  corrected: "dutyCorrect",
  supplemented: "dutySupplement",
  cancelled: "dutyCancelRecord",
};

export type DutyDraft = {
  book: string | null;
  decision: string;
  note: string;
  target?: string;
  reason?: string;
  minutes?: string;
  checks?: CheckDraft;
  survey?: Survey;
  attachments?: Awaited<ReturnType<typeof encodeGuardDraft>>;
};
type ResumeDuty = (draft: DutyDraft) => Promise<void>;
export function DutyEntry({
  scope,
  request,
  available,
  mobile = false,
  stockDevice,
  resume,
  proofControl,
}: {
  scope: string;
  request: GuardRequest;
  available: boolean;
  mobile?: boolean;
  stockDevice?: { nfc: EquipmentNfc; onReceiptStop: ReceiptStop };
  resume?: ResumeDuty;
  proofControl?: ReactNode;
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
      <DutyPanel
        mobile={mobile}
        ready={ready}
        stockDevice={stockDevice}
        resume={resume}
        key={setup.data.membershipId}
        scope={scope}
        request={request}
        setup={setup.data}
        proofControl={proofControl}
      />
    </Stack>
  );
}

function DutyPanel({
  setup,
  ready,
  mobile,
  stockDevice,
  resume,
  proofControl,
  scope,
  request,
}: {
  setup: GuardSetup;
  ready: boolean;
  mobile: boolean;
  stockDevice?: { nfc: EquipmentNfc; onReceiptStop: ReceiptStop };
  resume?: ResumeDuty;
  proofControl?: ReactNode;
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
      {ready && books.length > 1 && (
        <NativeSelect
          label={t("dutyBook")}
          value={book}
          onChange={(event) => select(event.currentTarget.value)}
          data={[
            { value: "", label: t("guardChoose") },
            ...books.map((b) => ({
              value: b.id,
              label: b.name || t("guardGeneral"),
            })),
          ]}
        />
      )}
      {(book || !books.length) && (
        <DutyForm
          mobile={mobile}
          ready={ready}
          stockDevice={stockDevice}
          resume={resume}
          key={book}
          book={book || null}
          scope={scope}
          request={request}
          books={setup.books}
          templates={setup.templates}
          rights={Number(setup.dutyPermissions)}
          proofControl={proofControl}
          verified={setup.criticalHardwareVerified}
        />
      )}
    </Stack>
  );
}

function Area({ brief, overview }: { brief: DutyBrief; overview?: boolean }) {
  const { t } = useTranslation();
  return (
    <Text fw={700}>
      {overview && t("dutyAreaSummary") + " · "}
      {[brief.company, brief.site, brief.book ?? t("dutySiteWide")].join(" · ")}
    </Text>
  );
}

export function DeclarationOverview({
  brief,
  statement,
  offline = false,
}: {
  brief: DutyBrief;
  statement: DutyInput;
  offline?: boolean;
}) {
  const { t } = useTranslation();
  const answers = statement.checks ?? [];
  const checks = checklistReview(brief.plan?.points ?? [], answers);
  const stock =
    brief.stock && inventoryReview(brief.stock, brief.plan, statement.readings);
  const stockMissing =
    stock?.scope.reduce((n, group) => n + group.missing.length, 0) ?? 0;
  const journals = answers.filter((a) => a.journal && !a.movement);
  const reports = answers.filter((a) => a.report);
  const urgent = answers.some(
    (a, i) =>
      a.state === "exception" &&
      !a.source &&
      brief.plan?.points[i]?.report?.urgent,
  );
  return (
    <Stack gap="xs" role="region" aria-label={t("dutyOverview")}>
      <Text fw={700}>
        {t(statement.decision === "accepted" ? "dutyAccept" : "dutyRefuse")}
      </Text>
      <Area brief={brief} overview />
      {offline && <Text fw={600}>{t("dutyAwaitSync")}</Text>}
      {(checks.missing.length > 0 || stockMissing > 0) && (
        <Text fw={700}>{t("dutyRequirementsOpen")}</Text>
      )}
      {answers.length > 0 && (
        <Text>
          {t("dutyCheckSummary", {
            total: answers.length,
            required: checks.required,
            missing: checks.unchecked,
            optional: checks.optional,
            photos: checks.photos,
            defects: answers.filter((a) => a.state === "exception").length,
          })}
        </Text>
      )}
      {stock &&
        (stock.scope.length > 0 ||
          stock.open.length > 0 ||
          !!statement.readings?.length) && (
          <Text>
            {t("dutyStockSummary", {
              missing: stockMissing,
              total: stock.scope.reduce(
                (n, group) => n + group.targets.length,
                0,
              ),
              observations: statement.readings?.length ?? 0,
              open: stock.open.length,
            })}
          </Text>
        )}
      {(journals.length > 0 || reports.length > 0) && (
        <Text>
          {t("dutyFollowSummary", {
            entries: journals.filter((a) => a.journal === "entry").length,
            matters: journals.filter((a) => a.journal === "matter").length,
            reports: reports.length,
          })}
        </Text>
      )}
      {answers.some((a) => a.journal && a.movement) && (
        <Text>{t("dutyBookingAwait")}</Text>
      )}
      {urgent && <Text fw={700}>{t("dutyImmediate")}</Text>}
      {statement.note && <Text>{statement.note}</Text>}
    </Stack>
  );
}

export function useReviewFocus(reviewing: boolean) {
  const title = useRef<HTMLHeadingElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const returning = useRef(false);
  useEffect(() => {
    if (reviewing) title.current?.focus();
    else if (returning.current) trigger.current?.focus();
    returning.current = false;
  }, [reviewing]);
  return { title, trigger, returning };
}

export function DutyTime({ iso, zone }: { iso: string; zone: string }) {
  const { i18n } = useTranslation();
  const instant = new Date(iso);
  const offset = new Intl.DateTimeFormat("en", {
    timeZone: zone,
    timeZoneName: "longOffset",
  })
    .formatToParts(instant)
    .find((p) => p.type === "timeZoneName")!
    .value.slice(3);
  return (
    <time dateTime={iso}>
      {instant.toLocaleString(i18n.language, { timeZone: zone })}{" "}
      <span style={{ whiteSpace: "nowrap" }}>UTC{offset || "+00:00"}</span> ·{" "}
      {zone}
    </time>
  );
}

function LocalChanges({
  rows,
  zone,
  historical,
  linked = false,
}: {
  rows: DutyObservation[];
  zone: string;
  historical: boolean;
  linked?: boolean;
}) {
  const { t } = useTranslation();
  if (!rows.length) return null;
  const competing = rows.some(
    (r) =>
      r.target &&
      rows.some((other) => other !== r && other.target === r.target),
  );
  return (
    <Alert
      color="orange"
      title={t(historical ? "dutyProvisional" : "dutyLocalChanges")}
    >
      {linked && <Text fw={700}>{t("dutyDisputed")}</Text>}
      {competing && <Text fw={700}>{t("dutyCompeting")}</Text>}
      {rows.map((o) => (
        <Stack key={o.request} gap={0} mt="xs">
          {o.action && (
            <Text fw={600}>
              {t(
                o.action === "withdrawn"
                  ? "dutyLocalWithdrawal"
                  : o.action === "lapsed"
                    ? "dutyLocalElapsed"
                    : o.target
                      ? "dutyLocalCorrection"
                      : "dutyLocalNew",
              )}
            </Text>
          )}
          {o.text && <Text>{o.text}</Text>}
          {o.until && (
            <Text>
              {t("dutyUntil")} · <DutyTime iso={o.until} zone={zone} />
            </Text>
          )}
        </Stack>
      ))}
    </Alert>
  );
}

function SourceRow({
  source,
  details,
  briefZone,
}: {
  source: DutySource;
  briefZone: string;
  details?: (s: DutySource) => Promise<DutySourceDetail>;
}) {
  const { t, i18n } = useTranslation();
  const [detail, show] = useState<DutySourceDetail>();
  const pending = useRef(false);
  const [loading, wait] = useState(false);
  const [failed, fail] = useState(false);
  const category =
    source.category && guardLabel(source.category, i18n.language);
  return (
    <Stack gap={4}>
      <Text>
        {category && <strong>{category} · </strong>}
        {source.title} · <DutyTime iso={source.occurred} zone={briefZone} />
      </Text>
      {details && (
        <Group>
          <Button
            size="xs"
            variant="subtle"
            aria-busy={loading}
            aria-expanded={!!detail}
            rightSection={loading ? <Loader size="xs" /> : undefined}
            onClick={async () => {
              if (pending.current) return;
              if (detail) return show(undefined);
              pending.current = true;
              wait(true);
              fail(false);
              try {
                show(await details(source));
              } catch {
                fail(true);
              } finally {
                pending.current = false;
                wait(false);
              }
            }}
          >
            {t(detail ? "dutyHideSource" : "dutyReadSource")}
          </Button>
        </Group>
      )}
      {failed && <Alert role="alert">{t("dutySourceUnavailable")}</Alert>}
      {detail &&
        (detail.content.notes || detail.form.fields.length ? (
          <ContentView form={detail.form} content={detail.content} />
        ) : (
          <Text>{t("dutyNoDetails")}</Text>
        ))}
    </Stack>
  );
}

export function Brief({
  brief,
  historical = false,
  provisional,
  prepared = false,
  details,
  change,
}: {
  brief: DutyBrief;
  provisional?: DutyObservation[] | null;
  prepared?: boolean;
  details?: (s: DutySource) => Promise<DutySourceDetail>;
  historical?: boolean;
  change?: (action: string, id: string, text?: string) => void;
}) {
  const { t } = useTranslation();
  const matters = brief.sources.filter((s) => !s.standalone && !s.parent);
  const events = brief.sources.filter((s) => s.standalone);
  const children = new Map<string, DutySource[]>();
  for (const s of brief.sources) {
    if (!s.parent) continue;
    if (!children.has(s.parent)) children.set(s.parent, []);
    children.get(s.parent)!.push(s);
  }
  const source = (s: DutySource) => (
    <SourceRow
      key={s.version}
      source={s}
      briefZone={brief.zone}
      details={details}
    />
  );
  return (
    <Stack gap="xs">
      <Area brief={brief} />
      <LocalChanges
        rows={(provisional ?? []).filter(
          (o) => !o.target || !brief.notices?.some((n) => n.id === o.target),
        )}
        zone={brief.zone}
        historical={historical}
      />
      {Boolean(brief.notices?.length) && (
        <>
          <Title order={3} size="h4">
            {t(
              historical
                ? "dutyRecordedNotices"
                : prepared
                  ? "dutyPreparedNotices"
                  : "dutyActive",
            )}
          </Title>
          {brief.notices?.map((n) => (
            <Stack key={n.id} gap="xs">
              <Text>
                {n.text}{" "}
                {n.until && (
                  <>
                    · {t("dutyUntil")}{" "}
                    <DutyTime iso={n.until} zone={brief.zone} />
                  </>
                )}
              </Text>
              <LocalChanges
                linked
                rows={(provisional ?? []).filter((o) => o.target === n.id)}
                zone={brief.zone}
                historical={historical}
              />
              {change && (
                <Group>
                  <Button
                    variant="subtle"
                    onClick={() => change("notice", n.id, n.text)}
                  >
                    {t("dutyReplace")}
                  </Button>
                  <Button
                    variant="subtle"
                    onClick={() => change("withdrawn", n.id)}
                  >
                    {t("dutyWithdraw")}
                  </Button>
                </Group>
              )}
            </Stack>
          ))}
        </>
      )}
      <Title order={3} size="h4">
        {t("dutyMatters")}
      </Title>
      {!matters.length && <Text>{t("dutyEmpty")}</Text>}
      {matters.map((s) => (
        <Paper
          withBorder
          p="xs"
          key={s.entry}
          role="group"
          aria-label={s.title}
        >
          {source(s)}
          {children.has(s.entry) && (
            <Stack gap="xs" ps="sm" mt="xs">
              <Text fw={600}>{t("dutyContributions")}</Text>
              {children.get(s.entry)!.map(source)}
            </Stack>
          )}
        </Paper>
      ))}
      {events.length > 0 && (
        <>
          <Title order={3} size="h4">
            {t("dutyStandalone")}
          </Title>
          {events.map(source)}
        </>
      )}
      {prepared && brief.sources.length > 0 && (
        <Text size="sm">{t("dutySourceOffline")}</Text>
      )}
    </Stack>
  );
}

function RecordedTime({ local, zone }: { local: string; zone: string }) {
  const { i18n } = useTranslation();
  // Preserve the recorded civil time even if time zone rules later change.
  const offset = local.endsWith("Z") ? "+00:00" : local.slice(-6);
  const civil = new Date(local.slice(0, 19) + "Z");
  const stamp = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: "medium",
    timeStyle: "medium",
    timeZone: "UTC",
  }).format(civil);
  return (
    <>
      <time dateTime={local}>{stamp}</time>
      <Text size="sm" component="span" display="block">
        <span style={{ whiteSpace: "nowrap" }}>UTC{offset}</span> · {zone}
      </Text>
    </>
  );
}
export function Receipt({
  document,
  linked,
  reviews,
}: {
  document: DutyDocument;
  linked?: boolean;
  reviews?: DutyStockReview[];
}) {
  const { t, i18n } = useTranslation();
  const interval = (iso: string) =>
    new Date(iso).toLocaleString(i18n.language, {
      timeZone: document.brief.zone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      fractionalSecondDigits: 3,
      timeZoneName: "longOffset",
    });
  return (
    <Paper p="sm" withBorder>
      <Text fw={700}>
        {t(labels[document.statement.decision]!)} ·{" "}
        {document.capture && t("dutyServerTime") + " · "}
        <RecordedTime local={document.localTime} zone={document.brief.zone} />
      </Text>
      {document.capture && (
        <Stack gap={0}>
          {document.capture.outdatedNotices && (
            <Alert>{t("dutyRecordedOutdated")}</Alert>
          )}
          {document.capture.shared && <Text>{t("dutyShared")}</Text>}
          <Text fw={700}>{t("dutyCapture")}</Text>
          <time dateTime={document.capture.earliest}>
            {interval(document.capture.earliest)}
          </time>
          <time dateTime={document.capture.latest}>
            {interval(document.capture.latest)}
          </time>
          <Text>{document.brief.zone}</Text>
          <Text>
            {t("dutyPrepared")} · {interval(document.capture.prepared)}
          </Text>
        </Stack>
      )}
      <Area brief={document.brief} />
      {document.origin && (
        <Text>
          {t("dutyOriginal")} · {t(labels[document.origin.decision]!)} ·{" "}
          <RecordedTime
            local={document.origin.localTime}
            zone={document.brief.zone}
          />
        </Text>
      )}
      {document.statement.checks && (
        <DutyChecks
          brief={document.brief}
          answers={document.statement.checks}
          posted={document.journal ?? []}
        />
      )}
      {!document.origin && (
        <DutyInventoryPanel
          linked={linked}
          reviews={reviews?.filter((v) => v.declaration === document.id)}
          stock={document.brief.stock}
          plan={document.brief.plan}
          readings={document.statement.readings}
        />
      )}
      <Text>{document.statement.note}</Text>
      {document.statement.reason && (
        <Text>
          {t("dutyReason")} · {document.statement.reason}
        </Text>
      )}
      {document.statement.target && (
        <Text size="sm" style={{ overflowWrap: "anywhere" }}>
          {t("dutyTarget")} · {document.statement.target}
        </Text>
      )}
      <details>
        <summary>{t("dutyReceipt")}</summary>
        <Text size="sm" style={{ overflowWrap: "anywhere" }}>
          {document.localTime}
        </Text>
        {!["notice", "withdrawn"].includes(document.statement.decision) && (
          <>
            <Text fw={700}>{t("dutyOriginalBrief")}</Text>
            <Brief
              brief={document.brief}
              historical
              provisional={document.capture?.provisional}
            />
          </>
        )}
        <Text size="sm" style={{ overflowWrap: "anywhere" }}>
          {document.id}
        </Text>
      </details>
    </Paper>
  );
}

function DutyForm({
  scope,
  ready,
  mobile,
  stockDevice,
  resume,
  book,
  request,
  rights,
  books,
  templates,
  proofControl,
  verified,
}: {
  scope: string;
  book: string | null;
  request: GuardRequest;
  rights: number;
  books: GuardSetup["books"];
  templates: GuardSetup["templates"];
  proofControl?: ReactNode;
  verified: boolean;
  ready: boolean;
  mobile: boolean;
  stockDevice?: { nfc: EquipmentNfc; onReceiptStop: ReceiptStop };
  resume?: ResumeDuty;
}) {
  const { t, i18n } = useTranslation();
  const [priorArea, setPriorArea] = useState("");
  const archives = books.filter((b) => b.archived);
  const retentionCases = !!(rights & 32) && !!(rights & (4096 | 8192));
  const retention = Boolean(proofControl && (rights & 128 || retentionCases));
  const canReview = Boolean(proofControl && (rights & 2080) === 2080);
  const allowPrior =
    (canReview ||
      (retention && retentionCases) ||
      !!(rights & (8 | 256 | 512 | 1024))) &&
    (!!book || archives.length > 0);
  const prior = allowPrior ? priorArea : "";
  const [pages, setPages] = useState<string[]>([]);
  const before = pages.at(-1) ?? null;
  const generation = useRef(0);
  const savingPlan = useRef(false);
  const [applyingPlan, setApplyingPlan] = useState(false);
  const [requiredGeneration, requireGeneration] = useState(0);
  const [survey, setSurvey] = useState<Survey>({});
  const [checks, setChecks] = useState<CheckDraft>({});
  const [files, setFiles] = useState<GuardDraftFile[]>([]);
  const upload = useGuardAttachmentAuthority(ready);
  const transfer = useGuardAttachmentAuthority(!!resume, true, true);
  const [switching, setSwitching] = useState(false);
  const [switchError, setSwitchError] = useState<string>();
  const view = useQuery({
    enabled: ready,
    queryKey: ["guard", scope, "duty", book, rights, before, prior],
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
    networkMode: "always",
    queryFn: async () => {
      // The server sample lies inside the round trip. Stop using the view
      // at the earliest possible expiry, independently of the wall clock.
      const epoch = generation.current;
      const start = performance.now();
      const data = await request<DutyView>("duty-view", {
        book,
        before,
        ...(prior
          ? { priorTasks: { book: prior === "site" ? null : prior } }
          : {}),
      });
      const until = (data.brief.notices ?? []).reduce(
        (end, n) => (n.until ? Math.min(end, Date.parse(n.until)) : end),
        Infinity,
      );
      return {
        ...data,
        epoch,
        deadline: start + (until - Date.parse(data.asOf)),
      };
    },
  });
  const { data: snapshot, refetch } = view;
  const stock = useQuery({
    queryKey: ["equipment", scope],
    gcTime: 0,
    retry: false,
    enabled: ready && !!snapshot?.brief.stock,
    queryFn: () => request<View>("equipment"),
  });
  useEffect(() => {
    function invalidate() {
      requireGeneration(++generation.current);
    }
    function resume() {
      invalidate();
      if (!document.hidden) void refetch();
    }
    document.addEventListener("visibilitychange", resume);
    window.addEventListener("pagehide", invalidate);
    window.addEventListener("pageshow", resume);
    return () => {
      document.removeEventListener("visibilitychange", resume);
      window.removeEventListener("pagehide", invalidate);
      window.removeEventListener("pageshow", resume);
    };
  }, [refetch]);
  useEffect(() => {
    if (
      !ready ||
      !snapshot ||
      document.hidden ||
      view.isError ||
      savingPlan.current
    )
      return;
    if (snapshot.epoch !== requiredGeneration) {
      // An initial request already in flight at resume can be deduplicated.
      if (!view.isFetching) void refetch();
      return;
    }
    if (!Number.isFinite(snapshot.deadline)) return;
    let timer: number;
    function expire(deadline: number) {
      const remaining = deadline - performance.now();
      if (remaining > 0) {
        timer = window.setTimeout(
          () => expire(deadline),
          Math.min(remaining, 2147483647),
        );
        return;
      }
      requireGeneration(++generation.current);
      if (!document.hidden) void refetch();
    }
    expire(snapshot.deadline);
    return () => window.clearTimeout(timer);
  }, [
    ready,
    snapshot,
    requiredGeneration,
    applyingPlan,
    refetch,
    view.isError,
    view.isFetching,
  ]);
  async function applyPlan(plan: DutyPlanInput) {
    if (savingPlan.current || !current()) throw new Error();
    savingPlan.current = true;
    setApplyingPlan(true);
    try {
      await request("duty-plans", plan);
    } finally {
      // Only a read started after this write can authorize another review.
      // Keep the draft in this form while the old check controls are hidden.
      requireGeneration(++generation.current);
      try {
        await refetch({ cancelRefetch: true, throwOnError: true });
      } finally {
        savingPlan.current = false;
        setApplyingPlan(false);
      }
    }
  }
  function current() {
    return (
      !savingPlan.current &&
      ready &&
      !document.hidden &&
      snapshot?.epoch === generation.current &&
      performance.now() < snapshot.deadline
    );
  }
  const [original, setOriginal] = useState<DutyDocument | null>(null);
  const [target, setTarget] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState("");
  const [note, setNote] = useState("");
  const [decision, decide] = useState("");
  const [review, setReview] = useState<DutyInput | null>(null);
  const focus = useReviewFocus(!!review);
  const [basis, setBasis] = useState<{
    brief: DutyBrief;
    revision: string;
  } | null>(null);
  const [savedReceipt, setReceipt] = useState<DutyDocument | null>(null);
  const stockDenied = snapshot?.stockAccess === false;
  const receipt =
    stockDenied && savedReceipt?.brief.stock ? null : savedReceipt;
  const [error, setError] = useState<Error | null>(null);
  const reportRequests = useRef(new Map<string, string>());
  const [reportError, setReportError] = useState("");
  const [postingError, setPostingError] = useState("");
  useEffect(() => {
    if (!stockDenied) return;
    if (savedReceipt?.brief.stock) setReceipt(null);
    if (original?.brief.stock) clear();
    setBasis((previous) => (previous?.brief.stock ? null : previous));
    setSurvey({});
  }, [stockDenied, savedReceipt, original]);
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const confirmationScope = useRef<HTMLDivElement>(null);
  const confirmation = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (receipt) confirmation.current?.focus();
  }, [receipt]);
  const [pickerEpoch, resetPicker] = useState(0);
  function clear() {
    resetPicker((value) => value + 1);
    setChecks({});
    setSurvey({});
    setFiles([]);
    setReview(null);
    setBasis(null);
    decide("");
    setNote("");
    setTarget(null);
    setOriginal(null);
    setReason("");
    setMinutes("");
    setError(null);
  }
  async function confirm(statement: DutyInput) {
    if (sending.current || !current()) return;
    sending.current = true;
    setBusy(true);
    try {
      let result: DutyDocument;
      if (files.length) {
        if (!upload) return;
        const attachments = await encodeGuardDraft(files, upload);
        if (!current()) return;
        result = await request<DutyDocument>("duty-with-attachments", {
          statement,
          attachments,
        });
      } else result = await request<DutyDocument>("duty", statement);
      clear();
      setReceipt(result);
      void view.refetch();
    } catch (e) {
      const failure = e as Error;
      setError(failure);
      if (
        guardStatus(failure) === 409 ||
        [400, 422].includes(guardStatus(failure))
      ) {
        setReview(null);
        requireGeneration(++generation.current);
        void view.refetch();
      }
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  const notice = decision === "notice" || decision === "withdrawn";
  if (!ready) {
    if (
      guardDenied(view.error) ||
      guardDenied(error) ||
      !resume ||
      !(rights & (notice ? 4 : 2))
    )
      return null;
    if (busy || (review && error))
      return <Alert role="status">{t("dutyUncertain")}</Alert>;
    if (original || (target && !notice)) return null;
    return (
      <Stack>
        {switchError && <Alert role="alert">{t(switchError)}</Alert>}
        <Button
          loading={switching}
          onClick={async () => {
            setSwitching(true);
            setSwitchError(undefined);
            try {
              if (files.length && !transfer) return;
              const attachments = files.length
                ? await encodeGuardDraft(files, transfer!)
                : undefined;
              await resume(
                notice
                  ? {
                      book,
                      decision,
                      note,
                      target: target ?? undefined,
                      reason,
                      minutes,
                    }
                  : { book, decision, note, attachments, checks, survey },
              );
            } catch (error) {
              setSwitchError(offlineSignInIssue(error) ?? "dutySwitchFailed");
            } finally {
              setSwitching(false);
            }
          }}
        >
          {t("dutySwitch")}
        </Button>
      </Stack>
    );
  }
  if (stockDenied && original?.brief.stock)
    return <Text role="status">{t("dutyUpdating")}</Text>;
  if (view.isError || guardDenied(error))
    return <GuardFeedback error={view.error ?? error} />;
  if (!view.data) return <Text role="status">{t("loading")}</Text>;
  const { brief, asOf, history, revision } = view.data;
  const answers = currentChecks(brief, checks);
  const readings = currentReadings(brief.stock, survey);
  const started =
    Object.keys(checks).length > 0 || Object.keys(survey).length > 0;
  const updating = !current();
  const stale = review && !original && review.revision !== revision;
  const amend = ["corrected", "supplemented", "cancelled"].includes(decision);
  const hasText = decision !== "withdrawn" && decision !== "cancelled";
  const reference =
    !updating && brief.notices?.find((n) => n.id === target)?.text;
  const editing = notice || amend;
  function change(action: string, id: string | null, text = "") {
    clear();
    setReceipt(null);
    decide(action);
    setTarget(id);
    setNote(text);
  }
  const canNotice =
    !updating &&
    !review &&
    !decision &&
    !note &&
    !files.length &&
    !started &&
    Boolean(rights & 4);
  const exportAllowed = Boolean(proofControl && (rights & 96) === 96);
  const queue = view.data.journalQueue;
  const staffed = (kind: string) =>
    kind === "matter" ? queue?.matters : queue?.entries;
  const [stampLanguage, stampZone] = [i18n.language, brief.zone] as const;
  const localTime = (iso: string) =>
    new Date(iso).toLocaleString(stampLanguage, {
      timeZone: stampZone,
      timeZoneName: "longOffset",
    });
  async function postJournal(declaration: string, point: string) {
    if (sending.current || !current()) return;
    sending.current = true;
    setBusy(true);
    try {
      await request("duty-journal", { declaration, point });
      setPostingError("");
      await refetch();
    } catch {
      setPostingError(declaration + point);
      await refetch();
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  const reports = view.data.reports;
  const reportLabels: Record<string, string> = {
    pending: "reportPending",
    failed: "reportFailed",
    delivered: "reportDelivered",
    acknowledged: "reportAcknowledged",
  };
  async function actOnReport(status: DutyReportStatus, acknowledge: boolean) {
    if (sending.current || !current()) return;
    sending.current = true;
    setBusy(true);
    const { declaration, point } = status;
    const key = declaration + point + acknowledge;
    const id = reportRequests.current.get(key) ?? requestId();
    reportRequests.current.set(key, id);
    try {
      await request("duty-report", {
        declaration,
        point,
        requestId: id,
        acknowledge,
      });
      reportRequests.current.delete(key);
      setReportError("");
      await refetch({ throwOnError: true });
    } catch {
      setReportError(key);
      await refetch();
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  function actions(d: DutyDocument) {
    const cancelled = view.data?.cancelled?.includes(d.id);
    const erased = view.data?.photoClosures?.find(
      (c) => c.declaration === d.id,
    );
    const receipts =
      reports?.receipts?.filter((r) => r.declaration === d.id) ?? [];
    return (
      <Group>
        {cancelled && <Text fw={600}>{t("reportCancelled")}</Text>}
        {!updating && receipts.length > 0 && (
          <details>
            <summary>{t("reportProof")}</summary>
            {receipts.map((r, i) => (
              <Text key={i}>
                {d.brief.plan?.points.find((p) => p.id === r.point)?.label} ·{" "}
                {t(reportLabels[r.state]!)} · {localTime(r.recorded)} ·{" "}
                {stampZone}
              </Text>
            ))}
          </details>
        )}
        {!updating &&
          reports?.personal
            .filter((r) => r.declaration === d.id)
            .map((r) => (
              <Stack gap={0} key={"report" + r.point}>
                <Text fw={600}>
                  {t("reportCurrent")} ·{" "}
                  {d.brief.plan?.points.find((p) => p.id === r.point)?.label}
                </Text>
                <Text>
                  {t(reportLabels[r.state]!)} · {localTime(r.recorded)} ·{" "}
                  {stampZone}
                </Text>
                {!!(rights & 2) &&
                  ["pending", "failed"].includes(r.state) &&
                  !reports.senders && <Text>{t("reportNoSender")}</Text>}
                {!!(rights & 2) &&
                  r.state !== "acknowledged" &&
                  !reports.recipients && <Text>{t("reportNoRecipient")}</Text>}
              </Stack>
            ))}
        {d.statement.checks
          ?.filter(
            (c) => c.journal && !d.journal?.some((p) => p.point === c.point),
          )
          .map((check) => {
            const posted = view.data?.posted?.find(
              (p) => p.declaration === d.id && p.point === check.point,
            );
            const point = d.brief.plan?.points.find(
              (p) => p.id === check.point,
            );
            return (
              <Stack key={check.point} gap="xs">
                {posted ? (
                  <Text>
                    {point?.label} ·{" "}
                    {t(posted.movement ? "dutyMatched" : "journalLater")}{" "}
                    {localTime(posted.posted)} · {stampZone}
                  </Text>
                ) : (
                  !cancelled &&
                  !!(rights & 2) &&
                  !review && (
                    <Button
                      variant="light"
                      disabled={busy || updating}
                      onClick={() => void postJournal(d.id, check.point)}
                    >
                      {t(check.movement ? "dutyMatch" : "journalPost", {
                        point: point?.label,
                      })}
                    </Button>
                  )
                )}
                {!cancelled &&
                  !!(rights & 2) &&
                  !posted &&
                  check.journal &&
                  !(check.movement
                    ? queue?.movements
                    : staffed(check.journal)) && (
                    <Alert>{t("journalUnstaffed")}</Alert>
                  )}
                {!posted && postingError === d.id + check.point && (
                  <Alert role="alert">{t("journalError")}</Alert>
                )}
              </Stack>
            );
          })}
        {erased && (
          <Text>
            {t("dutyPhotosErased")} ·{" "}
            <DutyTime iso={erased.erased} zone={d.brief.zone} />
          </Text>
        )}
        {!erased &&
          !!(rights & 32) &&
          d.photos?.map((photo, index) => (
            <DutyPhoto
              key={photo.id}
              request={request}
              declaration={d.id}
              photo={photo.id}
              index={index}
            />
          ))}
        {exportAllowed && verified && (
          <Button variant="light" onClick={() => void download(d.id)}>
            {t("dutyProof")}
          </Button>
        )}
        {!review &&
          !files.length &&
          !started &&
          !note &&
          !decision &&
          Boolean(rights & 16) &&
          ["accepted", "refused"].includes(d.statement.decision) && (
            <Button
              variant="light"
              onClick={() => {
                change("corrected", d.id);
                setOriginal(d);
                confirmationScope.current?.focus();
              }}
            >
              {t("dutyChange")}
            </Button>
          )}
      </Group>
    );
  }
  async function download(id: string) {
    const session = confirmationScope.current;
    try {
      const data = await request("duty-proof", { id });
      if (!session?.isConnected) return;
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([JSON.stringify(data)], { type: "application/json" }),
      );
      link.download = "secpal-duty-evidence.json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (e) {
      setError(e as Error);
    }
  }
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
          <Receipt
            document={receipt}
            reviews={view.data?.stockReviews}
            linked={view.data?.linkedStock?.includes(receipt.id)}
          />
          {actions(receipt)}
        </Alert>
      )}
      {allowPrior && !review && (
        <NativeSelect
          label={t("dutyTaskScope")}
          disabled={
            busy ||
            updating ||
            started ||
            !!decision ||
            !!note ||
            files.length > 0
          }
          data={[
            { value: "", label: t("dutyTaskCurrent") },
            ...(book ? [{ value: "site", label: t("dutyTaskSite") }] : []),
            ...archives.map((b) => ({
              value: b.id,
              label: t("dutyTaskArchive", { name: b.name }),
            })),
          ]}
          value={prior}
          onChange={(e) => setPriorArea(e.currentTarget.value)}
        />
      )}
      {prior && !review && <Alert>{t("dutyTaskIndependent")}</Alert>}
      {!updating &&
        !review &&
        reports &&
        [false, true].map((incoming) => {
          const tasks = incoming ? reports.incoming : reports.outgoing;
          const name = t(incoming ? "reportIncoming" : "reportOutgoing");
          return (
            tasks.length > 0 && (
              <Stack key={name} role="region" aria-label={name}>
                <Title order={3}>{name}</Title>
                {tasks.map(
                  ({
                    status,
                    book,
                    label,
                    observation,
                    rule,
                    created,
                    cancelled,
                  }) => {
                    const key = status.declaration + status.point + incoming;
                    return (
                      <Paper p="sm" key={key} withBorder>
                        <Stack gap="xs">
                          <Text fw={700}>
                            {book ?? t("dutySiteWide")} · {label}
                          </Text>
                          <Text>{rule.purpose}</Text>
                          {rule.urgent && <Alert>{t("reportUrgent")}</Alert>}
                          <Text>
                            {t("reportCreatedAt")} · {localTime(created)} ·{" "}
                            {stampZone}
                          </Text>
                          {cancelled && <Alert>{t("reportCancelled")}</Alert>}
                          {incoming && <Text>{observation}</Text>}
                          <Text role="status">
                            {t(reportLabels[status.state]!)} ·{" "}
                            {localTime(status.recorded)} · {stampZone}
                          </Text>
                          {!reports.recipients && (
                            <Alert>{t("reportNoRecipient")}</Alert>
                          )}
                          {reportError === key && (
                            <Alert role="alert">{t("reportError")}</Alert>
                          )}
                          <Button
                            disabled={busy}
                            onClick={() => void actOnReport(status, incoming)}
                          >
                            {t(incoming ? "reportConfirm" : "reportSend")}
                          </Button>
                        </Stack>
                      </Paper>
                    );
                  },
                )}
              </Stack>
            )
          );
        })}
      {reports?.unstaffed && !updating && <Alert>{t("reportUnstaffed")}</Alert>}
      {queue?.unstaffed && !updating && <Alert>{t("journalUncovered")}</Alert>}
      {!updating && !review && queue?.tasks?.length > 0 && (
        <Stack role="region" aria-label={t("journalTasks")}>
          <Title order={3}>{t("journalTasks")}</Title>
          {queue.tasks.map(
            ({
              target,
              label,
              observation,
              book,
              rule,
              received,
              earliest,
              latest,
              matchMovement,
              ready,
            }) => (
              <Paper key={target.declaration + target.point} withBorder p="sm">
                <Text fw={700}>
                  {book ?? t("dutySiteWide")} · {label}
                </Text>
                <Text>
                  {rule.label} ·{" "}
                  {t(rule.kind === "matter" ? "journalMatter" : "journalEntry")}
                </Text>
                <Text>{observation}</Text>
                {earliest && latest && (
                  <Text>
                    {t("dutyCapture")} · {localTime(earliest)} –{" "}
                    {localTime(latest)}
                  </Text>
                )}
                <Text>
                  {t("dutyServerTime")} · {localTime(received)} · {stampZone}
                </Text>
                {matchMovement && <Text>{t("dutyBookingAwait")}</Text>}
                {ready ? (
                  <Button
                    disabled={busy}
                    onClick={() =>
                      void postJournal(target.declaration, target.point)
                    }
                  >
                    {t(matchMovement ? "dutyMatch" : "journalPost", {
                      point: label,
                    })}
                  </Button>
                ) : (
                  <Alert>{t("journalBlocked")}</Alert>
                )}
                {postingError === target.declaration + target.point && (
                  <Alert role="alert">{t("journalError")}</Alert>
                )}
              </Paper>
            ),
          )}
        </Stack>
      )}
      <div ref={confirmationScope} tabIndex={-1}>
        {original ? (
          <Stack gap="xs">
            <Title order={3}>{t("dutyOriginal")}</Title>
            <Receipt
              document={original}
              reviews={view.data?.stockReviews}
              linked={view.data?.linkedStock?.includes(original.id)}
            />
          </Stack>
        ) : updating ? (
          <Alert role="status">{t("dutyUpdating")}</Alert>
        ) : (
          <Brief
            brief={brief}
            change={canNotice ? change : undefined}
            details={
              book
                ? (s) =>
                    request<DutySourceDetail>("duty-source", {
                      book,
                      entry: s.entry,
                      version: s.version,
                    })
                : undefined
            }
          />
        )}
      </div>
      {view.data.plans &&
        !editing &&
        !review &&
        (!updating || applyingPlan) && (
          <PlanEditor
            plans={view.data.plans}
            templates={templates ?? []}
            book={book}
            routeCompany={view.data.routeCompanyReports}
            routeSite={!!(rights & 16384)}
            apply={applyPlan}
          />
        )}
      {canNotice && (
        <Group>
          <Button variant="light" onClick={() => change("notice", null)}>
            {t("dutyNew")}
          </Button>
        </Group>
      )}
      {stockDenied ? (
        <Text role="status">{t("dutyStockUnavailable")}</Text>
      ) : (
        view.data.stockHistory === false && (
          <Text role="status">{t("dutyHistoryUnavailable")}</Text>
        )
      )}
      {!original && !updating && (
        <Text size="sm">
          {t("dutyAsOf", {
            time: localTime(asOf) + " " + brief.zone,
          })}
        </Text>
      )}
      {(Boolean(rights & 2) || editing) && (
        <>
          {!updating &&
            (stale ||
              (basis && basis.revision !== revision) ||
              guardStatusOrZero(error) === 409) && (
              <DutyChanges previous={basis?.brief ?? null} current={brief} />
            )}
          {error && guardStatus(error) !== 409 && (
            <Alert role="alert">
              {t(
                [400, 422].includes(guardStatus(error))
                  ? "dutyPhotoInvalid"
                  : "dutyRetry",
              )}
            </Alert>
          )}
          {review ? (
            <Paper p="md" withBorder>
              <Stack>
                <Title order={3} ref={focus.title} tabIndex={-1}>
                  {t(notice ? "dutyCheckNotice" : "dutySummary")}
                </Title>
                {editing && (
                  <Text fw={700}>
                    {t(
                      notice
                        ? decision === "withdrawn"
                          ? "dutyWithdraw"
                          : target
                            ? "dutyReplace"
                            : "dutyNew"
                        : labels[decision]!,
                    )}
                  </Text>
                )}
                {reference && (
                  <Text>
                    {t("dutyTarget")} · {reference}
                  </Text>
                )}
                {!editing && !stale && (
                  <DeclarationOverview brief={brief} statement={review} />
                )}
                {!editing && !stale && review.checks && (
                  <DutyChecks
                    brief={brief}
                    reports={view.data.reports}
                    answers={review.checks}
                  />
                )}
                {!editing && !stale && (
                  <DutyInventoryPanel
                    stock={brief.stock}
                    plan={brief.plan}
                    readings={review.readings}
                  />
                )}
                {(editing || stale) && <Text>{review.note}</Text>}
                {files.map(({ file, source }, i) =>
                  source === "captured" ? (
                    <CapturedGuardPhoto
                      key={i}
                      file={file}
                      authority={upload}
                    />
                  ) : (
                    <Text key={i}>
                      {file instanceof File ? file.name : t("dutyPhotos")} ·{" "}
                      {file.size} B
                    </Text>
                  ),
                )}
                <Text>{review.reason}</Text>
                {review.minutes && (
                  <Text>
                    {t("dutyMinutes")} · {review.minutes}
                  </Text>
                )}
                {!editing && (
                  <>
                    {stale && (
                      <Text fw={700}>
                        {t(
                          review.decision === "accepted"
                            ? "dutyAccept"
                            : "dutyRefuse",
                        )}
                      </Text>
                    )}
                    <Text>{t("dutyScope")}</Text>
                  </>
                )}
                <Group>
                  <Button
                    loading={busy}
                    disabled={updating || (!!stale && !error)}
                    onClick={() => void confirm(review)}
                  >
                    {t(notice ? "dutyConfirmNotice" : "dutyConfirm")}
                  </Button>
                  <Button
                    variant="light"
                    disabled={busy || !!error}
                    onClick={() => {
                      focus.returning.current = true;
                      setReview(null);
                    }}
                  >
                    {t("dutyEdit")}
                  </Button>
                </Group>
              </Stack>
            </Paper>
          ) : (
            <>
              {reference && (
                <Text>
                  {t("dutyTarget")} · {reference}
                </Text>
              )}
              {amend && (
                <NativeSelect
                  label={t("dutyChange")}
                  value={decision}
                  onChange={(e) => {
                    decide(e.currentTarget.value);
                    setNote("");
                  }}
                  data={["corrected", "supplemented", "cancelled"].map(
                    (value) => ({ value, label: t(labels[value]!) }),
                  )}
                />
              )}
              {!editing && !updating && (
                <DutyChecks
                  brief={brief}
                  answers={answers}
                  reports={view.data.reports}
                  draft={checks}
                  change={setChecks}
                  files={files}
                />
              )}
              {!editing && !updating && (
                <DutyInventoryPanel
                  stock={brief.stock}
                  plan={brief.plan}
                  readings={readings}
                  edit={{ draft: survey, change: setSurvey }}
                  reader={
                    stock.isSuccess
                      ? {
                          view: stock.data,
                          nfc: stockDevice?.nfc,
                          reload: async () =>
                            (await stock.refetch({ throwOnError: true })).data,
                        }
                      : undefined
                  }
                  action={(item) => (
                    <EquipmentPanel
                      key={item}
                      initialItem={item}
                      scope={scope}
                      request={request}
                      onMovement={refetch}
                      {...stockDevice}
                    />
                  )}
                />
              )}
              {hasText && (
                <Textarea
                  autosize
                  minRows={2}
                  maxLength={notice ? 500 : 2000}
                  required={editing}
                  label={t(notice ? "dutyNoticeText" : "dutyNote")}
                  value={note}
                  onChange={(e) => setNote(e.currentTarget.value)}
                />
              )}
              {decision === "notice" && (
                <TextInput
                  type="number"
                  label={t("dutyMinutes")}
                  value={minutes}
                  min={1}
                  max={525600}
                  onChange={(e) => setMinutes(e.currentTarget.value)}
                />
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
              {!editing && (
                <DutyPhotoPicker
                  key={pickerEpoch}
                  photoMode={mobile ? "android" : "browser"}
                  files={files}
                  onChange={(next) => {
                    setChecks(remapPhotos(checks, files, next));
                    setFiles(next);
                  }}
                />
              )}
              {!editing && (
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
              )}
              <Button
                ref={focus.trigger}
                disabled={
                  updating ||
                  !decision ||
                  (!editing &&
                    (!readyChecks(brief, answers, checks) ||
                      !readyReadings(brief.stock, readings, survey))) ||
                  Boolean(
                    target && (!(original || reference) || !reason.trim()),
                  ) ||
                  (editing && hasText && !note.trim()) ||
                  Boolean(
                    minutes &&
                    (!/^\d+$/.test(minutes) ||
                      Number(minutes) < 1 ||
                      Number(minutes) > 525600),
                  )
                }
                onClick={() => {
                  if (!current()) return;
                  setReceipt(null);
                  setError(null);
                  setBasis(original ? null : { brief, revision });
                  setReview({
                    requestId: requestId(),
                    book: original ? original.statement.book : book,
                    revision: original ? original.statement.revision : revision,
                    decision,
                    note: note || null,
                    confirmed: true,
                    target,
                    reason: reason || null,
                    minutes: minutes || null,
                    ...(!editing && answers.length ? { checks: answers } : {}),
                    ...(!editing && readings.length ? { readings } : {}),
                  });
                }}
              >
                {t(notice ? "dutyCheckNotice" : "dutyReview")}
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
      {canReview && verified && !review && !updating && (
        <DutyReviews
          key={prior}
          request={request}
          scope={scope}
          book={prior === "site" ? null : prior || book}
        />
      )}
      {retention && verified && !review && !updating && (
        <DutyRetention
          key={"period" + prior}
          book={prior === "site" ? null : prior || book}
          rights={rights}
          scope={scope}
          request={request}
          stamp={localTime}
        />
      )}
      {(exportAllowed || canReview || retention) && !verified && (
        <details>
          <summary>
            {t(
              exportAllowed
                ? "dutyProof"
                : canReview
                  ? "heldTitle"
                  : "periodTitle",
            )}
          </summary>
          {proofControl}
        </details>
      )}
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
          <Stack key={d.id} gap="xs">
            <Receipt
              document={d}
              reviews={view.data?.stockReviews}
              linked={view.data?.linkedStock?.includes(d.id)}
            />
            {actions(d)}
          </Stack>
        ))}
    </Stack>
  );
}
function guardStatusOrZero(error: Error | null) {
  return error ? guardStatus(error) : 0;
}

function DutyPhoto({
  request,
  declaration,
  photo,
  index,
}: {
  request: GuardRequest;
  declaration: string;
  photo: string;
  index: number;
}) {
  const { t } = useTranslation();
  const authority = useGuardAttachmentAuthority();
  const [preview, setPreview] = useState<Blob>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    setPreview(undefined);
  }, [authority]);
  async function show() {
    if (!authority || authority.aborted) return;
    setBusy(true);
    setFailed(false);
    try {
      const data = await request<{ type: string; bytes: string }>(
        "duty-photo",
        { declaration, photo },
      );
      if (authority.aborted) return;
      if (data.type !== "image/jpeg") throw new Error();
      const bytes = Uint8Array.from(atob(data.bytes), (b) => b.charCodeAt(0));
      setPreview(new Blob([bytes], { type: data.type }));
      bytes.fill(0);
    } catch {
      if (!authority.aborted) setFailed(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Stack>
      {preview ? (
        <>
          <CapturedGuardPhoto file={preview} authority={authority} />
          <Button variant="light" onClick={() => setPreview(undefined)}>
            {t("guardAttachmentClose")}
          </Button>
        </>
      ) : (
        <Button variant="light" loading={busy} onClick={() => void show()}>
          {t("dutyShowPhoto", { number: index + 1 })}
        </Button>
      )}
      {failed && <Alert role="alert">{t("guardRevalidate")}</Alert>}
    </Stack>
  );
}
