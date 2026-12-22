// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Paper,
  Stack,
  Text,
  TextInput,
  Textarea,
  Title,
} from "@mantine/core";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type {
  DutyBrief,
  DutyCheck,
  DutyPoint,
  DutyPlanInput,
  DutyPlans,
  DutyPosting,
  DutyReports,
  GuardTemplate,
} from "./api.schema";
import type { GuardDraftFile } from "./guard-attachments";

import { guardLabel } from "./guard-client";
import { movementName } from "./equipment-admin";
import { useLanguage } from "./equipment";
import styles from "./main.module.css";

const labels: Record<string, string> = {
  pending: "checkPending",
  ok: "checkOk",
  exception: "checkException",
  skipped: "checkSkipped",
  na: "checkNa",
};
export type CheckDraft = Record<
  string,
  { point: DutyPoint; answer: DutyCheck }
>;
function pendingBookings(brief: DutyBrief) {
  const stock = brief.stock;
  if (!stock?.journalBook) return [];
  return (stock.movements ?? []).flatMap((m) => {
    const unit = stock.units.find(
      (u) =>
        u.pending &&
        !u.unresolved &&
        !u.parent &&
        (u.last === m.id || u.sealVersion === m.id) &&
        (u.kind === "material"
          ? u.item === m.material &&
            (u.place === m.from || u.place === m.destination)
          : u.item === m.item),
    );
    return unit ? [{ m, unit }] : [];
  });
}
export function currentChecks(
  brief: DutyBrief | undefined,
  draft: CheckDraft,
): DutyCheck[] {
  return (
    brief?.plan?.points.map((point) => {
      const prior = draft[point.id];
      if (prior && applies(brief, point, prior))
        return {
          ...prior.answer,
          report:
            prior.answer.state === "exception" &&
            !prior.answer.source &&
            point.report
              ? point.report.required ||
                (prior.point.report?.required === false &&
                  point.report.purpose === prior.point.report.purpose &&
                  point.report.urgent === prior.point.report.urgent &&
                  prior.answer.report === true)
              : undefined,
          journal:
            prior.answer.state === "exception" && !prior.answer.source
              ? prior.answer.movement
                ? prior.answer.journal
                : point.journal?.kind
              : undefined,
        };
      return {
        point: point.id,
        state: "pending",
        collective: false,
        observation: null,
        photo: null,
        source: null,
      };
    }) ?? []
  );
}
function applies(brief: DutyBrief, a: DutyPoint, prior: CheckDraft[string]) {
  const b = prior.point;
  return (
    !(
      prior.answer.collective &&
      brief.sources.some((s) => s.open && s.knownFor?.includes(a.id))
    ) &&
    a.report?.purpose === b.report?.purpose &&
    a.report?.required === b.report?.required &&
    a.report?.urgent === b.report?.urgent &&
    a.journal?.kind === b.journal?.kind &&
    a.journal?.category === b.journal?.category &&
    a.journal?.version === b.journal?.version &&
    a.journal?.label === b.journal?.label &&
    a.id === b.id &&
    a.label === b.label &&
    a.allowNa === b.allowNa &&
    a.collective === b.collective &&
    a.required === b.required &&
    a.photo === b.photo &&
    a.action === b.action
  );
}
function changedChecks(brief: DutyBrief | undefined, draft: CheckDraft) {
  return Object.values(draft).filter((row) => {
    if (row.answer.state === "pending") return false;
    const point = brief?.plan?.points.find((p) => p.id === row.point.id);
    return !brief || !point || !applies(brief, point, row);
  });
}
export function readyChecks(
  brief: DutyBrief | undefined,
  answers: DutyCheck[],
  draft: CheckDraft,
) {
  return (
    !changedChecks(brief, draft).length &&
    answers.every(
      (a) =>
        (!["exception", "skipped"].includes(a.state) ||
          a.observation?.trim()) &&
        (!a.movement ||
          (brief &&
            (a.journal === "entry"
              ? pendingBookings(brief).some(({ m }) => m.id === a.movement)
              : brief.stock?.bookings?.some(
                  (b) => b.movement === a.movement,
                )) &&
            brief.plan?.points.find((p) => p.id === a.point)?.journal?.kind ===
              "entry")) &&
        (!a.source ||
          brief?.sources.some((s) => s.open && s.entry === a.source)),
    )
  );
}
export function remapPhotos(
  draft: CheckDraft,
  was: GuardDraftFile[],
  next: GuardDraftFile[],
) {
  return Object.fromEntries(
    Object.entries(draft).map(([id, row]) => {
      if (!row.answer.photo) return [id, row];
      const index = next.findIndex(
        (f) => f.file === was[Number(row.answer.photo) - 1]?.file,
      );
      return [
        id,
        {
          ...row,
          answer: {
            ...row.answer,
            photo: index < 0 ? null : String(index + 1),
          },
        },
      ];
    }),
  );
}

export function checklistReview(points: DutyPoint[], answers: DutyCheck[]) {
  const missing: DutyPoint[] = [];
  let required = 0,
    optional = 0,
    photos = 0;
  points.forEach((point, index) => {
    const answer = answers[index];
    if (point.required) required++;
    if (!answer || answer.state === "pending" || answer.state === "skipped") {
      if (point.required) missing.push(point);
      else optional++;
    } else if (point.photo && answer.state === "exception" && !answer.photo) {
      photos++;
      missing.push(point);
    }
  });
  return {
    missing,
    required,
    unchecked: missing.length - photos,
    optional,
    photos,
  };
}

export function DutyChecks({
  brief,
  answers,
  draft,
  change,
  files = [],
  posted,
  offline,
  photosAvailable = true,
  reports,
}: {
  brief: DutyBrief;
  answers: DutyCheck[];
  draft?: CheckDraft;
  change?: (d: CheckDraft) => void;
  files?: GuardDraftFile[];
  posted?: DutyPosting[];
  offline?: boolean;
  photosAvailable?: boolean;
  reports?: DutyReports;
}) {
  const { t, i18n } = useTranslation();
  const language = useLanguage();
  const labelFor = (s: DutyBrief["sources"][number]) =>
    [
      s.category && guardLabel(s.category, i18n.language),
      s.title,
      new Date(s.occurred).toLocaleString(i18n.language, {
        timeZone: brief.zone,
        timeZoneName: "longOffset",
      }),
    ]
      .filter(Boolean)
      .join(" · ");
  const local = pendingBookings(brief);
  const plan = brief.plan;
  const points = plan?.points ?? [];
  const changed = change && draft ? changedChecks(brief, draft) : [];
  if (!points.length && !changed.length) return null;
  const blocked = new Set(changed.map((row) => row.point.id));
  const known = (point: DutyPoint) =>
    brief.sources.filter((s) => s.open && s.knownFor?.includes(point.id));
  const batch = points.filter(
    (p, i) =>
      !blocked.has(p.id) &&
      p.collective &&
      answers[i]?.state === "pending" &&
      !known(p).length,
  );
  const { missing } = checklistReview(points, answers);
  const defects = answers.filter((a) => a.state === "exception");
  function confirmGroup() {
    const next = { ...draft };
    for (const point of batch)
      next[point.id] = {
        point,
        answer: {
          point: point.id,
          state: "ok",
          collective: true,
          observation: null,
          photo: null,
          source: null,
        },
      };
    change?.(next);
  }
  return (
    <Stack gap="sm">
      <Title order={3}>{t("checkList")}</Title>
      {plan && (
        <Text>
          {t(plan.company ? "checkCompany" : "checkDirect")} ·{" "}
          {t("checkRevision")} {plan.ordinal}
        </Text>
      )}
      {changed.map(({ point: old, answer }) => {
        const point = points.find((p) => p.id === old.id);
        return (
          <Alert
            key={old.id}
            color="orange"
            title={t(point ? "checkReassess" : "checkRemoved")}
          >
            <Stack gap="xs">
              <Text>
                {old.label} · {t(labels[answer.state]!)}
              </Text>
              {answer.observation && <Text>{answer.observation}</Text>}
              {answer.photo && (
                <Text>
                  {t("checkPhotoN", { number: answer.photo })} ·{" "}
                  {t("checkPhotoRetained")}
                </Text>
              )}
              {point && (
                <>
                  <Text fw={600}>{point.label}</Text>
                  {point.action && <Text>{point.action}</Text>}
                  {point.journal && (
                    <Text>
                      {t(
                        point.journal.kind === "matter"
                          ? "journalMatter"
                          : "journalEntry",
                      )}{" "}
                      · {point.journal.label}
                    </Text>
                  )}
                  {point.report && (
                    <Text>
                      {t(
                        point.report.required
                          ? "reportRequired"
                          : "reportSuggested",
                      )}{" "}
                      · {point.report.purpose}
                    </Text>
                  )}
                  {["exception", "skipped"].includes(answer.state) && (
                    <Button
                      className={styles.wrappingButton}
                      onClick={() =>
                        change?.({
                          ...draft,
                          [point.id]: {
                            point,
                            answer: { ...answer, report: undefined },
                          },
                        })
                      }
                    >
                      {t("checkKeep", { name: point.label })}
                    </Button>
                  )}
                </>
              )}
              <Button
                variant="light"
                className={styles.wrappingButton}
                onClick={() => {
                  const next = { ...draft };
                  delete next[old.id];
                  change?.(next);
                }}
              >
                {t("checkReset", { name: old.label })}
              </Button>
            </Stack>
          </Alert>
        );
      })}
      {missing.length > 0 && (
        <Alert title={t("checkIncomplete")}>
          {missing.map((p) => p.label).join(" · ")}
        </Alert>
      )}
      {defects.length > 0 && (
        <Alert title={t("checkExceptions")}>
          {points
            .filter((_, i) => answers[i]?.state === "exception")
            .map((p) => p.label)
            .join(" · ")}
          <Text>{t("checkSafety")}</Text>
        </Alert>
      )}
      {change && batch.length > 0 && (
        <Paper p="sm" withBorder>
          <Text fw={600}>{t("checkScope")}</Text>
          <Text id="duty-batch-scope">
            {batch.map((p) => p.label).join(" · ")}
          </Text>
          <Button
            mt="xs"
            variant="light"
            aria-describedby="duty-batch-scope"
            onClick={confirmGroup}
          >
            {t("checkGroup")}
          </Button>
        </Paper>
      )}
      {points.map((point, index) => {
        const answer = answers[index];
        if (blocked.has(point.id) || !answer || answer.point !== point.id)
          return null;
        const update = (patch: Partial<DutyCheck>) =>
          change?.({
            ...draft,
            [point.id]: { point, answer: { ...answer, ...patch } },
          });
        const bookings = (
          point.journal?.kind === "entry" && !answer.source
            ? (brief.stock?.bookings ?? [])
            : []
        ).map((b) => {
          const unit = brief.stock!.units.find((u) => u.item === b.item)!;
          return {
            value: b.movement,
            pending: false,
            label: [
              unit.name,
              unit.inventory,
              unit.mark,
              new Date(b.occurred).toLocaleString(i18n.language, {
                timeZone: brief.zone,
                timeZoneName: "longOffset",
              }),
            ]
              .filter(Boolean)
              .join(" · "),
          };
        });
        if (point.journal?.kind === "entry" && !answer.source) {
          const place = (id: string | null) =>
            brief.stock?.places.find((p) => p.id === id)?.name;
          for (const { m, unit } of local)
            bookings.push({
              value: m.id,
              pending: true,
              label: [
                t("dutyLocalMovement"),
                unit.name,
                unit.inventory,
                unit.mark,
                movementName(language, m.kind),
                place(m.from),
                place(m.destination),
                m.amount && [m.amount, unit.unit].filter(Boolean).join(" "),
              ]
                .filter(Boolean)
                .join(" · "),
            });
        }
        const selected = bookings.find(
          (b) => b.value === answer.movement && b.pending === !!answer.journal,
        );
        const sources = brief.sources.filter((s) => s.open);
        const lost =
          answer.source && !sources.some((s) => s.entry === answer.source);
        return (
          <Paper p="sm" withBorder key={point.id}>
            <Stack gap="xs">
              <Text fw={600}>
                {point.label}
                {point.required ? " · " + t("checkRequired") : ""}
                {!point.collective ? " · " + t("checkSingle") : ""}
              </Text>
              {known(point).map((source) => (
                <Alert key={source.entry} title={t("checkKnownAtPoint")}>
                  <Text>{labelFor(source)}</Text>
                  {change &&
                    !answer.source &&
                    ["pending", "exception"].includes(answer.state) && (
                      <Button
                        variant="light"
                        onClick={() =>
                          update({
                            state: "exception",
                            collective: false,
                            source: source.entry,
                            movement: null,
                          })
                        }
                      >
                        {t("checkContinue")}
                      </Button>
                    )}
                </Alert>
              ))}
              {change ? (
                <NativeSelect
                  label={t("checkResult", { name: point.label })}
                  value={answer.state}
                  data={Object.keys(labels)
                    .filter((k) => k !== "na" || point.allowNa)
                    .map((value) => ({ value, label: t(labels[value]!) }))}
                  onChange={(event) =>
                    update({
                      state: event.currentTarget.value,
                      collective: false,
                      source: null,
                      movement: null,
                      photo: null,
                      observation: null,
                    })
                  }
                />
              ) : (
                <Text>{t(labels[answer.state]!)}</Text>
              )}
              {answer.collective && <Text size="sm">{t("checkGrouped")}</Text>}
              {["exception", "skipped"].includes(answer.state) &&
                (change ? (
                  <Textarea
                    label={t("checkObservation", { name: point.label })}
                    required
                    maxLength={500}
                    value={answer.observation ?? ""}
                    onChange={(e) =>
                      update({ observation: e.currentTarget.value || null })
                    }
                  />
                ) : (
                  <Text>{answer.observation}</Text>
                ))}
              {answer.state === "exception" && (
                <>
                  {point.report && !answer.source && (
                    <Alert
                      title={t(
                        point.report.required
                          ? "reportRequired"
                          : "reportSuggested",
                      )}
                    >
                      <Text>{point.report.purpose}</Text>
                      {point.report.urgent && (
                        <Text fw={700}>{t("reportUrgent")}</Text>
                      )}
                      {change && !point.report.required && (
                        <Checkbox
                          checked={answer.report === true}
                          label={t("reportOptIn", { name: point.label })}
                          onChange={(e) =>
                            update({ report: e.currentTarget.checked })
                          }
                        />
                      )}
                      {answer.report ? (
                        <>
                          <Text>
                            {t(
                              posted
                                ? "reportCreated"
                                : offline
                                  ? "reportOffline"
                                  : "reportIntent",
                            )}
                          </Text>
                          {offline && <Text>{t("reportCoverageUnknown")}</Text>}
                          {reports && !reports.senders && (
                            <Text>{t("reportNoSender")}</Text>
                          )}
                          {reports && !reports.recipients && (
                            <Text>{t("reportNoRecipient")}</Text>
                          )}
                        </>
                      ) : (
                        <Text>{t("reportDeclined")}</Text>
                      )}
                    </Alert>
                  )}
                  {change && (!!bookings.length || !!answer.movement) && (
                    <NativeSelect
                      label={t("dutyBooking", { name: point.label })}
                      value={answer.movement ?? ""}
                      data={[
                        { value: "", label: t("dutyBookingNew") },
                        ...bookings.filter(
                          (b) => selected || b.value !== answer.movement,
                        ),
                        ...(answer.movement && !selected
                          ? [
                              {
                                value: answer.movement,
                                label: t("dutyBookingGone"),
                              },
                            ]
                          : []),
                      ]}
                      error={
                        answer.movement && !selected
                          ? t("dutyBookingGone")
                          : undefined
                      }
                      onChange={(e) => {
                        const movement = e.currentTarget.value || null;
                        update({
                          movement,
                          journal: bookings.some(
                            (b) => b.value === movement && b.pending,
                          )
                            ? "entry"
                            : undefined,
                        });
                      }}
                    />
                  )}
                  {point.journal && (
                    <Alert
                      title={t(
                        point.journal.kind === "matter"
                          ? "journalMatter"
                          : "journalEntry",
                      )}
                    >
                      {answer.source ? (
                        t("journalExisting")
                      ) : selected ? (
                        <Text>
                          {t(
                            selected.pending
                              ? "dutyBookingAwait"
                              : "dutyBookingLinked",
                          )}{" "}
                          · {selected.label}
                        </Text>
                      ) : (
                        <>
                          <Text>{point.journal.label}</Text>
                          <Text>
                            {t(
                              posted
                                ? posted.some((p) => p.point === point.id)
                                  ? "journalDone"
                                  : "journalWaiting"
                                : offline
                                  ? "journalOffline"
                                  : brief.journalReady?.includes(point.id)
                                    ? "journalReady"
                                    : "journalUnavailable",
                            )}
                          </Text>
                          {!posted && <Text>{t("journalFields")}</Text>}
                        </>
                      )}
                    </Alert>
                  )}
                  {point.action && (
                    <Alert title={t("checkAction")}>{point.action}</Alert>
                  )}
                  {change && (sources.length > 0 || lost) ? (
                    <NativeSelect
                      label={t("checkKnown") + " · " + point.label}
                      value={answer.source ?? ""}
                      error={lost ? t("checkSourceGone") : undefined}
                      data={[
                        { value: "", label: t("checkNew") },
                        ...sources.map((s) => ({
                          value: s.entry,
                          label: labelFor(s),
                        })),
                      ]}
                      onChange={(e) =>
                        update({
                          source: e.currentTarget.value || null,
                          movement: null,
                        })
                      }
                    />
                  ) : (
                    answer.source && (
                      <Text>
                        {t("checkKnown")} ·{" "}
                        {sources
                          .filter((s) => s.entry === answer.source)
                          .map(labelFor)}
                      </Text>
                    )
                  )}
                  {change && files.length > 0 ? (
                    <NativeSelect
                      label={t("checkPhoto") + " · " + point.label}
                      value={answer.photo ?? ""}
                      data={[
                        { value: "", label: t("checkUnassigned") },
                        ...files.map((_, i) => ({
                          value: String(i + 1),
                          label: t("checkPhotoN", { number: i + 1 }),
                        })),
                      ]}
                      onChange={(e) =>
                        update({ photo: e.currentTarget.value || null })
                      }
                    />
                  ) : (
                    answer.photo && (
                      <Text>{t("checkPhotoN", { number: answer.photo })}</Text>
                    )
                  )}
                  {point.photo && !answer.photo && (
                    <Text fw={600}>
                      {t(
                        photosAvailable
                          ? "checkPhotoMissing"
                          : "checkPhotoUnavailable",
                      )}
                    </Text>
                  )}
                </>
              )}
            </Stack>
          </Paper>
        );
      })}
    </Stack>
  );
}

export function PlanEditor({
  plans,
  templates,
  routeCompany,
  routeSite,
  book,
  apply,
}: {
  plans: DutyPlans;
  templates: GuardTemplate[];
  routeCompany: boolean;
  routeSite: boolean;
  book: string | null;
  apply: (plan: DutyPlanInput) => Promise<void>;
}) {
  const { t } = useTranslation();
  const [form, setForm] = useState<DutyPlanInput>();
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  function open(company: boolean) {
    const plan = company ? plans.standard : plans.direct;
    setError(false);
    setForm({
      book,
      company,
      standard: plans.standard?.version ?? null,
      previous: plan?.version ?? null,
      inherit: false,
      journalRules: true,
      reportRules: true,
      points:
        plan && !plan.inherit ? plan.points : (plans.standard?.points ?? []),
      functionKinds:
        (plan && !plan.inherit ? plan : plans.standard)?.functionKinds ?? [],
    });
  }
  if (!form)
    return (
      <details>
        <summary>{t("checkConfigure")}</summary>
        <Group mt="xs">
          {plans.manageCompany && (
            <Button variant="light" onClick={() => open(true)}>
              {t("checkCompany")}
            </Button>
          )}
          <Button variant="light" onClick={() => open(false)}>
            {t("checkDirect")}
          </Button>
        </Group>
      </details>
    );
  const points = form.points;
  const route = form.company ? routeCompany : routeSite;
  const protectedReports =
    !route &&
    [plans.standard, !form.company && plans.direct].some(
      (plan) => plan && plan.points.some((p) => p.report),
    );
  const choices = templates.filter(
    (t) =>
      t.enabled &&
      !t.confidentialDefault &&
      !t.form.attachmentsRequired &&
      !t.form.fields.length &&
      (!form.company || !t.siteId),
  );
  const options = choices.flatMap((template) =>
    ["entry", "matter"].map((kind) => ({
      kind,
      category: template.categoryId,
      version: template.version,
      label: template.form.label.original,
    })),
  );
  const missingTarget = (p: DutyPoint) =>
    !!p.journal &&
    !options.some(
      (o) =>
        o.version === p.journal?.version && o.category === p.journal?.category,
    );
  const kinds = form.functionKinds ?? [];
  const update = (index: number, patch: Partial<DutyPoint>) =>
    setForm({
      ...form,
      points: points.map((p, i) => (index === i ? { ...p, ...patch } : p)),
    });
  const changed =
    form.standard !== (plans.standard?.version ?? null) ||
    form.previous !==
      ((form.company ? plans.standard : plans.direct)?.version ?? null);
  return (
    <Paper component="fieldset" disabled={busy} p="sm" m={0} miw={0} withBorder>
      <Stack>
        <Title order={3}>
          {t(form.company ? "checkCompany" : "checkDirect")}
        </Title>

        {!form.company && (
          <Checkbox
            label={t("checkInherit")}
            checked={form.inherit}
            onChange={(e) =>
              setForm({ ...form, inherit: e.currentTarget.checked })
            }
          />
        )}
        {!form.inherit && (
          <>
            <fieldset>
              <legend>{t("checkFunctions")}</legend>
              <Stack gap="xs">
                <Text size="sm">{t("checkFunctionHelp")}</Text>
                {(
                  [
                    ["radio", "checkRadio"],
                    ["equipment", "checkEquipment"],
                    ["key", "checkKey"],
                    ["keyset", "checkSet"],
                  ] as const
                ).map(([kind, label]) => (
                  <Checkbox
                    key={kind}
                    label={t(label)}
                    checked={kinds.includes(kind)}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        functionKinds: e.currentTarget.checked
                          ? [...kinds, kind]
                          : kinds.filter((k) => k !== kind),
                      })
                    }
                  />
                ))}
              </Stack>
            </fieldset>
            {points.length === 0 && !kinds.length && (
              <Text>{t("checkEmpty")}</Text>
            )}
            {points.map((point, i) => (
              <Paper p="sm" withBorder key={point.id}>
                <Stack gap="xs">
                  <TextInput
                    required
                    label={t("checkName", { number: i + 1 })}
                    value={point.label}
                    maxLength={120}
                    onChange={(e) =>
                      update(i, { label: e.currentTarget.value })
                    }
                  />
                  {(
                    ["required", "collective", "allowNa", "photo"] as const
                  ).map((field) => (
                    <Checkbox
                      key={field}
                      label={t(
                        (
                          {
                            required: "checkRequired",
                            collective: "checkMayGroup",
                            allowNa: "checkMayNa",
                            photo: "checkMustPhoto",
                          } as const
                        )[field],
                      )}
                      checked={point[field]}
                      onChange={(e) =>
                        update(i, { [field]: e.currentTarget.checked })
                      }
                    />
                  ))}
                  {route && (
                    <>
                      <NativeSelect
                        label={t("reportConfigure", { number: i + 1 })}
                        value={
                          point.report
                            ? point.report.required
                              ? "required"
                              : "suggested"
                            : ""
                        }
                        data={[
                          { value: "", label: t("reportNone") },
                          { value: "suggested", label: t("reportSuggested") },
                          { value: "required", label: t("reportRequired") },
                        ]}
                        onChange={(e) =>
                          update(i, {
                            report: e.currentTarget.value
                              ? {
                                  purpose: point.report?.purpose ?? "",
                                  urgent: point.report?.urgent ?? false,
                                  required:
                                    e.currentTarget.value === "required",
                                }
                              : null,
                          })
                        }
                      />
                      {point.report && (
                        <>
                          <TextInput
                            label={t("reportPurpose", { number: i + 1 })}
                            maxLength={120}
                            required
                            value={point.report.purpose}
                            onChange={(e) =>
                              update(i, {
                                report: {
                                  ...point.report!,
                                  purpose: e.currentTarget.value,
                                },
                              })
                            }
                          />
                          <Checkbox
                            label={t("reportTimeCritical", { number: i + 1 })}
                            checked={point.report.urgent}
                            onChange={(e) =>
                              update(i, {
                                report: {
                                  ...point.report!,
                                  urgent: e.currentTarget.checked,
                                },
                              })
                            }
                          />
                        </>
                      )}
                    </>
                  )}
                  <NativeSelect
                    label={t("journalConfigure", { number: i + 1 })}
                    data={[
                      { value: "", label: t("journalNone") },
                      ...(missingTarget(point)
                        ? [{ value: "missing", label: t("journalMissing") }]
                        : []),
                      ...options.map((rule) => ({
                        value: rule.kind + rule.version,
                        label:
                          (rule.kind === "entry"
                            ? t("journalEntry")
                            : t("journalMatter")) +
                          " · " +
                          rule.label,
                      })),
                    ]}
                    value={
                      missingTarget(point)
                        ? "missing"
                        : point.journal
                          ? point.journal.kind + point.journal.version
                          : ""
                    }
                    onChange={(e) => {
                      const value = e.currentTarget.value;
                      if (value !== "missing")
                        update(i, {
                          journal:
                            options.find((r) => r.kind + r.version === value) ??
                            null,
                        });
                    }}
                  />
                  <Textarea
                    label={t("checkAction")}
                    maxLength={500}
                    value={point.action ?? ""}
                    onChange={(e) =>
                      update(i, { action: e.currentTarget.value || null })
                    }
                  />
                  <Button
                    variant="subtle"
                    onClick={() =>
                      setForm({
                        ...form,
                        points: points.filter((p) => p !== point),
                      })
                    }
                  >
                    {t("checkRemove")}
                  </Button>
                </Stack>
              </Paper>
            ))}
            <Button
              variant="light"
              disabled={points.length >= 32}
              onClick={() =>
                setForm({
                  ...form,
                  points: [
                    ...points,
                    {
                      id: crypto.randomUUID(),
                      label: "",
                      required: false,
                      collective: false,
                      allowNa: false,
                      photo: false,
                      action: null,
                    },
                  ],
                })
              }
            >
              {t("checkAdd")}
            </Button>
          </>
        )}
        {protectedReports && <Alert>{t("reportProtected")}</Alert>}
        {changed && <Alert role="alert">{t("checkChanged")}</Alert>}
        {error && <Alert role="alert">{t("checkSaveFailed")}</Alert>}
        <Group>
          <Button
            loading={busy}
            disabled={
              changed ||
              protectedReports ||
              (!form.inherit &&
                points.some(
                  (p) =>
                    !p.label.trim() ||
                    missingTarget(p) ||
                    (p.report && !p.report.purpose.trim()),
                ))
            }
            onClick={async () => {
              setBusy(true);
              try {
                await apply({
                  ...form,
                  points: form.inherit ? [] : points,
                  functionKinds: form.inherit ? [] : kinds,
                });
                setForm(undefined);
              } catch {
                setError(true);
              } finally {
                setBusy(false);
              }
            }}
          >
            {t("checkSave")}
          </Button>
          <Button
            variant="light"
            disabled={busy}
            onClick={() => setForm(undefined)}
          >
            {t("dutyCancel")}
          </Button>
        </Group>
      </Stack>
    </Paper>
  );
}
