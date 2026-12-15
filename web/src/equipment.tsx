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
  Title,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type {
  EquipmentItem,
  EquipmentView,
  Movement,
  RecipientWindow,
} from "./api.schema";
import { guardCan, guardStatus, type GuardRequest } from "./guard-client";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import {
  sealClosed,
  InspectionFields,
  SealSummary,
  inspectionFor,
  sealActions,
  sealUncertain,
} from "./equipment-seals";
import { LabelAdmin } from "./equipment-labels";
import { EquipmentAdmin, History } from "./equipment-admin";
import {
  CompositionAdmin,
  Contents,
  identity,
  itemName,
} from "./equipment-keysets";
import styles from "./tenants.module.css";

export const equipmentMask = ((1n << 53n) - 1n) ^ ((1n << 41n) - 1n);
export type View = EquipmentView & { validForMillis?: number; latest?: number };
export function useLanguage() {
  const { i18n } = useTranslation();
  return (de: string, en: string) => (i18n.language.startsWith("de") ? de : en);
}
export function date(text: string) {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?(Z|[+-]\d\d:\d\d)$/.test(text))
    return null;
  const day = new Date(text.slice(0, 10) + "T00:00:00Z");
  if (
    !Number.isFinite(day.getTime()) ||
    day.toISOString().slice(0, 10) !== text.slice(0, 10) ||
    Number(text.slice(11, 13)) > 23
  )
    return null;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? ms : null;
}
export function instant(ms: number | string, zone: string) {
  return new Intl.DateTimeFormat(undefined, {
    timeZone: zone,
    dateStyle: "medium",
    timeStyle: "long",
  }).format(Number(ms));
}
export function options(list: { id: string; name: string }[]) {
  return [
    { value: "", label: "–" },
    ...list.map((i) => ({
      value: i.id,
      label: i.name + " · " + i.id.slice(-6),
    })),
  ];
}
export function statement(item: EquipmentItem, m: Movement, name: string) {
  return (
    `Ich bestätige den Empfang von ${item.details.name} (${item.id}) als ${name}. Zweck: ${m.purpose ?? "–"}. Rückgabe (UTC): ${m.due ? new Date(Number(m.due)).toISOString() : "–"}. Ausnahme: ${m.emergency ? item.rules.emergency?.reason : "–"}. Vorgang: ${m.id}.` +
    (m.members
      ? ` Satzumfang: ${m.members.length ? m.members.join(", ") : "ohne Einzelregistrierung"}.`
      : "")
  );
}
function Signature({ onChange }: { onChange: (ink: string | null) => void }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const l = useLanguage();
  const [drawing, setDrawing] = useState(false);
  return (
    <Stack gap="xs">
      <canvas
        width={320}
        height={128}
        ref={ref}
        aria-label={l("Empfangsunterschrift", "Signature for receipt")}
        style={{
          background: "white",
          border: "1px solid #687584",
          touchAction: "none",
          width: "100%",
          maxWidth: 480,
        }}
        onPointerDown={(e) => {
          const c = e.currentTarget,
            ctx = c.getContext("2d")!,
            r = c.getBoundingClientRect();
          c.setPointerCapture(e.pointerId);
          ctx.lineWidth = 2;
          ctx.lineCap = "round";
          ctx.beginPath();
          ctx.moveTo(
            ((e.clientX - r.left) * 320) / r.width,
            ((e.clientY - r.top) * 128) / r.height,
          );
          setDrawing(true);
          onChange(null);
        }}
        onPointerMove={(e) => {
          const c = e.currentTarget;
          if (!drawing || !c.hasPointerCapture(e.pointerId)) return;
          const r = c.getBoundingClientRect(),
            ctx = c.getContext("2d")!;
          ctx.lineTo(
            ((e.clientX - r.left) * 320) / r.width,
            ((e.clientY - r.top) * 128) / r.height,
          );
          ctx.stroke();
        }}
        onPointerCancel={() => {
          setDrawing(false);
          onChange(null);
          ref.current?.getContext("2d")?.clearRect(0, 0, 320, 128);
        }}
        onPointerUp={(e) => {
          setDrawing(false);
          const pixels = e.currentTarget
            .getContext("2d")!
            .getImageData(0, 0, 320, 128).data;
          const raster = new Uint8Array(5120);
          let n = 0;
          for (let p = 0; p < 40960; p++)
            if (pixels[p * 4 + 3]! >= 128) {
              raster[p >> 3] = raster[p >> 3]! | (128 >> (p & 7));
              n++;
            }
          onChange(
            n >= 16 && n < 40960 ? btoa(String.fromCharCode(...raster)) : null,
          );
        }}
      />
      <Button
        variant="light"
        onClick={() => {
          ref.current?.getContext("2d")?.clearRect(0, 0, 320, 128);
          onChange(null);
        }}
      >
        {l("Unterschrift löschen", "Clear signature")}
      </Button>
    </Stack>
  );
}
type Save = (m: Movement) => Promise<void>;
function Capture({
  item,
  labelId,
  nfc,
  view,
  save,
  kind,
  close,
}: {
  item: EquipmentItem;
  labelId?: string;
  nfc?: EquipmentNfc;
  view: View;
  save: Save;
  kind: string;
  close: () => void;
}) {
  const l = useLanguage();
  const [id] = useState(() => crypto.randomUUID());
  const [fields, setFields] = useState<Record<string, string>>({});
  const [ink, setInk] = useState<string | null>(null);
  const [version, redraw] = useState(0);
  const [confirmed, confirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  function edit(key: string, value: string, reset?: Record<string, string>) {
    setFields((fields) => ({ ...fields, [key]: value, ...reset }));
    setInk(null);
    redraw((v) => v + 1);
    confirm(false);
    setFailed(false);
  }
  function field(
    key: string,
    label: string,
    required = false,
    placeholder?: string,
  ) {
    return (
      <TextInput
        label={label}
        placeholder={placeholder}
        required={required}
        maxLength={key === "reason" ? 250 : 100}
        value={fields[key] ?? ""}
        onChange={(e) => edit(key, e.currentTarget.value)}
      />
    );
  }
  const f = fields,
    c = item.current,
    rule = item.rules;
  const issue = kind === "issue",
    out = issue || kind === "discrepancy",
    physical = ["verify", "found", "return", "resolve"].includes(kind);
  const person = view.parties.find((p) => p.id === f.person),
    company = view.parties.find((p) => p.id === f.company);
  const name =
    (person?.name || f.visitor?.trim() || "") +
    (company ? " · " + company.name : "");
  const exception = f.exception ? rule.emergency : null;
  const due = f.due ? date(f.due) : null;
  const inspection =
    item.members && physical && (kind !== "resolve" || f.place)
      ? f.inspection || "unchecked"
      : undefined;
  // Only the keys observed missing now belong in this original.
  const absent = item.members?.filter((id) => !!f[id]);
  const checks = inspectionFor(kind, item, view, fields);
  const reason =
    checks.reason ||
    ["observe", "discrepancy", "resolve"].includes(kind) ||
    !!f.late ||
    inspection === "incomplete";
  const m: Movement = {
    id,
    kind: checks.standalone ? "seal" : kind,
    confirmed,
    item: item.id,
    ...checks.evidence,
    ...(!checks.standalone && item.members && { members: item.members }),
    ...(inspection && { inspection }),
    ...(inspection === "incomplete" && { absent }),
    label: labelId,
    previous: c.last ?? null,
    revision: item.revision,
    policy: view.revision,
    ...(out
      ? {
          person: person?.id,
          visitor: person ? undefined : f.visitor?.trim() || undefined,
          company: company?.id,
          affiliation: !!company && !!f.verified,
          emergency: !!exception,
          purpose: f.purpose?.trim() || undefined,
          due,
          missing: f.missing || undefined,
        }
      : {}),
    ...(physical
      ? {
          place: f.place || undefined,
          condition: f.condition || undefined,
          usable: f.condition ? !!f.usable : undefined,
        }
      : {}),
    ...(kind === "resolve" ? { target: c.case } : {}),
    ...(f.late ? { late: true, occurred: date(f.occurred ?? "") } : {}),
    reason: reason ? f.reason?.trim() || undefined : undefined,
  };
  const label = statement(item, m, name);
  const readingAid =
    item.members &&
    l(
      "",
      `By signing the German statement below, I, ${name}, acknowledge receipt of ${item.details.name} as one set ${item.members.length ? "with the listed keys" : "without individual registration"}. Purpose · ${m.purpose ?? "–"}. Due · ${due ? instant(due, view.zone) : "–"}. Exception · ${exception?.reason ?? "–"}.`,
    );
  if (ink) {
    m.ink = ink;
    m.declaration = label;
  }
  function eligible(w: RecipientWindow) {
    return (
      (w.party === person?.id || w.party === company?.id) &&
      (w.from == null || Number(w.from) <= Number(view.now)) &&
      (w.until == null || Number(w.until) > Number(view.latest ?? view.now))
    );
  }
  const byId = new Map(view.items.map((i) => [i.id, i]));
  const parties = new Map(view.parties.map((p) => [p.id, p]));
  const members = (item.members ?? []).map((id) => byId.get(id)!);
  const receipts = [
    exception?.receipt ?? rule.receipt ?? view.policy?.receipt,
    ...members.map((i) => i.rules.receipt ?? view.policy?.receipt),
  ];
  const receipt = receipts.includes("required")
    ? "required"
    : receipts.includes("optional")
      ? "optional"
      : "none";
  const requiresPurpose = rule.purpose || members.some((i) => i.rules.purpose);
  const requiresDeadline =
    rule.deadline || members.some((i) => i.rules.deadline);
  const permits = ({ rules }: EquipmentItem) =>
    rules.mode === "any" ||
    (rules.mode === "listed" && rules.allowed.some(eligible));
  const blockers = members.filter((i) => !permits(i));
  const allowed =
    blockers.length === 0 &&
    (exception
      ? eligible(exception.recipient) &&
        (exception.mode !== "once" || exception.approval !== c.usedApproval)
      : permits(item));
  const earlierComposition =
    !checks.standalone &&
    c.assembledAt != null &&
    m.occurred != null &&
    Number(m.occurred) < Number(c.assembledAt);
  const beforeSeal =
    !!m.seal &&
    item.seal &&
    m.occurred != null &&
    Number(m.occurred) < Number(item.seal.starts);
  const ready =
    checks.valid &&
    !beforeSeal &&
    !earlierComposition &&
    (!issue ||
      (!!(person || m.visitor) &&
        allowed &&
        (receipt !== "required" || !!ink) &&
        (!requiresPurpose || !!m.purpose) &&
        (!requiresDeadline || !!due))) &&
    (kind !== "resolve" ||
      (inspection !== "incomplete" &&
        (!c.incomplete || inspection === "complete"))) &&
    (!out || !company || !!f.verified) &&
    (!physical ||
      !!m.place ||
      (kind === "resolve" && c.status !== "uncertain")) &&
    (!f.due || (!!due && due > Number(view.latest ?? view.now))) &&
    (!reason || !!m.reason) &&
    (!f.late || !!m.occurred);
  return (
    <Stack>
      {physical && (
        <>
          <NativeSelect
            label={l("Tatsächliche Verwahrung", "Actual storage")}
            data={options(view.places)}
            value={f.place ?? ""}
            onChange={(e) => edit("place", e.currentTarget.value)}
          />
          {inspection && (
            <>
              <NativeSelect
                label={l("Vollständigkeit des Satzes", "Set completeness")}
                data={[
                  {
                    value: "unchecked",
                    label: l("Nicht geprüft", "Unchecked"),
                  },
                  {
                    value: "complete",
                    label: l("Geprüft und vollständig", "Verified complete"),
                  },
                  ...(kind === "resolve"
                    ? []
                    : [
                        {
                          value: "incomplete",
                          label: l("Unvollständig", "Incomplete"),
                        },
                      ]),
                ]}
                value={inspection}
                onChange={(e) => edit("inspection", e.currentTarget.value)}
              />
              {inspection === "incomplete" && (
                <Stack gap="sm">
                  <Text size="sm">
                    {l(
                      "Jetzt festgestellte Fehlteile auswählen. Weitere Fehlteile im Grund beschreiben. Bekannte Lücken bleiben bis zur bestätigten Vollständigkeit offen.",
                      "Select keys observed missing now. Describe any other gaps in the reason. Known gaps remain until completeness is verified.",
                    )}
                  </Text>
                  {members.map(({ id }) => (
                    <Checkbox
                      key={id}
                      label={
                        l("Fehlt", "Missing") + " · " + identity(byId.get(id)!)
                      }
                      checked={!!f[id]}
                      onChange={(e) =>
                        edit(id, e.currentTarget.checked ? "yes" : "")
                      }
                    />
                  ))}
                </Stack>
              )}
            </>
          )}
          {kind === "resolve" && c.incomplete && (
            <Text>
              {l(
                "Zum Klären den Verwahrungsort angeben und die Vollständigkeit vor Ort prüfen.",
                "To resolve, enter the storage location and verify that the set is complete.",
              )}
            </Text>
          )}
        </>
      )}
      {(physical || (issue && checks.condition)) && (
        <>
          <NativeSelect
            required={checks.condition}
            label={l("Festgestellter Zustand", "Observed condition")}
            value={f.condition ?? ""}
            onChange={(e) => edit("condition", e.currentTarget.value)}
            data={[
              {
                value: "",
                label: checks.condition ? "–" : l("Unverändert", "Unchanged"),
              },
              { value: "good", label: l("Intakt", "Good") },
              { value: "damaged", label: l("Beschädigt", "Damaged") },
              { value: "defective", label: l("Defekt", "Defective") },
              ...(checks.condition
                ? []
                : [{ value: "unchecked", label: l("Ungeprüft", "Unchecked") }]),
            ]}
          />
          {physical && ["good", "damaged"].includes(f.condition ?? "") && (
            <Checkbox
              label={l(
                "Nutzbarkeit geprüft und bestätigt",
                "Usability verified",
              )}
              checked={!!f.usable}
              onChange={(e) =>
                edit("usable", e.currentTarget.checked ? "yes" : "")
              }
            />
          )}
        </>
      )}
      <InspectionFields
        item={item}
        view={view}
        nfc={nfc}
        f={fields}
        edit={edit}
        inspection={checks}
      />
      {out && (
        <>
          {item.members && issue && (
            <Stack gap={4}>
              {members.length > 0 && (
                <Text size="sm">
                  {l(
                    "Zusätzlich gelten alle Einzelregeln, auch bei einer Ausnahme für den Satz.",
                    "All individual key rules also apply, even with an exception for the set.",
                  )}
                </Text>
              )}
              <Text fw={600}>
                {[
                  receipt === "required"
                    ? l(
                        "Eine Unterschrift erforderlich",
                        "One signature required",
                      )
                    : receipt === "optional"
                      ? l("Unterschrift optional", "Optional signature")
                      : l("Keine Unterschrift", "No signature"),
                  requiresPurpose &&
                    l("Zweck erforderlich", "Purpose required"),
                  requiresDeadline &&
                    l("Frist erforderlich", "Deadline required"),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </Text>
            </Stack>
          )}
          <NativeSelect
            label={l("Empfänger", "Recipient")}
            data={options(view.parties.filter((p) => p.kind !== "company"))}
            value={f.person ?? ""}
            onChange={(e) => edit("person", e.currentTarget.value)}
          />
          {!person &&
            field(
              "visitor",
              l("Einmaliger externer Empfänger", "One-time external recipient"),
              issue,
            )}
          <NativeSelect
            label={l("Firma", "Company")}
            data={options(view.parties.filter((p) => p.kind === "company"))}
            value={f.company ?? ""}
            onChange={(e) => {
              edit("company", e.currentTarget.value, { verified: "" });
            }}
          />
          {company && (
            <Checkbox
              label={l(
                "Zugehörigkeit dieser Person geprüft",
                "Affiliation of this individual verified",
              )}
              checked={!!f.verified}
              onChange={(e) =>
                edit("verified", e.currentTarget.checked ? "yes" : "")
              }
            />
          )}
          {issue && rule.emergency && !view.blocked?.includes(item.id) && (
            <Checkbox
              label={
                l("Genehmigte Ausnahme", "Approved exception") +
                " · " +
                rule.emergency.reason
              }
              checked={!!exception}
              onChange={(e) =>
                edit("exception", e.currentTarget.checked ? "yes" : "")
              }
            />
          )}
          {issue && !allowed && (
            <Alert color="orange">
              {l(
                "Für diese Person oder diesen Zeitpunkt liegt keine Freigabe vor.",
                "No approval for this person or time.",
              )}
              {blockers.map((i) => (
                <Text key={i.id} size="sm">
                  {identity(i)} ·{" "}
                  {i.rules.mode === "closed"
                    ? l("Keine reguläre Ausgabe", "No regular issue")
                    : l(
                        "Empfänger und Zeitraum prüfen",
                        "Check recipient and time window",
                      )}
                </Text>
              ))}
              {item.members &&
                [item, ...members].map((unit) => {
                  const windows =
                    unit === item && exception
                      ? [exception.recipient]
                      : unit.rules.allowed;
                  return (
                    windows.length > 0 && (
                      <details key={unit.id} className={styles.disclosure}>
                        <summary>
                          {identity(unit)} · {l("Freigaben", "Authorizations")}
                        </summary>
                        {windows.map((w, index) => {
                          const party = parties.get(w.party);
                          return (
                            party && (
                              <Text key={index} size="sm">
                                {party.name} ·{" "}
                                {party.kind === "company"
                                  ? l("Firma", "Company")
                                  : l("Person", "Person")}
                                {w.from != null &&
                                  " · " +
                                    l("ab ", "from ") +
                                    instant(w.from, view.zone)}
                                {w.until != null &&
                                  " · " +
                                    l("vor ", "before ") +
                                    instant(w.until, view.zone)}
                              </Text>
                            )
                          );
                        })}
                      </details>
                    )
                  );
                })}
            </Alert>
          )}
          {field("purpose", l("Zweck", "Purpose"), issue && requiresPurpose)}
          {field(
            "due",
            l("Rückgabe bis", "Due by"),
            issue && requiresDeadline,
            "2026-12-14T08:30+01:00",
          )}
          {due && <Text>{instant(due, view.zone)}</Text>}
        </>
      )}
      {!issue && (!checks.standalone || checks.check) && (
        <Checkbox
          label={l("Nacherfassung", "Late documentation")}
          checked={!!f.late}
          onChange={(e) => edit("late", e.currentTarget.checked ? "yes" : "")}
        />
      )}
      {f.late &&
        field(
          "occurred",
          l("Tatsächliche Feststellung", "Actual observation time"),
          true,
          "2026-12-14T08:30+01:00",
        )}
      {beforeSeal && (
        <Alert color="orange">
          {l(
            "Diese Plombe war zum angegebenen Zeitpunkt noch nicht zugeordnet. Frühere Zuordnung prüfen.",
            "This seal was not yet assigned at that time. Check the previous assignment.",
          )}
        </Alert>
      )}
      {earlierComposition && (
        <Alert color="orange">
          {l(
            "Die Feststellung liegt vor der letzten Änderung der Zuordnung. Bisherigen Satz und Zeitpunkt klären.",
            "The observation predates the last change in membership. Check the previous set and the observation time.",
          )}
        </Alert>
      )}
      {reason &&
        field(
          "reason",
          l(
            "Grund / Feststellung ohne Angaben zum Rückbringer",
            "Reason / finding without returner data",
          ),
          true,
        )}
      {out && receipt !== "none" && (
        <>
          <NativeSelect
            label={l("Empfangsbestätigung", "Receipt")}
            value={f.missing ?? ""}
            onChange={(e) => edit("missing", e.currentTarget.value)}
            data={[
              {
                value: "",
                label:
                  receipt === "required"
                    ? l("Unterschrift erforderlich", "Signature required")
                    : l("Unterschrift optional", "Optional signature"),
              },
              { value: "refused", label: l("Verweigert", "Refused") },
              { value: "cancelled", label: l("Abgebrochen", "Cancelled") },
              { value: "unavailable", label: l("Fehlt", "Missing") },
            ]}
          />
          {!f.missing && (person || m.visitor) && (!issue || allowed) && (
            <Paper withBorder p="sm">
              {readingAid && (
                <Text mb="xs" size="sm">
                  {readingAid}
                </Text>
              )}
              <Text lang="de" style={{ overflowWrap: "anywhere" }}>
                {label}
              </Text>
              <Signature
                key={version}
                onChange={(value) => {
                  setInk(value);
                  confirm(false);
                }}
              />
            </Paper>
          )}
          {issue && receipt === "required" && !ink && (
            <Alert>
              {l(
                "Vor Ausgabe unterschreiben lassen. Bereits erfolgt? Als Abweichung dokumentieren.",
                "Obtain a signature before issue. Already handed over? Document a discrepancy.",
              )}
            </Alert>
          )}
        </>
      )}
      {ready && (
        <Checkbox
          label={l(
            "Ich bestätige die tatsächliche Handlung oder Feststellung.",
            "I confirm the actual action or observation.",
          )}
          checked={confirmed}
          onChange={(e) => confirm(e.currentTarget.checked)}
        />
      )}
      {failed && (
        <Alert color="red">
          {l(
            "Nicht bestätigt. Berechtigung und Bestand aktualisieren. Bei unklarer Antwort unverändert wiederholen.",
            "Unconfirmed. Refresh access and stock. Retry unchanged if the response was lost.",
          )}
        </Alert>
      )}
      <Group>
        <Button
          disabled={!ready || !confirmed}
          loading={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await save(m);
              close();
            } catch {
              setFailed(true);
            } finally {
              setBusy(false);
            }
          }}
        >
          {l("Buchen", "Record")}
        </Button>
        <Button disabled={busy} variant="default" onClick={close}>
          {l("Abbrechen", "Cancel")}
        </Button>
      </Group>
    </Stack>
  );
}

export function EquipmentPanel({
  scope,
  nfc,
  request,
  control,
}: {
  scope: string;
  nfc?: EquipmentNfc;
  request: GuardRequest;
  control?: ReactNode;
}) {
  const q = useQuery({
    queryKey: ["equipment", scope],
    queryFn: () => request<View>("equipment"),
    gcTime: 0,
    retry: false,
    refetchInterval: 15000,
  });
  const l = useLanguage();
  if (q.isError)
    return <Alert>{l("Bestand nicht verfügbar", "Stock unavailable")}</Alert>;
  if (!q.data) return null;
  async function refresh() {
    await q.refetch();
  }
  return (
    <Stock
      view={q.data}
      nfc={nfc}
      reload={async () => (await q.refetch({ throwOnError: true })).data}
      admin={
        control ? (
          <EquipmentAdmin
            view={q.data}
            request={request}
            refresh={refresh}
            control={control}
          />
        ) : null
      }
      request={control ? request : undefined}
      save={async (move) => {
        const receipt = await request<{ state: string }>("equipment", move);
        await refresh();
        if (receipt.state !== "accepted")
          throw Error("Stock change not accepted");
      }}
      refresh={refresh}
    />
  );
}

export function Stock({
  nfc,
  reload,
  view,
  save,
  admin,
  request,
  refresh,
}: {
  view: View;
  save: Save;
  nfc?: EquipmentNfc;
  reload: () => Promise<View | undefined>;
  admin?: ReactNode;
  request?: GuardRequest;
  refresh: () => Promise<void>;
}) {
  const l = useLanguage();
  const [filter, search] = useState("");
  const [selected, select] = useState("");
  const [kind, pick] = useState("");
  const [binding, bind] = useState<string>();
  const [conflict, setConflict] = useState(false);
  const [sealVersion, setSealVersion] = useState<string>();
  const [manual, resetReader] = useState(0);
  function manualChoice() {
    bind(undefined);
    setConflict(false);
    pick("");
    resetReader((n) => n + 1);
  }
  const assignment = view.labels?.find(
    (x) => x.id === binding && x.item === selected && x.ends == null,
  );
  const rows = view.items.filter((i) =>
    [
      i.details.name,
      i.details.inventory,
      i.details.serial,
      i.details.mark,
      i.seal?.number,
      i.id,
    ].some((t) => t?.toLowerCase().includes(filter.toLowerCase())),
  );
  const item =
      binding && !assignment ? undefined : rows.find((i) => i.id === selected),
    c = item?.current;
  const place = item?.details.kind === "place";
  const hasPlaces = view.items.some((i) => i.details.kind === "place");
  const hasSets = view.items.some((i) => i.details.kind === "keyset");
  const grouped =
    !!item?.containedIn || c?.status === "contained" || c?.status === "missing";
  const keys = new Map(view.items.map((i) => [i.id, i]));
  const validSet =
    item?.details.kind !== "keyset" ||
    !!item.members?.every((id) => {
      const key = keys.get(id);
      return key?.details.kind === "key" && key.containedIn === item.id;
    });
  const actions = [
    [
      "verify",
      l("Anfangsbestand feststellen", "Verify initial custody"),
      44,
      c?.status === "unchecked",
    ],
    [
      "issue",
      l("Ausgeben", "Issue"),
      42,
      c?.status === "stored" &&
        c.usable &&
        !c.incomplete &&
        !c.absent?.length &&
        !!item &&
        (!item.seal || (sealClosed(item.seal) && !item.seal.case)) &&
        !sealUncertain(item),
    ],
    ["return", l("Zurücknehmen", "Receive"), 43, !!c?.loan],
    ["found", l("Fund feststellen", "Record finding"), 44, true],
    ["observe", l("Unklaren Verbleib melden", "Report uncertainty"), 44, true],
    [
      "discrepancy",
      l("Unzulässige Ausgabe dokumentieren", "Document irregular issue"),
      44,
      true,
    ],
    [
      "resolve",
      l("Abweichung klären", "Resolve discrepancy"),
      48,
      !!c?.case && view.validForMillis == null,
    ],
  ] as const;
  const online = view.validForMillis == null;
  const cannotCheck =
    item &&
    sealUncertain(item) &&
    view.policy?.checks?.some((k) => k === "integrity" || k === "number");
  const allowed = [
    ...(!grouped && !place ? actions : []),
    ...(item && (online || view.policy?.checks)
      ? sealActions(l, item, online)
      : []),
  ].filter(
    ([key, , bit, enabled]) =>
      validSet &&
      enabled &&
      guardCan(view.permissions, bit) &&
      !(cannotCheck && ["verify", "return", "found"].includes(key)),
  );
  const changed = !!kind && sealVersion !== item?.seal?.last;
  const editing = !changed && allowed.some(([k]) => k === kind);
  return (
    <Stack className={styles.item}>
      <Title order={3}>
        {l("Schlüssel und Betriebsmittel", "Keys and equipment")}
      </Title>
      {admin}
      {!view.policy && (
        <Alert>
          {l(
            "Aufbewahrung fehlt oder Fristen widersprechen sich.",
            "Retention is missing or conflicting.",
          )}
        </Alert>
      )}
      {view.items.length > 0 && (
        <>
          <Text size="sm">
            {l("Stand", "As of")} {instant(view.now, view.zone)} · {view.zone}
          </Text>
          {view.labelScope && !editing && (
            <EquipmentScan
              key={manual}
              view={view}
              nfc={nfc}
              reload={reload}
              select={(label) => {
                pick("");
                setConflict(false);
                search("");
                select(label?.item ?? "");
                bind(label?.id);
              }}
            />
          )}
          {(conflict || changed) && (
            <Alert color="orange">
              {l(
                "Plombe oder Zuordnung im Konflikt. Bestand und Kennzeichen prüfen und Vorgang erneut auswählen.",
                "Seal or assignment conflict. Check current stock and labels, then select the action again.",
              )}
            </Alert>
          )}
          {binding && !assignment && (
            <Alert>
              {l(
                "Zuordnung nicht mehr gültig. Bitte neu wählen.",
                "Assignment no longer valid. Select again.",
              )}
            </Alert>
          )}
          <TextInput
            label={l("Name oder Kennzeichen", "Name or identifier")}
            value={filter}
            onChange={(e) => {
              search(e.currentTarget.value);
              select("");
              manualChoice();
            }}
          />
          <NativeSelect
            label={
              hasPlaces
                ? l(
                    "Gegenstand, Satz oder Verwahrungsort",
                    "Item, set or storage location",
                  )
                : hasSets
                  ? l("Gegenstand oder Schlüsselsatz", "Item or key set")
                  : l("Einzelgegenstand", "Individual item")
            }
            value={item?.id ?? ""}
            onChange={(e) => {
              select(e.currentTarget.value);
              manualChoice();
            }}
            data={options(
              rows.map((i) => ({
                id: i.id,
                name:
                  i.details.name +
                  (i.details.kind === "place"
                    ? l(" · Verwahrungsort", " · storage location")
                    : i.details.kind === "keyset"
                      ? l(" · Satz", " · set")
                      : i.containedIn
                        ? l(" · im Satz", " · set member")
                        : "") +
                  (i.current.due && Number(i.current.due) <= Number(view.now)
                    ? l(" · überfällig", " · overdue")
                    : ""),
              })),
            )}
          />
        </>
      )}
      {item && c && (
        <Paper withBorder p="md" key={item.id} className={styles.actions}>
          <Stack>
            <Text fw={700}>{identity(item)}</Text>
            <SealSummary item={item} view={view} />
            {assignment && (
              <Text>
                {l("Erkannt", "Identified")} · {assignment.kind} ·{" "}
                {assignment.id.slice(-8)}
              </Text>
            )}
            {grouped && (
              <Stack gap="xs">
                <Alert>
                  {c.status === "missing"
                    ? l("Fehlt im Satz.", "Missing from set.")
                    : l("Dem Satz zugeordnet.", "Assigned to set.")}{" "}
                  {l(
                    "Verwahrung nur als Satz buchbar.",
                    "Custody can only be recorded as a set.",
                  )}{" "}
                  {item.containedIn && itemName(view, item.containedIn)}
                </Alert>
                {item.containedIn && (
                  <Button
                    variant="light"
                    onClick={() => {
                      search("");
                      select(item.containedIn!);
                      manualChoice();
                    }}
                  >
                    {l("Satz manuell auswählen", "Select set manually")}
                  </Button>
                )}
              </Stack>
            )}
            {!validSet && (
              <Alert color="orange">
                {l(
                  "Zuordnung unklar. Bestand aktualisieren.",
                  "Composition unclear. Refresh stock.",
                )}
              </Alert>
            )}
            {item.members && (
              <>
                <Contents
                  view={view}
                  members={item.members}
                  absent={c.absent}
                />
                {assignment && (
                  <Text size="sm">
                    {l(
                      "Der Scan bestätigt keine Vollständigkeit.",
                      "A scan cannot verify completeness.",
                    )}
                  </Text>
                )}
                {c.incomplete && (
                  <Alert color="orange">
                    {(c.unknownThrough != null || !c.absent?.length) &&
                      l(
                        "Fehlteil nicht einzeln identifiziert. ",
                        "Missing component unidentified. ",
                      )}
                    {l(
                      "Satz unvollständig. Ausgabe gesperrt. Eine ungeprüfte Annahme lässt bekannte Fehlteile offen.",
                      "Set incomplete. Issue blocked. Unchecked intake leaves missing keys unresolved.",
                    )}
                  </Alert>
                )}
              </>
            )}
            {request &&
              validSet &&
              ((item.members && guardCan(view.permissions, 45)) ||
                (["key", "keyset"].includes(item.details.kind) &&
                  guardCan(view.permissions, 49))) && (
                <CompositionAdmin
                  key={[
                    item.revision,
                    view.permissions,
                    c.last,
                    c.case,
                    c.place,
                  ].join("/")}
                  view={view}
                  item={item}
                  request={request}
                  refresh={refresh}
                />
              )}
            {request &&
              ((!place && guardCan(view.permissions, 45)) ||
                guardCan(view.permissions, 49)) && (
                <LabelAdmin
                  key={item.id + "/" + view.permissions}
                  view={view}
                  item={item}
                  request={request}
                  refresh={refresh}
                />
              )}
            {item.details.owner && (
              <Text>
                {l("Eigentümer", "Owner")} · {item.details.owner} ·{" "}
                {l("Verwaltung", "Managed by")} · {item.details.managedBy}
              </Text>
            )}
            {!grouped && !place && (
              <Text>
                {[
                  (
                    {
                      issued: l("Ausgegeben", "Issued"),
                      stored: l("Verwahrt", "Stored"),
                      unchecked: l("Ungeprüft", "Unchecked"),
                      uncertain: l("Unklar", "Uncertain"),
                    } as Record<string, string>
                  )[c.status ?? ""],
                  view.places.find((p) => p.id === c.place)?.name,
                  item.recipient,
                  (
                    {
                      good: l("Intakt", "Good"),
                      damaged: l("Beschädigt", "Damaged"),
                      defective: l("Defekt", "Defective"),
                      unchecked: l("Zustand ungeprüft", "Condition unchecked"),
                    } as Record<string, string>
                  )[c.condition ?? "unchecked"],
                  c.usable && !c.incomplete
                    ? l("nutzbar", "usable")
                    : l("gesperrt", "blocked"),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </Text>
            )}
            <Text>
              {(item as EquipmentItem & { pending?: boolean }).pending
                ? l("Lokal gespeichert", "Saved locally")
                : l("Serverbestätigt", "Server confirmed")}
            </Text>
            {!grouped && c.due && (
              <Text>
                {instant(c.due, view.zone)}{" "}
                {Number(c.due) <= Number(view.now) &&
                  l("Überfällig", "Overdue")}
              </Text>
            )}
            {!grouped && c.case && (
              <Alert color="orange">
                {l("Klärung offen", "Review pending")} · {c.case}
              </Alert>
            )}
            {view.policy && (
              <Group>
                {allowed.map(([key, label]) => (
                  <Button
                    variant={editing && key === kind ? "filled" : "light"}
                    key={key}
                    onClick={() => {
                      setConflict(false);
                      setSealVersion(item.seal?.last);
                      pick(key);
                    }}
                  >
                    {label}
                  </Button>
                ))}
              </Group>
            )}
            {view.policy && editing && (
              <Capture
                key={[kind, c.last, c.case, item.revision, view.revision].join(
                  "/",
                )}
                item={item}
                labelId={binding}
                nfc={nfc}
                view={view}
                save={async (movement) => {
                  try {
                    await save(movement);
                    if (movement.seal && binding === item.seal?.id)
                      bind(undefined);
                  } catch (error) {
                    if (
                      movement.seal &&
                      error instanceof Error &&
                      guardStatus(error) === 409
                    ) {
                      setConflict(true);
                      pick("");
                      await refresh();
                    }
                    throw error;
                  }
                }}
                kind={kind}
                close={() => pick("")}
              />
            )}
            {request && guardCan(view.permissions, 49) && (
              <History
                key={[
                  view.permissions,
                  item.seal?.last,
                  item.sealUncertain,
                ].join("/")}
                view={view}
                item={item}
                request={request}
                save={save}
                refresh={refresh}
              />
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
