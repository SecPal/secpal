// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { SiteTime } from "./site-time";
import {
  Alert,
  Button,
  Checkbox,
  Divider,
  Group,
  NativeSelect,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type {
  EquipmentItem,
  EquipmentView,
  Movement,
  GuardReceipt,
  RecipientWindow,
} from "./api.schema";
import { guardCan, guardStatus, type GuardRequest } from "./guard-client";
import { Material } from "./equipment-stock";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import {
  InspectionFields,
  SealSummary,
  inspectionFor,
  sealActions,
} from "./equipment-seals";
import { LabelAdmin } from "./equipment-labels";
import { EquipmentAdmin, History, movementName } from "./equipment-admin";
import {
  CompositionAdmin,
  Contents,
  identity,
  itemName,
} from "./equipment-keysets";
import {
  AddItem,
  canIssue,
  cannotCheck,
  draft,
  matches,
  selectable,
  supportsBatch,
  validSet,
  versionOf,
  type Draft,
  type Fields,
} from "./equipment-selection";
import {
  PasskeyConfirmation,
  ReceiptChannel,
  type ReceiptStop,
  type Save,
} from "./equipment-receipt";
import styles from "./tenants.module.css";

export const equipmentMask = ((1n << 53n) - 1n) ^ ((1n << 41n) - 1n);
export type View = EquipmentView & {
  prepared?: number;
  validForMillis?: number;
  latest?: number;
  movementBytes?: number;
};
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
      : "") +
    (m.personal ? " Persönliche Überlassung." : "")
  );
}

const rasterBytes = (320 * 128) / 8;
const base64Length = 4 * Math.ceil(rasterBytes / 3);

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
          const raster = new Uint8Array(rasterBytes);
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

function prepare(
  item: EquipmentItem,
  line: Draft,
  recipient: Fields,
  kind: string,
  view: View,
  byId: Map<string, EquipmentItem>,
) {
  const { id, label: labelId } = line;
  const fields = { ...recipient, ...line.fields };
  const f = fields,
    c = item.current,
    rule = item.rules;
  const issue = kind === "issue",
    out = issue || kind === "discrepancy",
    physical = [
      "verify",
      "found",
      "return",
      "resolve",
      "transfer",
      "receive",
      "inspect",
    ].includes(kind);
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
    confirmed: false,
    item: item.id,
    ...checks.evidence,
    ...(["inspect", "transfer", "retire"].includes(kind) && {
      source: c.place,
    }),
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
          ...(f.personal && { personal: true }),
        }
      : {}),
    ...(physical
      ? {
          place: kind === "inspect" ? c.place : f.place || undefined,
          condition: f.condition || undefined,
          usable: f.condition ? !!f.usable : undefined,
        }
      : {}),
    ...(kind === "resolve" ? { target: c.case } : {}),
    ...(f.late ? { late: true, occurred: date(f.occurred ?? "") } : {}),
    reason: reason ? f.reason?.trim() || undefined : undefined,
  };
  function eligible(w: RecipientWindow) {
    return (
      (w.party === person?.id || w.party === company?.id) &&
      (w.from == null || Number(w.from) <= Number(view.now)) &&
      (w.until == null || Number(w.until) > Number(view.latest ?? view.now))
    );
  }
  const members = (item.members ?? []).map((id) => byId.get(id)!);
  const receipts = [
    exception?.receipt ?? rule.receipt ?? view.policy?.receipt,
    ...members.map((i) => i.rules.receipt ?? view.policy?.receipt),
  ];
  const passkey = issue && receipts.includes("passkey");
  const receipt = passkey
    ? "passkey"
    : receipts.includes("required")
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
    (kind !== "transfer" || m.place !== c.place) &&
    !beforeSeal &&
    !earlierComposition &&
    (!issue ||
      (!!(person || m.visitor) &&
        allowed &&
        (!passkey ||
          (person?.kind === "employee" &&
            !company &&
            receipts.every((mode) => mode === "passkey"))) &&
        (!f.personal || person?.kind === "employee") &&
        (!f.company || !!company) &&
        (!requiresPurpose || !!m.purpose) &&
        (!requiresDeadline || !!due))) &&
    (kind !== "resolve" ||
      (inspection !== "incomplete" &&
        (!c.incomplete || inspection === "complete"))) &&
    (!out || !company || !!f.verified) &&
    (!m.place || view.places.some((p) => p.id === m.place)) &&
    (!physical ||
      !!m.place ||
      (kind === "resolve" && c.status !== "uncertain")) &&
    (!f.due || (!!due && due > Number(view.latest ?? view.now))) &&
    (!reason || !!m.reason) &&
    (!f.late || !!m.occurred);

  return {
    item,
    fields,
    m,
    checks,
    ready,
    receipt,
    requiresPurpose,
    requiresDeadline,
    allowed,
    blockers,
    earlierComposition,
    beforeSeal,
    members,
    exception,
    due,
    inspection,
    reason,
    physical,
    issue,
    out,
    name,
  };
}

type Prepared = ReturnType<typeof prepare>;
type Edit = (key: string, value: string, reset?: Fields) => void;
function MovementFields({
  line,
  view,
  nfc,
  edit,
  multiple,
}: {
  line: Prepared;
  view: View;
  nfc?: EquipmentNfc;
  edit: Edit;
  multiple: boolean;
}) {
  const l = useLanguage();
  const {
    item,
    fields,
    m,
    checks,
    receipt,
    requiresPurpose,
    requiresDeadline,
    allowed,
    blockers,
    earlierComposition,
    beforeSeal,
    members,
    exception,
    due,
    inspection,
    reason,
    physical,
    issue,
    out,
  } = line;
  const f = fields,
    c = item.current,
    rule = item.rules,
    kind = m.kind;
  const parties = new Map(view.parties.map((p) => [p.id, p]));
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
  return (
    <Stack>
      {physical && (
        <>
          {kind !== "inspect" && (
            <NativeSelect
              required={kind !== "resolve" || c.status === "uncertain"}
              label={l("Tatsächliche Verwahrung", "Actual storage")}
              data={options(
                view.places.filter(
                  (p) => kind !== "transfer" || p.id !== c.place,
                ),
              )}
              value={f.place ?? ""}
              onChange={(e) => edit("place", e.currentTarget.value)}
            />
          )}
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
                  ...(["resolve", "transfer"].includes(kind)
                    ? []
                    : [
                        {
                          value: "incomplete",
                          label: l("Unvollständig", "Incomplete"),
                        },
                      ]),
                ]}
                value={inspection}
                onChange={(e) =>
                  edit(
                    "inspection",
                    e.currentTarget.value,
                    Object.fromEntries(members.map((key) => [key.id, ""])),
                  )
                }
              />
              {inspection === "incomplete" && (
                <Stack gap="sm">
                  <Text size="sm">
                    {l(
                      "Jetzt festgestellte Fehlteile auswählen. Weitere Fehlteile im Grund beschreiben. Bekannte Lücken bleiben bis zur bestätigten Vollständigkeit offen.",
                      "Select keys observed missing now. Describe any other gaps in the reason. Known gaps remain until completeness is verified.",
                    )}
                  </Text>
                  {members.map((member) => (
                    <Checkbox
                      key={member.id}
                      label={l("Fehlt", "Missing") + " · " + identity(member)}
                      checked={!!f[member.id]}
                      onChange={(e) =>
                        edit(member.id, e.currentTarget.checked ? "yes" : "")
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
            onChange={(e) =>
              edit("condition", e.currentTarget.value, { usable: "" })
            }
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
          {issue && (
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
                  receipt === "passkey"
                    ? l(
                        "Passkey erforderlich (online)",
                        "Passkey required (online)",
                      )
                    : receipt === "required"
                      ? l(
                          "Eine Unterschrift erforderlich",
                          "One signature required",
                        )
                      : receipt === "optional"
                        ? l("Unterschrift optional", "Optional signature")
                        : multiple
                          ? l(
                              "Keine eigene Unterschrift erforderlich",
                              "No separate signature required",
                            )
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
          {exception?.review && (
            <Text size="sm">
              {l("Nachprüfung erforderlich", "Review required")}
            </Text>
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
              {rule.mode === "closed" && !exception && (
                <Text size="sm">
                  {l("Keine reguläre Ausgabe", "No regular issue")}
                </Text>
              )}
            </Alert>
          )}
          {issue &&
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
          {field("purpose", l("Zweck", "Purpose"), issue && requiresPurpose)}
          {field(
            "due",
            l("Rückgabe bis", "Due by"),
            issue && requiresDeadline,
            "2026-12-14T08:30+01:00",
          )}
          {due && (
            <Text>
              {instant(due, view.zone)} · {view.zone}
            </Text>
          )}
          {f.due && (!due || due <= Number(view.latest ?? view.now)) && (
            <Alert color="orange">
              {l(
                "Zukünftigen Zeitpunkt mit Zeitzone eingeben.",
                "Enter a future time with a time zone.",
              )}
            </Alert>
          )}
        </>
      )}
      {!multiple && !issue && (!checks.standalone || checks.check) && (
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
    </Stack>
  );
}

function Recipient({
  view,
  issue,
  f,
  edit,
}: {
  view: View;
  issue: boolean;
  f: Fields;
  edit: Edit;
}) {
  const l = useLanguage();
  const personal = !!f.personal;
  const party = view.parties.find((p) => p.id === f.person);
  return (
    <Stack gap="sm">
      {issue &&
        supportsBatch(view) &&
        view.parties.some((p) => p.kind === "employee") && (
          <Checkbox
            label={l("Persönliche Überlassung", "Personal assignment")}
            description={l(
              "Längerfristig an Beschäftigte, ohne automatische Rückgabefrist. Gegenstandsregeln gelten weiterhin.",
              "Long-term employee loan without an automatic due date. Item rules still apply.",
            )}
            checked={personal}
            onChange={(e) =>
              edit("personal", e.currentTarget.checked ? "yes" : "", {
                visitor: "",
                company: "",
                verified: "",
                person: party?.kind === "employee" ? party.id : "",
              })
            }
          />
        )}
      <NativeSelect
        label={l("Empfänger", "Recipient")}
        data={options(
          view.parties.filter((p) =>
            personal ? p.kind === "employee" : p.kind !== "company",
          ),
        )}
        value={f.person ?? ""}
        onChange={(e) =>
          edit("person", e.currentTarget.value, { visitor: "", verified: "" })
        }
      />
      {personal && !party && (
        <Text size="sm">
          {l("Beschäftigte Person auswählen.", "Select an employee.")}
        </Text>
      )}
      {!personal && (
        <>
          {!party && (
            <TextInput
              label={l(
                "Einmaliger externer Empfänger",
                "One-time external recipient",
              )}
              required={issue}
              maxLength={100}
              value={f.visitor ?? ""}
              onChange={(e) =>
                edit("visitor", e.currentTarget.value, { verified: "" })
              }
            />
          )}
          <NativeSelect
            label={l("Firma", "Company")}
            data={options(view.parties.filter((p) => p.kind === "company"))}
            value={f.company ?? ""}
            onChange={(e) => {
              edit("company", e.currentTarget.value, { verified: "" });
            }}
          />
          {f.company && (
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
        </>
      )}
    </Stack>
  );
}

// Android's protected envelope has a byte budget. Account for the escapes
// added by JSONObject when serializing strings, including signature base64.
function encodedSize(m: Movement) {
  const payload = JSON.stringify(m)
    .replaceAll("/", "\\/")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
  return new TextEncoder().encode(payload).length;
}

function Confirmation({
  lines,
  missing,
  changeMissing,
  view,
  save,
  close,
  busy,
  setBusy,
}: {
  lines: Prepared[];
  missing: string;
  changeMissing: (value: string) => void;
  view: View;
  save: Save;
  close: () => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const l = useLanguage();
  const saving = useRef(false);
  const { name, issue, out } = lines[0]!;
  const { i18n } = useTranslation();
  const [ink, setInk] = useState<string | null>(null);
  const [confirmed, confirm] = useState(false);
  const [failed, fail] = useState<number>();
  const receipt = lines.some((line) => line.receipt === "required")
    ? "required"
    : lines.some((line) => line.receipt === "optional")
      ? "optional"
      : "none";
  const complete = lines.every((line) => line.ready);
  const label = lines.map(({ item, m }) => statement(item, m, name)).join("\n");
  const movements = lines.map((line) => ({
    ...line.m,
    confirmed: true,
    ...(missing && line.receipt !== "none" && { missing }),
  }));
  const m: Movement = {
    ...movements[0]!,
    ...(lines.length > 1 && { additional: movements.slice(1) }),
    ...(ink && { ink, declaration: label }),
  };
  if (issue && lines.some((line) => line.receipt === "passkey"))
    return (
      <PasskeyConfirmation
        movement={m}
        ready={complete && lines.every((line) => line.receipt === "passkey")}
        save={save}
        close={close}
        busy={busy}
        setBusy={setBusy}
      />
    );
  const oversized =
    view.movementBytes != null && encodedSize(m) > view.movementBytes;
  // The raster has a fixed base64 length. Escaped slashes in the actual
  // signature can still increase the size, so check the final record too.
  const signatureTooLarge =
    !missing &&
    !ink &&
    out &&
    receipt !== "none" &&
    view.movementBytes != null &&
    encodedSize({ ...m, ink: "", declaration: label }) + base64Length >
      view.movementBytes;
  const showSignature =
    !signatureTooLarge &&
    !missing &&
    (m.person || m.visitor) &&
    (!issue || complete);
  const ready =
    complete && !oversized && (!issue || receipt !== "required" || !!ink);
  return (
    <Stack inert={busy}>
      {out && receipt !== "none" && (
        <>
          {lines.length > 1 && (
            <Text fw={600}>
              {l(
                "Eine gemeinsame Unterschrift gilt für alle aufgeführten Gegenstände und Sätze.",
                "One signature covers all listed items and sets.",
              )}
            </Text>
          )}
          <NativeSelect
            label={l("Empfangsbestätigung", "Receipt")}
            value={missing}
            onChange={(e) => changeMissing(e.currentTarget.value)}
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
          {signatureTooLarge && !oversized && (
            <Alert color="orange">
              {issue && receipt === "required"
                ? l(
                    "Mit Erklärung und Pflichtunterschrift ist der Vorgang zu groß für die Offline-Speicherung. Vor der Ausgabe die Auswahl verkleinern oder online buchen.",
                    "With the statement and required signature, this record is too large to save offline. Reduce the selection or record it online before issue.",
                  )
                : l(
                    "Mit Erklärung und Unterschrift ist der Vorgang zu groß für die Offline-Speicherung. Ohne Unterschrift fortfahren, die Auswahl verkleinern oder online buchen.",
                    "With the statement and signature, this record is too large to save offline. Continue without a signature, reduce the selection or record it online.",
                  )}
            </Alert>
          )}
          {showSignature && (
            <Paper withBorder p="sm">
              {!i18n.language.startsWith("de") && (
                <>
                  <Text size="sm">
                    By signing the German statement below, I, {name},
                    acknowledge receipt of all listed items
                    {m.personal ? " on personal assignment" : ""}.
                  </Text>
                  {lines.map(({ m, item, due, exception }) => (
                    <Text key={m.id} size="sm">
                      {item.details.name}
                      {item.members
                        ? item.members.length
                          ? " as one set with the listed keys"
                          : " as one set without individual registration"
                        : ""}{" "}
                      · Purpose · {m.purpose ?? "–"} · Due ·{" "}
                      {due ? instant(due, view.zone) : "–"} · Exception ·{" "}
                      {exception?.reason ?? "–"}
                    </Text>
                  ))}
                </>
              )}
              <Text
                lang="de"
                style={{ overflowWrap: "anywhere", whiteSpace: "pre-line" }}
              >
                {label}
              </Text>
              <Signature
                onChange={(value) => {
                  setInk(value);
                  confirm(false);
                }}
              />
            </Paper>
          )}
          {issue && receipt === "required" && !ink && !signatureTooLarge && (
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

      {oversized && (
        <Alert color="orange">
          {l(
            "Der Vorgang ist zu groß für die Offline-Speicherung. Weniger Gegenstände gleichzeitig buchen.",
            "This record is too large to save offline. Record fewer items at a time.",
          )}
        </Alert>
      )}
      {failed !== undefined && (
        <Alert color="red">
          {failed === 409
            ? l(
                "Bestand oder Regel geändert. Alle Positionen prüfen und erneut auswählen.",
                "Stock or policy changed. Review and reselect all items.",
              )
            : failed === 422
              ? l(
                  "Nicht gebucht. Angaben, Prüfungen und Empfängerregeln kontrollieren.",
                  "Not recorded. Check entries, inspections and recipient rules.",
                )
              : l(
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
            if (saving.current) return;
            saving.current = true;
            setBusy(true);
            try {
              await save(m);
              close();
            } catch (error) {
              fail(error instanceof Error ? guardStatus(error) : 0);
            } finally {
              saving.current = false;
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

function Capture({
  item,
  labelId,
  nfc,
  view,
  save,
  kind,
  close,
  reload,
  focused = false,
}: {
  item?: EquipmentItem;
  labelId?: string;
  nfc?: EquipmentNfc;
  view: View;
  save: Save;
  kind: string;
  close: () => void;
  reload: () => Promise<View | undefined>;
  focused?: boolean;
}) {
  const l = useLanguage();
  const keys = new Map(view.items.map((i) => [i.id, i]));
  const [lines, setLines] = useState<Draft[]>(() =>
    item ? [draft(item, view, keys, labelId)] : [],
  );
  const [recipient, setRecipient] = useState<Fields>({});
  const [version, redraw] = useState(0);
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(!item);
  const issue = kind === "issue";
  const batch = issue || kind === "return";
  const multiple = lines.length > 1;
  const prepared = lines.map((line) => {
    const current = keys.get(line.item);
    if (
      !current ||
      versionOf(current, view, keys, line.label) !== line.version ||
      ((multiple || recipient.personal) && !supportsBatch(view)) ||
      (batch && !selectable(current, kind, view, keys)) ||
      (line.label &&
        !view.labels?.some(
          (x) => x.item === line.item && x.id === line.label && x.ends == null,
        ))
    )
      return null;
    return prepare(current, line, recipient, kind, view, keys);
  });
  const invalidate = () => redraw((v) => v + 1);
  function edit(id: string): Edit {
    return (key, value, reset) => {
      invalidate();
      const change = { [key]: value, ...reset };
      if (!id) setRecipient((prev) => ({ ...prev, missing: "", ...change }));
      else
        setLines((prev) =>
          prev.map((line) =>
            line.id === id
              ? { ...line, fields: { ...line.fields, ...change } }
              : line,
          ),
        );
    };
  }
  const selecting = batch && !focused && (adding || !lines.length);
  const complete = prepared.filter((line) => line !== null);
  return (
    <Stack>
      <Stack inert={busy}>
        {batch && (
          <>
            <Title order={4}>
              {issue ? l("Ausgabe", "Issue") : l("Rücknahme", "Receive")} ·{" "}
              {lines.length}
            </Title>
            <Text size="sm">
              {l("Stand", "As of")} {instant(view.now, view.zone)} · {view.zone}
            </Text>
            <Text size="sm">
              {issue
                ? l(
                    "Alle ausgewählten Gegenstände gehen an dieselbe Person.",
                    "All selected items go to the same person.",
                  )
                : l(
                    "Nur tatsächlich angenommene Gegenstände auswählen. Alle anderen Rückgaben bleiben offen.",
                    "Select only items actually received. All other loans stay open.",
                  )}
            </Text>
          </>
        )}
        {(issue || kind === "discrepancy") && (
          <Recipient view={view} issue={issue} f={recipient} edit={edit("")} />
        )}
        {selecting ? (
          <AddItem
            view={view}
            kind={kind}
            keys={keys}
            nfc={nfc}
            reload={reload}
            lines={lines}
            add={(line) => {
              invalidate();
              setLines((prev) => [...prev, line]);
            }}
            done={() => setAdding(false)}
          />
        ) : (
          batch &&
          supportsBatch(view) &&
          !focused &&
          !lines.some((line) => line.fields.late) && (
            <Button variant="light" onClick={() => setAdding(true)}>
              {l("Weiteren Gegenstand hinzufügen", "Add another item")}
            </Button>
          )
        )}
        {lines.map((line, index) => {
          const ready = prepared[index];
          const unit = ready?.item;
          const assigned = view.labels?.find(
            (x) => x.id === line.label && x.item === line.item,
          );
          const c = unit?.current;
          return (
            <Stack
              gap="xs"
              key={line.id}
              role={batch ? "group" : undefined}
              aria-label={batch ? itemName(view, line.item) : undefined}
            >
              {multiple && <Divider />}
              {batch && (
                <Group justify="space-between">
                  <Text fw={700}>
                    {index + 1}. {itemName(view, line.item)}
                  </Text>
                  {!focused && (
                    <Button
                      size="xs"
                      variant="subtle"
                      onClick={() => {
                        invalidate();
                        setLines((prev) =>
                          prev.filter((d) => d.id !== line.id),
                        );
                        setAdding(true);
                      }}
                    >
                      {l("Entfernen", "Remove")}
                    </Button>
                  )}
                </Group>
              )}
              {!ready || !unit || !c ? (
                <Alert color="orange">
                  {l(
                    "Bestand, Kennzeichen oder Regel geändert. Position erneut auswählen.",
                    "Stock, label or rules changed. Select this item again.",
                  )}
                </Alert>
              ) : (
                <>
                  {batch && (
                    <>
                      {assigned && (
                        <Text size="sm">
                          {l("Erkannt", "Identified")} · {assigned.kind} ·{" "}
                          {assigned.id.slice(-8)}
                        </Text>
                      )}
                      <Text size="sm">
                        {[
                          view.places.find((p) => p.id === c.place)?.name,
                          unit.recipient,
                          c.personal &&
                            l("Persönliche Überlassung", "Personal assignment"),
                          c.due && instant(c.due, view.zone),
                          c.due &&
                            Number(c.due) <= Number(view.now) &&
                            l("Überfällig", "Overdue"),
                          c.condition === "damaged" &&
                            l("Beschädigt", "Damaged"),
                          c.condition === "defective" &&
                            l("Defekt", "Defective"),
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </Text>
                      {c.case && (
                        <Alert color="orange">
                          {l("Klärung offen", "Review pending")} · {c.case}
                        </Alert>
                      )}
                      {unit.members && (
                        <Contents
                          view={view}
                          members={unit.members}
                          absent={c.absent}
                        />
                      )}
                      {c.incomplete && (
                        <Alert color="orange">
                          {l(
                            "Satz unvollständig. Bekannte Fehlteile bleiben bis zur Prüfung offen.",
                            "Set incomplete. Known missing keys remain unresolved until checked.",
                          )}
                        </Alert>
                      )}
                      <SealSummary item={unit} view={view} />
                    </>
                  )}
                  {!selecting && (
                    <MovementFields
                      line={ready}
                      view={view}
                      nfc={nfc}
                      edit={edit(line.id)}
                      multiple={multiple}
                    />
                  )}
                </>
              )}
            </Stack>
          );
        })}
      </Stack>
      {selecting || complete.length !== lines.length || !complete.length ? (
        <Button variant="default" disabled={busy} onClick={close}>
          {l("Abbrechen", "Cancel")}
        </Button>
      ) : (
        <Confirmation
          key={JSON.stringify([
            version,
            complete[0]?.name,
            ...complete.map((line) => line.ready),
          ])}
          lines={complete}
          missing={recipient.missing ?? ""}
          changeMissing={(value) => edit("")("missing", value)}
          view={view}
          save={save}
          close={close}
          busy={busy}
          setBusy={setBusy}
        />
      )}
    </Stack>
  );
}
type Focus = {
  item: string;
  loan: string;
  showProof: boolean;
  refresh: () => Promise<void>;
};

export function EquipmentPanel({
  initialItem,
  onMovement,
  onReceiptStop,
  scope,
  nfc,
  request,
  control,
  focus,
}: {
  scope: string;
  initialItem?: string;
  onMovement?: () => Promise<unknown>;
  onReceiptStop?: ReceiptStop;
  nfc?: EquipmentNfc;
  request: GuardRequest;
  control?: ReactNode;
  focus?: Focus;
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
    await focus?.refresh();
    await onMovement?.();
  }
  return (
    <ReceiptChannel.Provider value={{ request, onStop: onReceiptStop }}>
      <Stock
        view={q.data}
        initialItem={initialItem}
        focus={focus}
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
        request={control || focus?.showProof ? request : undefined}
        save={async (move, proof) => {
          let receipt: GuardReceipt;
          try {
            receipt = await request<GuardReceipt>(
              proof ? "equipment-receipt" : "equipment",
              proof ?? move,
            );
          } catch (error) {
            if (
              (move.kind === "issue" || move.kind === "return") &&
              error instanceof Error &&
              guardStatus(error) === 409
            )
              await refresh();
            throw error;
          }
          await refresh();
          if (receipt.state !== "accepted" && !receipt.outcomes?.length)
            throw Object.assign(Error("Stock change not accepted"), {
              status: 409,
            });
          return receipt;
        }}
        refresh={refresh}
      />
    </ReceiptChannel.Provider>
  );
}

export function Stock({
  initialItem,
  nfc,
  reload,
  view,
  save,
  admin,
  focus,
  request,
  refresh,
}: {
  view: View;
  save: Save;
  nfc?: EquipmentNfc;
  reload: () => Promise<View | undefined>;
  admin?: ReactNode;
  initialItem?: string;
  focus?: Focus;
  request?: GuardRequest;
  refresh: () => Promise<void>;
}) {
  const l = useLanguage();
  const [filter, search] = useState("");
  const [selected, select] = useState(focus?.item ?? initialItem ?? "");
  const resultRef = useRef<HTMLDivElement>(null);
  const [result, setResult] = useState<{
    kind: string;
    items: { id: string; state: string }[];
  }>();
  const [kind, pick] = useState("");
  useEffect(() => {
    if (result && !kind) resultRef.current?.focus();
  }, [result, kind]);
  const [binding, bind] = useState<string>();
  const [conflict, setConflict] = useState(false);
  const [sealVersion, setSealVersion] = useState<string>();
  const [manual, resetReader] = useState(0);
  function manualChoice() {
    setResult(undefined);
    bind(undefined);
    setConflict(false);
    pick("");
    resetReader((n) => n + 1);
  }
  const assignment = view.labels?.find(
    (x) => x.id === binding && x.item === selected && x.ends == null,
  );
  const rows = view.items.filter((i) => matches(i, filter));
  const item =
      binding && !assignment ? undefined : rows.find((i) => i.id === selected),
    c = item?.current;
  const material = item?.details.kind === "material";
  const place = item?.details.kind === "place";
  const hasMaterials = view.items.some((i) => i.details.kind === "material");
  const hasUnits = view.items.some(
    (i) => !["material", "place"].includes(i.details.kind),
  );
  const hasPlaces = view.items.some((i) => i.details.kind === "place");
  const hasSets = view.items.some((i) => i.details.kind === "keyset");
  const grouped =
    !!item?.containedIn || c?.status === "contained" || c?.status === "missing";
  const keys = new Map(view.items.map((i) => [i.id, i]));
  const intactSet = !item || validSet(item, keys);
  const actions = [
    [
      "verify",
      l("Anfangsbestand feststellen", "Verify initial custody"),
      44,
      c?.status === "unchecked",
    ],
    [
      "receive",
      l("Zugang buchen", "Receive into stock"),
      43,
      view.stockEnabled && ["unchecked", "retired"].includes(c?.status ?? ""),
    ],
    [
      "inspect",
      l("Bestand und Zustand prüfen", "Check stock and condition"),
      44,
      view.stockEnabled && c?.status === "stored",
    ],
    [
      "transfer",
      l("Umlagern", "Move to another location"),
      42,
      view.stockEnabled &&
        c?.status === "stored" &&
        !c.incomplete &&
        view.places.length > 1,
    ],
    [
      "retire",
      l("Abgang buchen", "Remove from stock"),
      48,
      view.stockEnabled && c?.status === "stored" && !c.incomplete,
    ],
    ["issue", l("Ausgeben", "Issue"), 42, !!item && canIssue(item)],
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
  const conditionLabel = (condition?: string | null) =>
    (
      ({
        good: l("Intakt", "Good"),
        damaged: l("Beschädigt", "Damaged"),
        defective: l("Defekt", "Defective"),
        unchecked: l("Zustand ungeprüft", "Condition unchecked"),
      }) as Record<string, string>
    )[condition ?? "unchecked"];
  const online = view.validForMillis == null;
  // The outcome belongs to this booking. Even a recorded finding may
  // leave the current stock projection uncertain.
  const saveCapture: Save = async (movement, proof) => {
    const receipt = await save(movement, proof);
    const all = [movement, ...(movement.additional ?? [])];
    const states = new Map(
      receipt?.outcomes?.map((outcome) => [outcome.id, outcome.state]),
    );
    setResult({
      kind: movement.kind,
      items: all.map((line) => ({
        id: line.item,
        state: online
          ? (states.get(line.id) ?? receipt?.state ?? "unknown")
          : "pending",
      })),
    });
  };
  const checkBlocked = item && cannotCheck(item, view);
  const allowed = [
    ...(!grouped && !place && !material ? actions : []),
    ...(item && !material && (online || view.policy?.checks)
      ? sealActions(l, item, online)
      : []),
  ].filter(
    ([key, , bit, enabled]) =>
      intactSet &&
      enabled &&
      guardCan(view.permissions, bit) &&
      (!focus ||
        [
          "return",
          "found",
          "observe",
          "resolve",
          "seal-check",
          "seal-resolve",
        ].includes(key)) &&
      !(
        checkBlocked &&
        [
          "verify",
          "return",
          "found",
          "inspect",
          "transfer",
          "receive",
        ].includes(key)
      ),
  );
  const changed = !!kind && sealVersion !== item?.seal?.last;
  const editing = !changed && allowed.some(([k]) => k === kind);
  if (focus && (!c?.personal || c.loan !== focus.loan))
    return (
      <Alert>
        {l(
          "Überlassung nicht mehr aktuell.",
          "This assignment is no longer current.",
        )}
      </Alert>
    );
  if (
    view.policy &&
    ((kind === "issue" && guardCan(view.permissions, 42)) ||
      (kind === "return" && guardCan(view.permissions, 43)))
  )
    return (
      <Paper
        withBorder
        p="md"
        className={styles.actions}
        style={{ overflowWrap: "anywhere" }}
      >
        <Capture
          item={item}
          labelId={binding}
          nfc={nfc}
          view={view}
          kind={kind}
          reload={reload}
          focused={!!focus}
          save={async (movement, proof) => {
            await saveCapture(movement, proof);
            if (movement.item !== selected || movement.additional) select("");
            if (
              movement.label !== binding ||
              movement.additional ||
              (movement.seal && binding === item?.seal?.id)
            )
              bind(undefined);
          }}
          close={() => pick("")}
        />
      </Paper>
    );
  function start(action: string) {
    search("");
    select("");
    manualChoice();
    pick(action);
  }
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
      {result && (
        <Alert
          role="status"
          tabIndex={-1}
          ref={resultRef}
          color={
            !online
              ? "blue"
              : result.items.every((row) => row.state === "accepted")
                ? "green"
                : "orange"
          }
        >
          <Text fw={600}>
            {movementName(l, result.kind)} · {result.items.length}
          </Text>
          {result.items.map(({ id, state }) => (
            <Text key={id}>
              {itemName(view, id)} ·{" "}
              {state === "pending"
                ? l(
                    "Lokal gespeichert, Bestätigung ausstehend",
                    "Saved locally, confirmation pending",
                  )
                : state === "accepted"
                  ? l("Serverbestätigt", "Server confirmed")
                  : state === "declined"
                    ? l("Zurückgewiesen", "Declined")
                    : state === "purged"
                      ? l("Beleg gelöscht", "Record purged")
                      : l(
                          "Zurückgehalten. Bestand und Verlauf prüfen.",
                          "Withheld. Review stock and history.",
                        )}
            </Text>
          ))}
        </Alert>
      )}
      {!focus && view.items.length > 0 && (
        <>
          <Text size="sm">
            {l("Stand", "As of")} {instant(view.now, view.zone)} · {view.zone}
          </Text>
          {view.policy && supportsBatch(view) && hasUnits && !editing && (
            <Group>
              {guardCan(view.permissions, 42) && (
                <Button variant="light" onClick={() => start("issue")}>
                  {result?.kind === "issue"
                    ? l("Nächster Empfänger", "Next recipient")
                    : l("Sammelausgabe", "Issue multiple items")}
                </Button>
              )}
              {guardCan(view.permissions, 43) && (
                <Button variant="light" onClick={() => start("return")}>
                  {l("Sammelrücknahme", "Receive multiple items")}
                </Button>
              )}
            </Group>
          )}
          {view.labelScope && !editing && (
            <EquipmentScan
              key={manual}
              view={view}
              nfc={nfc}
              reload={reload}
              select={(label) => {
                setResult(undefined);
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
              hasMaterials
                ? !hasUnits
                  ? l("Verbrauchsmaterial", "Consumable")
                  : l(
                      "Material, Gegenstand oder Ort",
                      "Material, item or location",
                    )
                : hasPlaces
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
                  (i.details.kind === "material"
                    ? l(" · Material", " · consumable")
                    : i.details.kind === "place"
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
            {material ? (
              <Material item={item} view={view} save={save} />
            ) : (
              <SealSummary item={item} view={view} />
            )}
            {!place && (
              <Text size="sm">
                {[
                  item.details.home &&
                    l("Üblicher Ort", "Usual storage") +
                      " · " +
                      view.places.find((p) => p.id === item.details.home)?.name,
                  item.details.owner &&
                    l("Eigentum", "Owner") + " · " + item.details.owner,
                  item.details.managedBy &&
                    l("Verwaltung", "Managed by") +
                      " · " +
                      item.details.managedBy,
                ]
                  .filter(Boolean)
                  .join(" / ")}
              </Text>
            )}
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
            {!intactSet && (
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
            {!focus &&
              request &&
              intactSet &&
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
            {!focus &&
              request &&
              !material &&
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
            {!grouped &&
              !place &&
              !material &&
              (c.status === "uncertain" ? (
                <Alert>
                  <Text fw={700}>
                    {l(
                      "Ungeklärter Verbleib · Ausgabe gesperrt",
                      "Custody uncertain · Issue blocked",
                    )}
                  </Text>
                  <Text>
                    {l("Bestandsabgleich erforderlich.", "Reconcile stock.")}
                  </Text>
                  <Text>
                    {l(
                      "Zuletzt dokumentierter Zustand",
                      "Last recorded condition",
                    )}{" "}
                    · {conditionLabel(c.condition)}
                  </Text>
                </Alert>
              ) : (
                <Text>
                  {[
                    (
                      {
                        retired: l("Ausgemustert", "Removed from stock"),
                        issued: l("Ausgegeben", "Issued"),
                        stored: l("Verwahrt", "Stored"),
                        unchecked: l("Ungeprüft", "Unchecked"),
                        uncertain: l("Unklar", "Uncertain"),
                      } as Record<string, string>
                    )[c.status ?? ""],
                    view.places.find((p) => p.id === c.place)?.name,
                    item.recipient,
                    c.personal &&
                      l("Persönliche Überlassung", "Personal assignment"),
                    conditionLabel(c.condition),
                    c.usable && !c.incomplete
                      ? l("nutzbar", "usable")
                      : l("gesperrt", "blocked"),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </Text>
              ))}
            {view.prepared != null && (
              <Text size="sm">
                {l("Datenstand", "Snapshot")} ·{" "}
                <SiteTime
                  iso={new Date(view.prepared).toISOString()}
                  zone={view.zone}
                />
              </Text>
            )}
            {!material && c.status !== "uncertain" && (
              <Text>
                {(item as EquipmentItem & { pending?: boolean }).pending
                  ? l("Lokal gespeichert", "Saved locally")
                  : l("Serverbestätigt", "Server confirmed")}
              </Text>
            )}
            {!grouped && c.status !== "uncertain" && c.due && (
              <Text>
                {instant(c.due, view.zone)}{" "}
                {Number(c.due) <= Number(view.now) &&
                  l("Überfällig", "Overdue")}
              </Text>
            )}
            {!grouped && c.status !== "uncertain" && c.case && (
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
                      setResult(undefined);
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
                reload={reload}
                labelId={binding}
                nfc={nfc}
                view={view}
                save={async (movement) => {
                  try {
                    await saveCapture(movement);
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
                loan={focus?.loan}
                key={[
                  view.permissions,
                  item.seal?.last,
                  item.sealUncertain,
                ].join("/")}
                view={view}
                item={item}
                request={request}
                save={async (m) => {
                  await save(m);
                }}
                refresh={refresh}
              />
            )}
          </Stack>
        </Paper>
      )}
    </Stack>
  );
}
