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
import { guardCan, type GuardRequest } from "./guard-client";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import { LabelAdmin } from "./equipment-labels";
import { EquipmentAdmin, History } from "./equipment-admin";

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
  return `Ich bestätige den Empfang von ${item.details.name} (${item.id}) als ${name}. Zweck: ${m.purpose ?? "–"}. Rückgabe (UTC): ${m.due ? new Date(Number(m.due)).toISOString() : "–"}. Ausnahme: ${m.emergency ? item.rules.emergency?.reason : "–"}. Vorgang: ${m.id}.`;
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
  view,
  save,
  kind,
  close,
}: {
  item: EquipmentItem;
  labelId?: string;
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
  function edit(key: string, value: string) {
    setFields({ ...fields, [key]: value });
    setInk(null);
    redraw(version + 1);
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
  const m: Movement = {
    id,
    kind,
    confirmed,
    item: item.id,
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
    reason: f.reason?.trim() || undefined,
  };
  const label = statement(item, m, name);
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
  const receipt = exception?.receipt ?? rule.receipt ?? view.policy?.receipt;
  const allowed = exception
    ? eligible(exception.recipient) &&
      (exception.mode !== "once" || exception.approval !== c.usedApproval)
    : rule.mode === "any" ||
      (rule.mode === "listed" && rule.allowed.some(eligible));
  const reason =
    ["observe", "discrepancy", "resolve"].includes(kind) || !!f.late;
  const ready =
    (!issue ||
      (!!(person || m.visitor) &&
        allowed &&
        (receipt !== "required" || !!ink) &&
        (!rule.purpose || !!m.purpose) &&
        (!rule.deadline || !!due))) &&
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
          <NativeSelect
            label={l("Festgestellter Zustand", "Observed condition")}
            value={f.condition ?? ""}
            onChange={(e) => edit("condition", e.currentTarget.value)}
            data={[
              { value: "", label: l("Unverändert", "Unchanged") },
              { value: "good", label: l("Intakt", "Good") },
              { value: "damaged", label: l("Beschädigt", "Damaged") },
              { value: "defective", label: l("Defekt", "Defective") },
              { value: "unchecked", label: l("Ungeprüft", "Unchecked") },
            ]}
          />
          {["good", "damaged"].includes(f.condition ?? "") && (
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
      {out && (
        <>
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
              edit("company", e.currentTarget.value);
              setFields({
                ...fields,
                company: e.currentTarget.value,
                verified: "",
              });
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
            </Alert>
          )}
          {field("purpose", l("Zweck", "Purpose"), issue && rule.purpose)}
          {field(
            "due",
            l("Rückgabe bis", "Due by"),
            issue && rule.deadline,
            "2026-12-14T08:30+01:00",
          )}
          {due && <Text>{instant(due, view.zone)}</Text>}
        </>
      )}
      {!issue && (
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
              <Text style={{ overflowWrap: "anywhere" }}>{label}</Text>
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
  const [manual, resetReader] = useState(0);
  function manualChoice() {
    bind(undefined);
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
      i.id,
    ].some((t) => t?.toLowerCase().includes(filter.toLowerCase())),
  );
  const item =
      binding && !assignment ? undefined : rows.find((i) => i.id === selected),
    c = item?.current;
  const actions = [
    [
      "verify",
      l("Anfangsbestand feststellen", "Verify initial custody"),
      44,
      c?.status === "unchecked",
    ],
    ["issue", l("Ausgeben", "Issue"), 42, c?.status === "stored" && c.usable],
    ["return", l("Zurücknehmen", "Receive"), 43, !!c?.loan],
    ["found", l("Fund feststellen", "Record finding"), 44, true],
    ["observe", l("Unklaren Verbleib melden", "Report uncertainty"), 44, true],
    [
      "discrepancy",
      l("Unzulässige Ausgabe dokumentieren", "Document irregular issue"),
      44,
      true,
    ],
    ["resolve", l("Abweichung klären", "Resolve discrepancy"), 48, !!c?.case],
  ] as const;
  const allowed = actions.filter(
    (a) => a[3] && guardCan(view.permissions, a[2]),
  );
  return (
    <Stack>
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
          {view.labelScope && !kind && (
            <EquipmentScan
              key={manual}
              view={view}
              nfc={nfc}
              reload={reload}
              select={(label) => {
                search("");
                select(label?.item ?? "");
                bind(label?.id);
              }}
            />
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
            label={l("Einzelgegenstand", "Individual item")}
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
                  (i.current.due && Number(i.current.due) <= Number(view.now)
                    ? l(" · überfällig", " · overdue")
                    : ""),
              })),
            )}
          />
        </>
      )}
      {item && c && (
        <Paper withBorder p="md" key={item.id}>
          <Stack>
            <Text fw={700}>
              {item.details.name} · {item.details.mark} {item.details.inventory}{" "}
              {item.details.serial}
            </Text>
            {assignment && (
              <Text>
                {l("Erkannt", "Identified")} · {assignment.kind} ·{" "}
                {assignment.id.slice(-8)}
              </Text>
            )}
            {request &&
              (guardCan(view.permissions, 45) ||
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
            <Text>
              {
                (
                  {
                    issued: l("Ausgegeben", "Issued"),
                    stored: l("Verwahrt", "Stored"),
                    unchecked: l("Ungeprüft", "Unchecked"),
                    uncertain: l("Unklar", "Uncertain"),
                  } as Record<string, string>
                )[c.status ?? ""]
              }{" "}
              · {view.places.find((p) => p.id === c.place)?.name}{" "}
              {item.recipient} · {c.condition} ·{" "}
              {c.usable ? l("nutzbar", "usable") : l("gesperrt", "blocked")}
            </Text>
            <Text>
              {(item as EquipmentItem & { pending?: boolean }).pending
                ? l("Lokal gespeichert", "Saved locally")
                : l("Serverbestätigt", "Server confirmed")}
            </Text>
            {c.due && (
              <Text>
                {instant(c.due, view.zone)}{" "}
                {Number(c.due) <= Number(view.now) &&
                  l("Überfällig", "Overdue")}
              </Text>
            )}
            {c.case && (
              <Alert color="orange">
                {l("Klärung offen", "Review pending")} · {c.case}
              </Alert>
            )}
            {view.policy && (
              <Group>
                {allowed.map(([key, label]) => (
                  <Button
                    variant={key === kind ? "filled" : "light"}
                    key={key}
                    onClick={() => pick(key)}
                  >
                    {label}
                  </Button>
                ))}
              </Group>
            )}
            {view.policy && allowed.some(([k]) => k === kind) && (
              <Capture
                key={[kind, c.last, c.case, item.revision, view.revision].join(
                  "/",
                )}
                item={item}
                labelId={binding}
                view={view}
                save={save}
                kind={kind}
                close={() => pick("")}
              />
            )}
            {request && guardCan(view.permissions, 49) && (
              <History
                key={view.permissions}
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
