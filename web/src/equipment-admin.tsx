// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  Group,
  NativeSelect,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useMemo, useState, type ReactNode } from "react";
import { SiteTime, siteTimeParts } from "./site-time";
import { date, instant, options, useLanguage, type View } from "./equipment";
import { guardCan, type GuardRequest } from "./guard-client";
import {
  checkNames,
  statusName,
  InspectionEvidence,
  type InspectionProof,
} from "./equipment-seals";
import { Contents, itemName } from "./equipment-keysets";
import { StockLine, actions, unitName } from "./equipment-stock";
import type {
  StockRecord,
  StockInput,
  EquipmentChange,
  EquipmentItem,
  Movement,
} from "./api.schema";

type Props = {
  view: View;
  request: GuardRequest;
  refresh: () => Promise<void>;
};
const empty = "00000000-0000-0000-0000-000000000000";
const categories = ["movement", "signature", "person", "proof"];
export function EquipmentAdmin({
  view,
  request,
  refresh,
  control,
}: Props & { control: ReactNode }) {
  const l = useLanguage(),
    can = (bit: number) => guardCan(view.permissions, bit);
  const [action, choose] = useState("");
  const [selected, select] = useState("");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [kind, change] = useState("person");
  const [disposable, setDisposable] = useState(false);
  const [itemKind, setItemKind] = useState("key");
  function changeItemKind(value: string) {
    setItemKind(value);
    setDisposable(false);
  }
  const [inheritChecks, setInheritChecks] = useState(false);
  const checks = Object.entries(checkNames(l));
  const actions = [
    ["place", l("Verwahrungsort", "Storage location"), 45],
    ["item", l("Gegenstand", "Item"), 45],
    ["party", l("Empfänger oder Firma", "Recipient or company"), 46],
    ["forget", l("Empfänger entfernen", "Remove recipient"), 46],
    ["rule", l("Ausgaberegel", "Issue rule"), 46],
    ["exception", l("Ausnahme", "Exception"), 47],
    ["standard", l("Unternehmensstandard", "Company default"), 52],
    ["local", l("Objektregel", "Site policy"), 52],
  ] as const;
  const receipt = [
    { value: "none", label: l("Keine Unterschrift", "No signature") },
    { value: "optional", label: l("Optional", "Optional") },
    {
      value: "required",
      label: l("Unterschrift erforderlich", "Signature required"),
    },
    {
      value: "passkey",
      label: l("Passkey erforderlich (online)", "Passkey required (online)"),
    },
  ];
  const inherit = [
    { value: "", label: l("Übernehmen", "Inherit") },
    ...receipt,
  ];
  const item = view.items.find((i) => i.id === selected);
  const rule = item?.rules;
  const policy = action === "standard" ? view.standard : view.local;
  const timeHint = "2026-12-14T08:30+01:00";
  if (!actions.some((a) => can(a[2]))) return can(49) ? control : null;
  return (
    <details>
      <summary>{l("Verwaltung", "Administration")}</summary>
      <Stack pt="sm">
        {control}
        {view.policy?.categories && (
          <Text>
            {l("Wirksame Tage ab Eingang", "Effective days from intake")} ·{" "}
            {Object.entries(view.policy.categories)
              .map(([k, v]) => k + " " + v)
              .join(" · ")}
          </Text>
        )}
        {!!view.policy?.checks?.length && (
          <Text>
            {l("Wirksame Prüfungen", "Effective checks")} ·{" "}
            {checks
              .filter(([key]) => view.policy!.checks!.includes(key))
              .map(([, label]) => label)
              .join(" · ")}
          </Text>
        )}
        <NativeSelect
          label={l("Einrichtung", "Setup")}
          data={[
            { value: "", label: "–" },
            ...actions
              .filter((a) => can(a[2]))
              .map(([value, label]) => ({ value, label })),
          ]}
          value={action}
          onChange={(e) => {
            choose(e.currentTarget.value);
            setInheritChecks(
              e.currentTarget.value === "local" && view.local?.checks == null,
            );
            changeItemKind("key");
            select("");
            setError(false);
          }}
        />
        {action && (
          <form
            key={action}
            onSubmit={async (e) => {
              e.preventDefault();
              const values = new FormData(e.currentTarget);
              const v = (key: string) => String(values.get(key) ?? "").trim();
              const opt = (key: string) => v(key) || null;
              const flag = (key: string) => !!v(key);
              const time = (key: string) => {
                if (!v(key)) return null;
                const t = date(v(key));
                if (!t) throw Error();
                return t;
              };
              const input: EquipmentChange = { action };
              setError(false);
              setBusy(true);
              try {
                if (action === "place")
                  input.place = {
                    id: empty,
                    name: v("name"),
                    control: v("control"),
                  };
                if (action === "item")
                  input.item = {
                    kind: v("kind"),
                    name: v("name"),
                    owner: opt("owner"),
                    unit:
                      itemKind === "material"
                        ? v("disposable")
                          ? "seal"
                          : v("unit")
                        : undefined,
                    disposableSeal:
                      itemKind === "material" && !!v("disposable"),
                    managedBy: opt("managedBy"),
                    home: v("home"),
                    serial: opt("serial"),
                    inventory: opt("inventory"),
                    mark: opt("mark"),
                  };
                if (action === "party")
                  input.party = {
                    id: empty,
                    name: v("name"),
                    kind,
                    employee: opt("employee"),
                  };
                if (action === "forget") input.id = v("party");
                if (action === "standard" || action === "local") {
                  const days = Object.fromEntries(
                    categories.filter(flag).map((k) => [k, Number(v(k))]),
                  );
                  input.policy = {
                    purpose: v("purpose"),
                    days: flag("days") ? Number(v("days")) : null,
                    receipt: opt("receipt"),
                    categories: days,
                    journal: flag("journal"),
                    checks: inheritChecks
                      ? null
                      : values.getAll("check").map(String),
                  };
                }
                if (action === "rule" || action === "exception") {
                  input.id = item!.id;
                  input.revision = item!.revision;
                  const from = time("from"),
                    until = time("until");
                  if (action === "rule")
                    input.rule = {
                      mode: v("mode"),
                      receipt: opt("receipt"),
                      purpose: flag("purpose"),
                      deadline: flag("deadline"),
                      allowed:
                        v("mode") === "listed"
                          ? values
                              .getAll("party")
                              .map((p) => ({ party: String(p), from, until }))
                          : [],
                    };
                  else
                    input.emergency =
                      v("mode") === "off"
                        ? null
                        : {
                            mode: v("mode"),
                            reason: v("reason"),
                            receipt: v("receipt"),
                            approval: empty,
                            review: flag("review"),
                            recipient: { party: v("party"), from, until },
                          };
                }
                await request("equipment-admin", input);
                choose("");
                await refresh();
              } catch {
                setError(true);
              } finally {
                setBusy(false);
              }
            }}
          >
            <Stack>
              {action === "place" && (
                <NativeSelect
                  name="control"
                  label={l("Tatsächliche Kontrolle", "Actual control")}
                  data={[
                    {
                      value: "exclusive",
                      label: l("Ausschließlich", "Exclusive"),
                    },
                    {
                      value: "shared",
                      label: l("Gemeinsam dokumentiert", "Shared and recorded"),
                    },
                    {
                      value: "partial",
                      label: l(
                        "Teilweise undokumentierter Zugriff",
                        "Partly undocumented access",
                      ),
                    },
                  ]}
                />
              )}
              {action === "item" && (
                <>
                  <NativeSelect
                    name="kind"
                    value={itemKind}
                    onChange={(e) => changeItemKind(e.currentTarget.value)}
                    label={l("Art", "Type")}
                    data={[
                      { value: "key", label: l("Schlüssel", "Key") },
                      { value: "keyset", label: l("Schlüsselsatz", "Key set") },
                      { value: "radio", label: l("Funkgerät", "Radio") },
                      {
                        value: "equipment",
                        label: l("Weiteres Betriebsmittel", "Other equipment"),
                      },
                      {
                        value: "material",
                        label: l("Verbrauchsmaterial", "Consumable"),
                      },
                    ]}
                  />
                  {itemKind === "material" && (
                    <>
                      <Checkbox
                        name="disposable"
                        checked={disposable}
                        onChange={(e) => setDisposable(e.currentTarget.checked)}
                        label={l(
                          "Einwegplomben einzeln zählen",
                          "Count disposable seals individually",
                        )}
                      />
                      {!disposable && (
                        <TextInput
                          name="unit"
                          label={l("Einheit", "Unit")}
                          placeholder={l(
                            "z. B. Stück, Paar, Liter",
                            "e.g. each, pair, litre",
                          )}
                          maxLength={40}
                          required
                        />
                      )}
                    </>
                  )}
                  {itemKind === "keyset" && (
                    <Text size="sm">
                      {l(
                        "Der Satz wird als Einheit geführt. Nach der Anfangsfeststellung können Sie im Bestand vorhandene Einzelschlüssel zuordnen.",
                        "The set is tracked as a unit. After verifying initial custody, you can link existing keys in stock.",
                      )}
                    </Text>
                  )}
                  <NativeSelect
                    name="home"
                    label={l("Übliche Verwahrung", "Usual storage")}
                    data={options(view.places)}
                    required
                  />
                  <TextInput name="owner" label={l("Eigentümer", "Owner")} />
                  <TextInput
                    name="managedBy"
                    label={l("Verantwortliche Verwaltung", "Managed by")}
                  />
                  <TextInput
                    name="serial"
                    label={l("Seriennummer", "Serial number")}
                  />
                  <TextInput
                    name="inventory"
                    label={l("Inventarnummer", "Inventory number")}
                  />
                  <TextInput
                    name="mark"
                    label={l("Weiteres Kennzeichen", "Other identifier")}
                  />
                </>
              )}
              {action === "party" && (
                <NativeSelect
                  label={l("Referenz", "Reference")}
                  value={kind}
                  onChange={(e) => change(e.currentTarget.value)}
                  data={["person", "company", "employee"]}
                />
              )}
              {action === "forget" && (
                <NativeSelect
                  name="party"
                  required
                  label={l("Referenz", "Reference")}
                  data={options(view.parties)}
                />
              )}
              {action === "party" && kind === "employee" ? (
                <TextInput
                  name="employee"
                  label={l("Personal-ID", "Employee ID")}
                  required
                />
              ) : (
                ["party", "item", "place"].includes(action) && (
                  <TextInput
                    name="name"
                    label="Name"
                    required
                    maxLength={100}
                  />
                )
              )}
              {(action === "standard" || action === "local") && (
                <>
                  <NativeSelect
                    name="receipt"
                    label={l("Empfang bei Ausgabe", "Issue receipt")}
                    data={action === "standard" ? receipt : inherit}
                    defaultValue={policy?.receipt ?? ""}
                  />
                  <Text fw={600}>
                    {l(
                      "Pflichtprüfungen bei Ausgabe, Rücknahme, Fund und Anfangsbestand",
                      "Required checks at issue, return, finding and initial verification",
                    )}
                  </Text>
                  {action === "local" && (
                    <Checkbox
                      label={l(
                        "Prüfungen des Unternehmens übernehmen",
                        "Inherit company checks",
                      )}
                      checked={inheritChecks}
                      onChange={(e) =>
                        setInheritChecks(e.currentTarget.checked)
                      }
                    />
                  )}
                  {!inheritChecks &&
                    checks.map(([key, label]) => (
                      <Checkbox
                        key={key}
                        name="check"
                        value={key}
                        label={label}
                        defaultChecked={policy?.checks?.includes(key)}
                      />
                    ))}
                  <TextInput
                    name="purpose"
                    label={l("Aufbewahrungszweck", "Retention purpose")}
                    required
                    defaultValue={policy?.purpose}
                  />
                  <TextInput
                    name="days"
                    label={l("Tage ab Eingang", "Days from intake")}
                    type="number"
                    min={1}
                    required={action === "standard"}
                    defaultValue={policy?.days ?? ""}
                  />
                  {categories.map((k, i) => (
                    <TextInput
                      key={k}
                      name={k}
                      type="number"
                      min={1}
                      label={l(
                        ["Bewegung", "Unterschrift", "Person", "Nachweis"][i]! +
                          " · Tage",
                        k + " · days",
                      )}
                      defaultValue={policy?.categories?.[k] ?? ""}
                    />
                  ))}
                  {action === "local" && can(33) && (
                    <Checkbox
                      name="journal"
                      label={l(
                        "Automatisch ins allgemeine Wachbuch",
                        "Post to the general logbook",
                      )}
                      defaultChecked={policy?.journal}
                    />
                  )}
                </>
              )}
              {(action === "rule" || action === "exception") && (
                <>
                  <NativeSelect
                    label={l("Gegenstand", "Item")}
                    data={options(
                      view.items
                        .filter(
                          (i) =>
                            !["place", "material"].includes(i.details.kind),
                        )
                        .map((i) => ({
                          id: i.id,
                          name:
                            i.details.name +
                            (i.details.kind === "keyset"
                              ? l(" · Satz", " · set")
                              : i.containedIn
                                ? l(" · im Satz", " · set member")
                                : ""),
                        })),
                    )}
                    value={selected}
                    onChange={(e) => select(e.currentTarget.value)}
                    required
                  />
                  {rule && (
                    <Stack key={selected + item?.revision}>
                      {item?.members && (
                        <Contents
                          view={view}
                          members={item.members}
                          absent={item.current.absent}
                        />
                      )}
                      {item?.containedIn && (
                        <Text>
                          {l("Im Satz", "In set")} ·{" "}
                          {itemName(view, item.containedIn)}
                        </Text>
                      )}
                      {(item?.containedIn || !!item?.members?.length) && (
                        <Text size="sm">
                          {l(
                            "Auch bei einer Satzausnahme gelten die regulären Regeln jedes Schlüssels. Die strengste Nachweispflicht gilt für den gesamten Satz.",
                            "Each key’s regular rules apply even with a set exception. The strictest receipt requirement applies to the whole set.",
                          )}
                        </Text>
                      )}
                      {action === "rule" ? (
                        <>
                          <NativeSelect
                            name="mode"
                            label={l("Ausgabe", "Issue")}
                            defaultValue={rule.mode}
                            data={[
                              {
                                value: "closed",
                                label: l("Keine reguläre Ausgabe", "No issue"),
                              },
                              {
                                value: "any",
                                label: l(
                                  "Ohne Empfängerbeschränkung",
                                  "Unrestricted recipients",
                                ),
                              },
                              {
                                value: "listed",
                                label: l("Nur Auswahl", "Listed only"),
                              },
                            ]}
                          />
                          {view.parties.map((p) => (
                            <Checkbox
                              key={p.id}
                              name="party"
                              value={p.id}
                              label={
                                p.kind + " · " + p.name + " · " + p.id.slice(-6)
                              }
                              defaultChecked={rule.allowed.some(
                                (a) => a.party === p.id,
                              )}
                            />
                          ))}
                          <Checkbox
                            name="purpose"
                            label={l("Zweck erforderlich", "Require purpose")}
                            defaultChecked={rule.purpose}
                          />
                          <Checkbox
                            name="deadline"
                            label={l("Frist erforderlich", "Require deadline")}
                            defaultChecked={rule.deadline}
                          />
                        </>
                      ) : (
                        <>
                          <NativeSelect
                            name="mode"
                            label={l("Ausnahme", "Exception")}
                            defaultValue={rule.emergency?.mode ?? "off"}
                            data={[
                              { value: "off", label: l("Keine", "None") },
                              {
                                value: "prior",
                                label: l("Vorab definiert", "Predefined"),
                              },
                              {
                                value: "once",
                                label: l("Einmalig genehmigen", "Approve once"),
                              },
                            ]}
                          />
                          <NativeSelect
                            name="party"
                            label={l("Empfängerkreis", "Recipient")}
                            data={options(view.parties)}
                            defaultValue={rule.emergency?.recipient.party}
                          />
                          <TextInput
                            name="reason"
                            label={l("Anlass", "Reason")}
                            defaultValue={rule.emergency?.reason}
                          />
                          <Checkbox
                            name="review"
                            label={l("Nachprüfung", "Review required")}
                            defaultChecked={rule.emergency?.review}
                          />
                        </>
                      )}
                      {(["from", "until"] as const).map((k) => {
                        const ms = (
                          action === "rule"
                            ? rule.allowed[0]
                            : rule.emergency?.recipient
                        )?.[k];
                        return (
                          <TextInput
                            key={k}
                            name={k}
                            label={
                              k === "from"
                                ? l("Von", "From")
                                : l("Bis ausschließlich", "Until, exclusive")
                            }
                            placeholder={timeHint}
                            defaultValue={
                              ms
                                ? new Date(Number(ms))
                                    .toISOString()
                                    .replace(".000Z", "Z")
                                : ""
                            }
                          />
                        );
                      })}
                      <NativeSelect
                        name="receipt"
                        label={l("Empfangsnachweis", "Receipt")}
                        data={action === "rule" ? inherit : receipt}
                        defaultValue={
                          action === "rule"
                            ? (rule.receipt ?? "")
                            : (rule.emergency?.receipt ?? "required")
                        }
                      />
                    </Stack>
                  )}
                </>
              )}
              {error && (
                <Alert color="red">
                  {l(
                    "Eingaben, Rechte, Hardwarebestätigung, Fristen und Wachbuch prüfen.",
                    "Check inputs, permissions, hardware proof, retention and journal.",
                  )}
                </Alert>
              )}
              <Button type="submit" loading={busy}>
                {l("Speichern", "Save")}
              </Button>
            </Stack>
          </form>
        )}
      </Stack>
    </details>
  );
}

type SealAssignment = {
  id: string;
  number: string;
  starts: number;
  ends?: number | null;
  status: string;
};
type Entry = {
  id: string;
  item: string;
  kind: string;
  received: string;
  historical?: boolean;
  batch?: string | null;
  state: string;
  reason?: string | null;
  journal?: string;
  stock?: StockRecord | null;
};
type ReceiptView = InspectionProof & {
  kind?: string;
  source?: string;
  place?: string;
  condition?: string;
  usable?: boolean;
  proposal?: StockInput;
  personal?: boolean;
  batch?: string | null;
  scope?: { id: string; item: string }[] | null;
  members?: string[] | null;
  absent?: string[] | null;
  inspection?: string | null;
  recipient?: string | null;
  operatorId?: string | null;
  purpose?: string | null;
  reason?: string | null;
  missing?: string | null;
  declaration?: string | null;
  method?: string | null;
  ink?: string | null;
};

export function movementName(l: ReturnType<typeof useLanguage>, kind: string) {
  const names: Record<string, string> = {
    transfer: l("Umlagerung", "Location transfer"),
    inspect: l("Folgeprüfung", "Follow-up inspection"),
    verify: l("Anfangsprüfung", "Initial inspection"),
    receive: l("Zugang", "Stock receipt"),
    retire: l("Abgang", "Removal from stock"),
    seal: l("Plombenvorgang", "Seal activity"),
    issue: l("Ausgabe", "Issue"),
    return: l("Rücknahme", "Return"),
    found: l("Fund", "Finding"),
    discrepancy: l("Unzulässige Ausgabe", "Irregular issue"),
    observe: l("Unklarer Verbleib", "Uncertain whereabouts"),
    resolve: l("Klärung", "Resolution"),
    decline: l("Abgelehnt", "Declined"),
    correct: l("Berichtigung", "Correction"),
  };
  return names[kind] ?? actions(l).find(([id]) => id === kind)?.[1] ?? kind;
}

function historyDescription(l: ReturnType<typeof useLanguage>, entry: Entry) {
  const states: Record<string, string> = {
    accepted: l("Serverbestätigt", "Server confirmed"),
    withheld: l("Zurückgehalten", "Withheld"),
    declined: l("Zurückgewiesen", "Declined"),
  };
  // History exposes only the coded reason for withholding. Personal
  // statements remain part of the separately authorized proof.
  const reasons: Record<string, string> = {
    concurrent: l(
      "Konkurrierende Bestandsbewegung",
      "Concurrent stock movement",
    ),
    "stock-conflict": l(
      "Widersprüchliche Bestandsangaben",
      "Conflicting stock information",
    ),
    "seal-conflict": l(
      "Widersprüchliche Plombenzuordnung",
      "Conflicting seal assignment",
    ),
    composition: l(
      "Zusammensetzung des Satzes unklar",
      "Set composition uncertain",
    ),
    identification: l(
      "Kennzeichen nicht eindeutig zugeordnet",
      "Label assignment unconfirmed",
    ),
    "capture-time": l("Erfassungszeit unbestätigt", "Capture time unconfirmed"),
    expired: l(
      "Berechtigung vor Eingang abgelaufen",
      "Authority expired before receipt",
    ),
    "authority-changed": l("Berechtigung geändert", "Authority changed"),
    "policy-or-evidence": l(
      "Regel oder Nachweis nicht bestätigt",
      "Rule or evidence unconfirmed",
    ),
  };
  return [
    movementName(l, entry.kind),
    states[entry.state] ?? l("Status unbekannt", "Status unknown"),
    entry.reason &&
      (reasons[entry.reason] ?? l("Grund unbekannt", "Reason unknown")),
  ]
    .filter(Boolean)
    .join(" · ");
}

function Receipt({ proof, view }: { proof: ReceiptView; view: View }) {
  const l = useLanguage();
  const place = (id: string) =>
    view.places.find((p) => p.id === id)?.name ?? id;
  const proposal = proof.proposal;
  const unit = view.items.find((i) => i.id === proposal?.material)?.details
    .unit;
  const conditions: Record<string, string> = {
    good: l("Intakt", "Good"),
    damaged: l("Beschädigt", "Damaged"),
    defective: l("Defekt", "Defective"),
    unchecked: l("Ungeprüft", "Unchecked"),
  };
  return (
    <Stack gap="xs">
      {proof.kind && <Text fw={600}>{movementName(l, proof.kind)}</Text>}
      {proposal && (
        <Alert
          color="orange"
          title={l("Vorschlag · nicht gebucht", "Proposal · not booked")}
        >
          <Text>
            {itemName(view, proposal.material)} · {proposal.amount}{" "}
            {unit && unitName(unit, l)}
          </Text>
          <Text>
            {place(proposal.place)}
            {proposal.destination && " → " + place(proposal.destination)}
          </Text>
          {proposal.expected != null && (
            <Text>
              {l("Soll", "Expected")} · {proposal.expected}
            </Text>
          )}
          {proposal.basis && (
            <Text>
              {l("Bezugsbeleg", "Basis record")} · {proposal.basis}
            </Text>
          )}
          {proposal.previous && (
            <Text>
              {l("Vorgänger", "Previous record")} · {proposal.previous}
            </Text>
          )}
          {proposal.case && (
            <Text>
              {l("Abweichung", "Discrepancy")} · {proposal.case}
            </Text>
          )}
        </Alert>
      )}
      {(proof.source || proof.place) && (
        <Text>
          {proof.source && place(proof.source)}
          {proof.source && proof.place && proof.place !== proof.source && " → "}
          {proof.place && proof.place !== proof.source && place(proof.place)}
        </Text>
      )}
      {proof.condition && (
        <Text>
          {conditions[proof.condition] ?? proof.condition}
          {proof.usable != null &&
            " · " +
              (proof.usable
                ? l("nutzbar", "usable")
                : l("gesperrt", "blocked"))}
        </Text>
      )}
      {proof.personal && (
        <Text fw={600}>
          {l("Persönliche Überlassung", "Personal assignment")}
        </Text>
      )}
      {proof.batch && (
        <Text fw={600}>
          {l("Sammelvorgang", "Batch")} · {proof.batch}
        </Text>
      )}
      {proof.scope?.map((line) => (
        <Text key={line.id} size="sm">
          {itemName(view, line.item)} · {line.id}
        </Text>
      ))}
      <InspectionEvidence proof={proof} zone={view.zone} />
      {proof.members && (
        <Contents
          view={view}
          members={proof.members}
          inspection={proof.inspection}
          absent={proof.absent}
        />
      )}
      <Text>
        {l("Empfang", "Recipient")} · {proof.recipient ?? "–"}
      </Text>
      <Text>
        {l("Bearbeitet durch", "Operator")} · {proof.operatorId ?? "–"}
      </Text>
      <Text>
        {l("Zweck", "Purpose")} · {proof.purpose ?? "–"}
      </Text>
      <Text>
        {l("Grund", "Reason")} · {proof.reason ?? "–"}
      </Text>
      {proof.missing && (
        <Text>
          {l("Fehlender Nachweis", "Missing proof")} · {proof.missing}
        </Text>
      )}
      {proof.method === "passkey-uv-v1" && (
        <Text fw={600}>
          {l("Passkey mit Benutzerverifizierung", "User-verified passkey")}
        </Text>
      )}
      {proof.declaration && (
        <Text
          lang="de"
          style={{ whiteSpace: "pre-line", overflowWrap: "anywhere" }}
        >
          {proof.declaration}
        </Text>
      )}
      {proof.ink && (
        <canvas
          width={320}
          height={128}
          style={{ width: "100%", maxWidth: 320, background: "white" }}
          role="img"
          aria-label={l("Empfangsunterschrift", "Receipt signature")}
          ref={(canvas) => {
            const ctx = canvas?.getContext("2d");
            if (!ctx || !proof.ink) return;
            const ink = atob(proof.ink);
            ctx.clearRect(0, 0, 320, 128);
            for (let i = 0; i < 320 * 128; i++) {
              if (ink.charCodeAt(i >> 3) & (128 >> (i & 7)))
                ctx.fillRect(i % 320, Math.floor(i / 320), 1, 1);
            }
          }}
        />
      )}
    </Stack>
  );
}

export function History({
  loan,
  view,
  item,
  request,
  refresh,
  save,
}: Props & {
  loan?: string;
  item: EquipmentItem;
  save: (m: Movement) => Promise<void>;
}) {
  const l = useLanguage();
  const [assignments, setAssignments] = useState<SealAssignment[]>();
  const [rows, list] = useState<Entry[]>([]),
    [more, setMore] = useState(false),
    [id, select] = useState(loan ?? ""),
    [proof, show] = useState<ReceiptView | null>(null),
    [error, fail] = useState(false);
  const [reason, write] = useState(""),
    [until, setUntil] = useState("");
  const can = (bit: number) => guardCan(view.permissions, bit);
  const language = l("de", "en");
  const records = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of rows) {
      const suffix = row.id.slice(-6);
      counts.set(suffix, (counts.get(suffix) ?? 0) + 1);
    }
    const choices = rows.map((row, index) => {
      const { local, offset } = siteTimeParts(
        row.received,
        view.zone,
        language,
      );
      const suffix = row.id.slice(-6);
      // A later page may repeat a short reference. Keep the complete ID
      // as the selection value and disambiguate at the start of the label.
      const reference =
        counts.get(suffix) === 1 ? suffix : `${suffix} (#${index + 1})`;
      return {
        value: row.id,
        label: [
          reference,
          row.item !== item.id ? itemName(view, row.item) : "",
          historyDescription(l, row),
          `${l("Servereingang", "Received by server")} ${local} ${offset}`,
          view.zone,
        ]
          .filter(Boolean)
          .join(" · "),
      };
    });
    return [{ value: "", label: "–" }, ...choices];
  }, [rows, language, view, item.id]);
  const entry = rows.find((r) => r.id === id);
  const ownItem = entry?.item === item.id;
  const [busy, setBusy] = useState(false);
  async function run(action: string) {
    setBusy(true);
    fail(false);
    show(null);
    try {
      if (action === "seals") {
        setAssignments(
          await request<SealAssignment[]>("equipment-admin", {
            action,
            id: item.id,
          }),
        );
        return;
      }
      if (action === "history" || action === "older") {
        const previous = action === "older" ? rows : [];
        const page = await request<Entry[]>("equipment-admin", {
          action: "history",
          id: item.id,
          offset: previous.length,
        });
        list([...previous, ...page]);
        setMore(page.length === 100);
        if (action === "history") select("");
        return;
      }
      if (action === "correct" || action === "decline") {
        await save({
          kind: action,
          id: crypto.randomUUID(),
          item: item.id,
          policy: view.revision,
          revision: item.revision,
          previous: item.current.last ?? null,
          confirmed: true,
          target: id,
          reason,
        });
        await run("history");
        return;
      }
      const value = await request<ReceiptView>("equipment-admin", {
        action,
        id,
        reason: reason || undefined,
        until: until ? date(until) : 0,
      });
      if (action === "hold") {
        await refresh();
        return;
      }
      const json = JSON.stringify(value, null, 2);
      if (action === "export") {
        const url = URL.createObjectURL(
            new Blob([json], { type: "application/json" }),
          ),
          a = document.createElement("a");
        a.href = url;
        a.download = "equipment-" + id + ".json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } else show(value);
    } catch {
      fail(true);
    } finally {
      setBusy(false);
    }
  }
  if (loan)
    return can(50) ? (
      <Stack>
        <Button variant="light" loading={busy} onClick={() => run("proof")}>
          {l("Überlassungsnachweis ansehen", "View assignment proof")}
        </Button>
        {proof && <Receipt proof={proof} view={view} />}
        {error && (
          <Alert color="red">
            {l(
              "Nachweis nicht verfügbar. Rechte und Hardwarebestätigung prüfen.",
              "Proof unavailable. Check access and hardware verification.",
            )}
          </Alert>
        )}
      </Stack>
    ) : null;
  return (
    <Stack>
      <Button disabled={busy} variant="light" onClick={() => run("seals")}>
        {l("Plombenhistorie anzeigen", "Show seal history")}
      </Button>
      {assignments?.length === 0 && (
        <Text>
          {l("Keine Zuordnungen vorhanden.", "No assignments recorded.")}
        </Text>
      )}
      {assignments?.map((a) => (
        <Stack key={a.id} gap={2}>
          <Text fw={600}>
            <bdi>{a.number}</bdi> · {statusName(l, a.status)}
          </Text>
          <Text size="sm">
            {instant(a.starts, view.zone)} –{" "}
            {a.ends == null
              ? l("laufend", "current")
              : instant(a.ends, view.zone)}
          </Text>
          <Text size="xs">{a.id}</Text>
        </Stack>
      ))}
      <Button disabled={busy} variant="light" onClick={() => run("history")}>
        {l("Historie anzeigen", "Show history")}
      </Button>
      {rows.length > 0 && (
        <NativeSelect
          label={l("Beleg", "Record")}
          disabled={busy}
          value={id}
          onChange={(e) => {
            select(e.currentTarget.value);
            write("");
            setUntil("");
            show(null);
          }}
          data={records}
        />
      )}
      {more && (
        <Button disabled={busy} variant="subtle" onClick={() => run("older")}>
          {l("Ältere Belege", "Older records")}
        </Button>
      )}
      {entry && (
        <>
          <Text fw={600}>{historyDescription(l, entry)}</Text>
          <Text size="sm">
            {l("Servereingang", "Received by server")} ·{" "}
            <SiteTime iso={entry.received} zone={view.zone} />
          </Text>
          {entry.stock && <StockLine record={entry.stock} view={view} />}
          <Text size="sm">
            {l("Beleg", "Record")} · {entry.id}
          </Text>
          {entry.batch && !proof && (
            <Text size="sm">
              {l("Sammelvorgang", "Batch")} · {entry.batch}
            </Text>
          )}
          {entry.state === "withheld" && (
            <Alert color="orange">
              {l(
                "Zurückgehalten. Beleg mit aktuellem Bestand und früheren Zuordnungen abgleichen.",
                "Withheld. Compare this record with current stock and previous assignments.",
              )}
            </Alert>
          )}
          {entry.historical && entry.kind !== "seal" && (
            <Text>
              {l(
                "Vor der Änderung der Zuordnung erfasst. Die spätere Feststellung bleibt wirksam.",
                "Recorded before the assignment changed. The later physical check remains in effect.",
              )}
            </Text>
          )}
          {!ownItem && (
            <Text>
              {entry.kind === "seal"
                ? l("Verplombt", "Sealed item")
                : l("Bewegung des Schlüsselsatzes", "Key set movement")}{" "}
              · {itemName(view, entry.item)}
            </Text>
          )}
          {can(50) && (
            <Group>
              <Button disabled={busy} onClick={() => run("proof")}>
                {l("Nachweis ansehen", "View proof")}
              </Button>
              {can(51) && (
                <Button disabled={busy} onClick={() => run("export")}>
                  Export
                </Button>
              )}
            </Group>
          )}
          {proof && <Receipt proof={proof} view={view} />}
          {(can(52) ||
            (ownItem &&
              (can(44) || (can(48) && entry.state === "withheld")))) && (
            <TextInput
              label={l("Grund / Richtigstellung", "Reason / correction")}
              value={reason}
              onChange={(e) => write(e.currentTarget.value)}
            />
          )}
          {ownItem && can(44) && (
            <Button disabled={busy || !reason} onClick={() => run("correct")}>
              {l("Eigenen Beleg berichtigen", "Correct own record")}
            </Button>
          )}
          {ownItem && can(48) && entry.state === "withheld" && (
            <Button disabled={busy || !reason} onClick={() => run("decline")}>
              {l("Begründet zurückweisen", "Decline with reason")}
            </Button>
          )}
          {can(52) && (
            <>
              <TextInput
                label={l(
                  "Sperre bis, leer zum Aufheben",
                  "Hold until, blank to release",
                )}
                value={until}
                onChange={(e) => setUntil(e.currentTarget.value)}
              />
              <Button
                disabled={busy || !reason || (!!until && !date(until))}
                onClick={() => run("hold")}
              >
                {l("Löschsperre dokumentieren", "Record hold decision")}
              </Button>
            </>
          )}
        </>
      )}
      {error && (
        <Alert color="red">
          {l(
            "Aktion nicht möglich. Rechte und Beleg prüfen.",
            "Unable to complete. Check permissions and record.",
          )}
        </Alert>
      )}
    </Stack>
  );
}
