// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Checkbox,
  NativeSelect,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import type { EquipmentItem, Movement } from "./api.schema";
import { instant, useLanguage, type View } from "./equipment";
import { formats } from "./equipment-labels";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";

type Translate = ReturnType<typeof useLanguage>;
type Fields = Record<string, string>;
type Seal = NonNullable<EquipmentItem["seal"]>;

export function checkNames(l: Translate) {
  return {
    quantity: l("Menge", "Quantity"),
    identity: l("Einzelidentität", "Individual identity"),
    condition: l("Zustand", "Condition"),
    integrity: l("Unversehrtheit der Plombe", "Seal integrity"),
    number: l("Plombennummer vergleichen", "Compare seal number"),
  };
}

export function statusName(l: Translate, status: string) {
  const names: Record<string, string> = {
    unchecked: l("Ungeprüft", "Unchecked"),
    intact: l("Intakt", "Intact"),
    broken: l("Gebrochen", "Broken"),
    missing: l("Fehlt", "Missing"),
    mismatch: l("Nummer weicht ab", "Number mismatch"),
    opened: l("Autorisiert geöffnet", "Opened with authorization"),
    unauthorized: l(
      "Unbefugte Öffnung gemeldet",
      "Unauthorized opening reported",
    ),
  };
  return names[status] ?? status;
}

function actionNames(l: Translate): Record<string, string> {
  return {
    apply: l("Verplomben", "Apply seal"),
    reseal: l("Neu verplomben", "Replace seal"),
    check: l("Plombe prüfen", "Check seal"),
    open: l("Autorisiert öffnen", "Open with authorization"),
    unauthorized: l("Unbefugte Öffnung melden", "Report unauthorized opening"),
    resolve: l("Plombenabweichung klären", "Resolve seal discrepancy"),
  };
}

export function sealClosed(seal: Seal) {
  return ["unchecked", "intact"].includes(seal.status);
}
export function sealUncertain(item: EquipmentItem) {
  return !!item.sealUncertain;
}

export function sealActions(
  l: Translate,
  item: EquipmentItem,
  online: boolean,
) {
  const s = item.seal;
  const actions = [
    ["apply", 42, !s],
    ["check", 44, !!s],
    ["open", 42, !!s && sealClosed(s)],
    ["unauthorized", 44, !!s],
    ["reseal", 42, !!s],
    ["resolve", 48, !!s?.case && online],
  ] as const;
  const names = actionNames(l);
  return actions.map(
    ([action, bit, allowed]) =>
      [
        "seal-" + action,
        names[action]!,
        bit,
        allowed && !sealUncertain(item),
      ] as const,
  );
}

export function SealSummary({
  item,
  view,
}: {
  item: EquipmentItem;
  view: View;
}) {
  const l = useLanguage();
  const seal = item.seal;
  if (sealUncertain(item))
    return (
      <Alert color="orange">
        {l(
          "Plombenzuordnung unklar. Vor weiterer Ausgabe oder Verplombung synchronisieren und den Verlauf prüfen.",
          "Seal assignment unclear. Sync and review history before issuing or sealing again.",
        )}
      </Alert>
    );
  if (!seal) return null;
  return (
    <Stack gap={4}>
      <Text fw={600}>
        {l("Plombe", "Seal")} · <bdi>{seal.number}</bdi> ·{" "}
        {statusName(l, seal.status)}
      </Text>
      <Text size="sm">
        {l("Seit", "Since")} {instant(seal.starts, view.zone)} · {seal.id}
        {seal.kind && " · " + formats.find((x) => x.value === seal.kind)?.label}
        {seal.label && l(" · auch Kennzeichen", " · also an item label")}
      </Text>
      {(seal.case ||
        (!sealClosed(seal) &&
          item.details.kind !== "place" &&
          !item.containedIn)) && (
        <Alert color="orange">
          {seal.case && (
            <Text>
              {l("Plombenabweichung offen.", "Seal discrepancy pending.")} ·{" "}
              {seal.case}
            </Text>
          )}
          {item.details.kind !== "place" &&
            !item.containedIn &&
            l(
              "Vor der nächsten Ausgabe neu verplomben.",
              "Replace the seal before the next issue.",
            )}
        </Alert>
      )}
      <Text size="sm">
        {l(
          "Statische Kennzeichen sind kopierbar. Ein Scan bestätigt weder Unversehrtheit noch Vollständigkeit. Vor Ort prüfen.",
          "Static labels can be copied. Check the seal and contents in person. A scan confirms neither integrity nor completeness.",
        )}
      </Text>
    </Stack>
  );
}

// Only an explicit observation can add a check. A successful label read never does.
export function inspectionFor(
  kind: string,
  item: EquipmentItem,
  view: View,
  f: Fields,
) {
  const nested = [
    "issue",
    "return",
    "verify",
    "found",
    "transfer",
    "inspect",
    "receive",
  ].includes(kind);
  const checks = nested ? (view.policy?.checks ?? []) : [];
  const quantity = checks.includes("quantity");
  const count = quantity && f.count ? Number(f.count) : undefined;
  const expectedCount = item.members?.length || 1;
  const differs = count != null && count !== expectedCount;
  const identity = checks.includes("identity");
  const condition = checks.includes("condition");
  const integrity = checks.includes("integrity");
  const number = checks.includes("number");
  const standalone = kind.startsWith("seal-");
  const s = item.seal;
  const required = !!s && nested && (integrity || number);
  const check =
    kind === "seal-check" || (!!s && nested && (required || !!f.includeSeal));
  const apply = kind === "seal-apply" || kind === "seal-reseal";
  const readTwice = f.format === "nfc-read";
  const status =
    f.sealStatus ?? (number && !integrity ? "unchecked" : undefined);
  const observed =
    status === "missing" ? undefined : f.observed?.trim() || undefined;
  const compare = status !== "missing" && (number || status === "mismatch");
  const invalidNumber =
    !!observed &&
    (status === "mismatch" ? observed === s?.number : observed !== s?.number);
  const deviation =
    check && ["broken", "missing", "mismatch"].includes(status ?? "");
  const duplicate = apply && !!s && f.newNumber?.trim() === s.number;
  const illegalIssue =
    kind === "issue" && (differs || deviation || f.condition === "defective");
  const reason = differs || deviation || (standalone && !check && !apply);
  const material = view.items.find(
    (i) => i.details.disposableSeal && i.id === f.material,
  );
  const valid =
    (!apply ||
      !f.material ||
      (!!material && view.places.some((p) => p.id === f.stockPlace))) &&
    !f.scanning &&
    (!quantity ||
      (count != null &&
        Number.isInteger(count) &&
        count >= 0 &&
        count <= 1000000)) &&
    (!identity || !!f.identity) &&
    (!condition ||
      ["good", "damaged", "defective"].includes(f.condition ?? "")) &&
    (!apply ||
      (!!f.newNumber?.trim() &&
        !duplicate &&
        (!f.format || (readTwice ? !!f.nfcDigest : !!f.medium?.trim())))) &&
    (!check ||
      (!!status &&
        (!integrity || status !== "unchecked") &&
        !invalidNumber &&
        (!compare || !!observed))) &&
    !illegalIssue;
  const evidence: Partial<Movement> = {
    ...(apply &&
      material && {
        stock: {
          material: material.id,
          place: f.stockPlace!,
          amount: "1",
          previous: material.current.last,
        },
      }),
    ...(quantity && { quantity: count }),
    ...(identity && { identity: !!f.identity }),
    ...(condition && { checkedCondition: f.condition }),
  };
  if (standalone || check) {
    evidence.seal = {
      action: check ? "check" : kind.slice("seal-".length),
      ...(s && { assignment: s.id, previous: s.last, expected: s.number }),
      ...(check && { status, observed }),
      ...(apply && { number: f.newNumber?.trim() }),
      ...(apply &&
        f.format && {
          ...(readTwice
            ? { nfcDigest: f.nfcDigest }
            : { medium: { kind: f.format, value: f.medium ?? "" } }),
          identify: !!f.identify,
        }),
    };
  }
  return {
    standalone,
    apply,
    check,
    nested,
    quantity,
    expectedCount,
    readTwice,
    identity,
    condition,
    integrity,
    required,
    compare,
    invalidNumber,
    duplicate,
    deviation,
    illegalIssue,
    reason,
    valid,
    evidence,
  };
}

const exact = {
  autoComplete: "off",
  autoCorrect: "off",
  autoCapitalize: "none",
  spellCheck: false,
};

export function InspectionFields({
  item,
  view,
  nfc,
  f,
  edit,
  inspection,
}: {
  item: EquipmentItem;
  view: View;
  nfc?: EquipmentNfc;
  f: Fields;
  edit: (key: string, value: string, reset?: Fields) => void;
  inspection: ReturnType<typeof inspectionFor>;
}) {
  const l = useLanguage();
  const s = item.seal;
  const {
    standalone,
    apply,
    check,
    nested,
    quantity,
    expectedCount,
    readTwice,
    identity,
    integrity,
    required,
    compare,
    invalidNumber,
    duplicate,
    deviation,
    illegalIssue,
    evidence,
  } = inspection;
  const block = (reading: boolean) =>
    edit(
      "scanning",
      reading ? "yes" : "",
      reading && readTwice ? { nfcDigest: "" } : {},
    );
  return (
    <>
      {apply && view.items.some((i) => i.details.disposableSeal) && (
        <>
          <NativeSelect
            label={l(
              "Eine Plombe verbrauchen (optional)",
              "Use one disposable seal (optional)",
            )}
            value={f.material ?? ""}
            onChange={(e) =>
              edit("material", e.currentTarget.value, { stockPlace: "" })
            }
            data={[
              { value: "", label: l("Ohne Bestandsbuchung", "No stock entry") },
              ...view.items
                .filter((i) => i.details.disposableSeal)
                .map((i) => ({ value: i.id, label: i.details.name })),
            ]}
          />
          {f.material && (
            <NativeSelect
              required
              label={l("Entnahmeort", "Take from")}
              value={f.stockPlace ?? ""}
              onChange={(e) => edit("stockPlace", e.currentTarget.value)}
              data={[
                "",
                ...view.places.map((p) => ({
                  value: p.id,
                  label:
                    p.name +
                    " · " +
                    (view.items
                      .find((i) => i.id === f.material)
                      ?.current.levels?.find((s) => s.place === p.id)
                      ?.balance ?? "0"),
                })),
              ]}
            />
          )}
        </>
      )}
      {standalone && (
        <Text size="sm">
          {l(
            "Nur diese Plombe wird erfasst. Verwahrung und andere Plomben bleiben unverändert.",
            "This records only the selected seal. Custody and other seals stay unchanged.",
          )}
        </Text>
      )}
      {evidence.seal?.action === "resolve" && (
        <Text>
          {l(
            "Die Klärung ändert den festgestellten Zustand der Plombe nicht.",
            "Resolution leaves the observed seal condition unchanged.",
          )}
        </Text>
      )}
      {quantity && (
        <TextInput
          label={l("Gezählte Menge", "Counted quantity")}
          description={l("Soll", "Expected") + " · " + expectedCount}
          required
          type="number"
          inputMode="numeric"
          min={0}
          max={1000000}
          value={f.count ?? ""}
          onChange={(e) => edit("count", e.currentTarget.value)}
        />
      )}
      {identity && (
        <Checkbox
          label={l(
            "Einzelidentität vor Ort geprüft",
            "Individual identity verified in person",
          )}
          checked={!!f.identity}
          onChange={(e) =>
            edit("identity", e.currentTarget.checked ? "yes" : "")
          }
        />
      )}
      {apply && (
        <>
          <TextInput
            {...exact}
            label={l("Neue Plombennummer", "New seal number")}
            description={l(
              "Führende Nullen beibehalten.",
              "Keep leading zeroes.",
            )}
            required
            maxLength={100}
            value={f.newNumber ?? ""}
            onChange={(e) => edit("newNumber", e.currentTarget.value)}
            error={
              duplicate &&
              l("Neue Nummer erforderlich.", "Use a different number.")
            }
          />
          <NativeSelect
            label={l("Kennzeichen der neuen Plombe", "New seal label")}
            data={[
              { value: "", label: l("Nur Nummer", "Number only") },
              ...formats,
              ...(nfc && view.labelScope
                ? [
                    {
                      value: "nfc-read",
                      label: l("NFC · zweimal lesen", "NFC · read twice"),
                    },
                  ]
                : []),
            ]}
            value={f.format ?? ""}
            onChange={(e) =>
              edit("format", e.currentTarget.value, {
                medium: "",
                nfcDigest: "",
                identify: "",
                scanning: "",
              })
            }
          />
          {f.format && (
            <>
              {!readTwice && (
                <TextInput
                  {...exact}
                  required
                  maxLength={256}
                  label={l("Exakter Kennzeichenwert", "Exact label value")}
                  value={f.medium ?? ""}
                  description={
                    f.format === "nfc"
                      ? l(
                          "Statische UID in Android-Reihenfolge, Großhex ohne Trennzeichen. Anschließend per NFC vergleichbar.",
                          "Static UID in Android order, uppercase hex without separators. Read NFC to compare.",
                        )
                      : l(
                          "Manuell eingeben oder scannen. Leerzeichen zählen.",
                          "Enter manually or scan. Spaces matter.",
                        )
                  }
                  onChange={(e) =>
                    edit("medium", e.currentTarget.value, { scanning: "" })
                  }
                />
              )}
              {view.labelScope && (f.format !== "nfc" || nfc) && (
                <EquipmentScan
                  key={f.format + "/" + f.medium}
                  view={view}
                  nfc={nfc}
                  seal={{
                    block,
                    kind: readTwice ? "nfc" : f.format,
                    readTwice,
                    uid: f.format === "nfc" ? f.medium : undefined,
                    capture: (value) =>
                      edit(readTwice ? "nfcDigest" : "medium", value),
                  }}
                />
              )}
              <Text size="sm">
                {l(
                  "Nur neutrale Kennzeichen ohne Personen- oder Zutrittsdaten verwenden. Statische Kennzeichen sind kopierbar.",
                  "Use neutral labels without personal data or access credentials. Static labels can be copied.",
                )}
              </Text>
              <Checkbox
                label={l(
                  "Plombe auch zur Identifikation verwenden",
                  "Also use this seal to identify the item",
                )}
                checked={!!f.identify}
                onChange={(e) =>
                  edit("identify", e.currentTarget.checked ? "yes" : "")
                }
              />
            </>
          )}
        </>
      )}
      {nested && s && !required && (
        <Checkbox
          label={l("Plombenprüfung erfassen", "Include seal check")}
          checked={!!f.includeSeal}
          onChange={(e) =>
            edit("includeSeal", e.currentTarget.checked ? "yes" : "", {
              sealStatus: "",
              observed: "",
              scanning: "",
            })
          }
        />
      )}
      {check && s && (
        <>
          {view.labelScope &&
            s.digest &&
            s.kind &&
            (s.kind !== "nfc" || nfc) && (
              <EquipmentScan
                view={view}
                nfc={nfc}
                seal={{ kind: s.kind, digest: s.digest, block }}
              />
            )}
          <NativeSelect
            required
            label={l("Sichtprüfung der Plombe", "Visual seal check")}
            data={[
              { value: "", label: "–" },
              ...["intact", "broken", "missing", "mismatch", "unchecked"]
                .filter(
                  (k) =>
                    (k !== "intact" || sealClosed(s)) &&
                    (k !== "unchecked" || !integrity),
                )
                .map((value) => ({ value, label: statusName(l, value) })),
            ]}
            value={evidence.seal?.status ?? ""}
            onChange={(e) =>
              edit(
                "sealStatus",
                e.currentTarget.value,
                e.currentTarget.value === "missing" ? { observed: "" } : {},
              )
            }
          />
          {f.sealStatus !== "missing" && (
            <TextInput
              {...exact}
              required={compare}
              maxLength={100}
              label={l("Vorgefundene Plombennummer", "Observed seal number")}
              description={l("Soll", "Expected") + " · " + s.number}
              value={f.observed ?? ""}
              onChange={(e) => edit("observed", e.currentTarget.value)}
              error={
                invalidNumber &&
                l(
                  "Feststellung und Nummer widersprechen sich. Bei Abweichung „Nummer weicht ab“ wählen.",
                  "Observation and number disagree. Select Number mismatch for a different number.",
                )
              }
            />
          )}
          {deviation && (
            <Text size="sm">
              {l(
                "Nur die Beobachtung dokumentieren. Eine Meldung ist kein Schuldeingeständnis.",
                "Describe what you observed. Reporting a discrepancy does not imply responsibility.",
              )}
            </Text>
          )}
        </>
      )}
      {illegalIssue && (
        <Alert color="orange">
          {l(
            "Ausgabe gesperrt. Abweichung separat dokumentieren und klären.",
            "Issue blocked. Record and resolve the discrepancy separately.",
          )}
        </Alert>
      )}
    </>
  );
}

export type InspectionProof = Pick<
  Movement,
  "quantity" | "identity" | "checkedCondition" | "seal" | "occurred"
> & {
  sealCase?: string | null;
  sealHistorical?: boolean | null;
  latest?: number | string | null;
};
export function InspectionEvidence({
  proof,
  zone,
}: {
  proof: InspectionProof;
  zone: string;
}) {
  const l = useLanguage();
  const s = proof.seal;
  return (
    <>
      {proof.occurred != null && (
        <Text>
          {l("Zeitpunkt", "Observation time")} · {instant(proof.occurred, zone)}
          {proof.latest != null &&
            Number(proof.latest) !== Number(proof.occurred) &&
            l(" · Erfasst bis ", " · Latest capture ") +
              instant(proof.latest, zone)}
        </Text>
      )}
      {proof.quantity != null && (
        <Text>
          {l("Gezählte Menge", "Counted quantity")} · {proof.quantity}
        </Text>
      )}
      {proof.identity && (
        <Text>
          {l("Einzelidentität geprüft", "Individual identity verified")}
        </Text>
      )}
      {proof.checkedCondition && (
        <Text>
          {l("Geprüfter Zustand", "Checked condition")} ·{" "}
          {proof.checkedCondition === "good"
            ? l("Intakt", "Good")
            : proof.checkedCondition === "damaged"
              ? l("Beschädigt", "Damaged")
              : l("Defekt", "Defective")}
        </Text>
      )}
      {s && (
        <Stack gap={4}>
          <Text fw={600}>
            {l("Plombe", "Seal")} · {actionNames(l)[s.action]}
          </Text>
          {proof.sealHistorical && (
            <Text>
              {l(
                "Historische Prüfung. Die aktuelle Plombe bleibt unverändert.",
                "Historical check. The current seal remains unchanged.",
              )}
            </Text>
          )}
          {proof.sealCase && (
            <Text>
              {l("Vorherige Abweichung", "Prior discrepancy")} ·{" "}
              {proof.sealCase}
            </Text>
          )}
          {s.assignment && (
            <Text>
              {l("Zuordnung", "Assignment")} · {s.assignment}
            </Text>
          )}
          {s.expected && (
            <Text>
              {l("Sollnummer", "Expected number")} · <bdi>{s.expected}</bdi>
            </Text>
          )}
          {s.observed && (
            <Text>
              {l("Vorgefundene Nummer", "Observed number")} ·{" "}
              <bdi>{s.observed}</bdi>
            </Text>
          )}
          {s.status && (
            <Text>
              {l("Sichtprüfung", "Visual check")} · {statusName(l, s.status)}
            </Text>
          )}
          {s.number && (
            <Text>
              {l("Neue Plombennummer", "New seal number")} ·{" "}
              <bdi>{s.number}</bdi>
            </Text>
          )}
          {(s.medium || s.nfcDigest) && (
            <Text>
              {s.medium?.kind ?? "NFC"}{" "}
              {s.identify && l(" · auch Kennzeichen", " · also an item label")}
            </Text>
          )}
        </Stack>
      )}
    </>
  );
}
