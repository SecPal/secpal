// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  NativeSelect,
  Paper,
  Stack,
  Text,
  TextInput,
  Textarea,
  Title,
} from "@mantine/core";
import { useState, type ReactNode } from "react";
import type {
  DutyInventory,
  DutyPlan,
  DutyReading,
  DutyStockReview,
  DutyUnit,
} from "./api.schema";
import styles from "./main.module.css";
import { useLanguage } from "./equipment";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import type { View } from "./equipment";

type DraftRow = { basis: DutyUnit; reading: DutyReading; recheck?: boolean };
export type Survey = Record<string, DraftRow>;
export type StockReader = {
  view: View;
  reload: () => Promise<View | undefined>;
  nfc?: EquipmentNfc;
};
const rowKey = (row: DutyUnit | DutyReading) =>
  row.item + "/" + (row.place ?? "");
// An identified item moves with its observation. A quantity belongs to
// exactly one material and location. Receipts still bind both item and place.
const draftKey = (unit: DutyUnit) =>
  unit.kind === "material" ? rowKey(unit) : unit.item;
const title = (unit: DutyUnit) =>
  [unit.name, unit.inventory, unit.mark].filter(Boolean).join(" · ");
function same(a: DutyUnit, b: DutyUnit) {
  // Material predecessor IDs advance across all locations. The location
  // keeps its own last movement, so a change elsewhere need not erase a count.
  return [...Object.keys(a), ...Object.keys(b)].every(
    (k) =>
      (k === "basis" && a.kind === "material" && b.kind === "material") ||
      (a[k as keyof DutyUnit] ?? null) === (b[k as keyof DutyUnit] ?? null),
  );
}
export function currentReadings(
  stock: DutyInventory | null | undefined,
  draft: Survey,
) {
  return (stock?.units ?? []).flatMap((u) => {
    const row = draft[draftKey(u)];
    return row && !row.recheck && same(row.basis, u) ? [row.reading] : [];
  });
}
function amount(text: string) {
  const [whole, fraction = ""] = text.split(".");
  return (
    BigInt(whole!) * 1000000n +
    (text.startsWith("-") ? -1n : 1n) * BigInt(fraction.padEnd(6, "0"))
  );
}
function invalidCount(u: DutyUnit, r: DutyReading) {
  if (u.kind !== "material")
    return (
      !!r.quantity &&
      (!/^\d{1,7}$/.test(r.quantity) || Number(r.quantity) > 1000000)
    );
  return (
    !!r.quantity &&
    (!/^\d{1,21}(\.\d{1,6})?$/.test(r.quantity) ||
      (u.indivisible && amount(r.quantity) % 1000000n !== 0n))
  );
}
export function readyReadings(
  stock: DutyInventory | null | undefined,
  readings: DutyReading[],
  draft: Survey,
) {
  if (Object.keys(draft).length !== readings.length) return false;
  return readings.every((r) => {
    const u = stock?.units.find((x) => rowKey(x) === rowKey(r));
    return (
      !!u &&
      !invalidCount(u, r) &&
      (r.identity !== "different" || !!r.other?.trim()) &&
      (!r.number || !!r.number.trim())
    );
  });
}

export function inventoryReview(
  stock: DutyInventory,
  plan?: DutyPlan | null,
  readings?: DutyReading[] | null,
) {
  const { units, checks } = stock;
  // Keep the original slot as the reading key. Only the presentation and
  // applicability of storage checks depend on whether custody is knowable.
  // Visible provisional movements can still establish a provisional slot.
  const unknown = new Set(
    units.filter((u) => u.unresolved || u.status === "uncertain"),
  );
  const unknownSets = new Set(
    [...unknown].filter((u) => u.kind === "keyset").map((u) => u.item),
  );
  for (const u of units)
    if (u.parent && unknownSets.has(u.parent)) unknown.add(u);
  const byKey = new Map((readings ?? []).map((r) => [rowKey(r), r]));
  const expectedCount = (u: DutyUnit) =>
    u.kind === "material"
      ? u.balance
      : String(units.filter((member) => member.parent === u.item).length || 1);
  const discrepancies = (u: DutyUnit, r?: DutyReading) =>
    r &&
    (r.identity === "different" ||
      r.identity === "missing" ||
      (r.found && r.found !== u.place && !u.parent) ||
      r.condition === "damaged" ||
      r.condition === "defective" ||
      r.function === "failed" ||
      r.usability === "no" ||
      r.access === "no" ||
      r.integrity === "broken" ||
      r.integrity === "missing" ||
      (r.number && r.number !== u.seal) ||
      (r.quantity &&
        !invalidCount(u, r) &&
        amount(r.quantity) !== amount(expectedCount(u)!)));
  const open = units.filter(
    (u) =>
      unknown.has(u) ||
      u.uncertain ||
      u.case ||
      u.sealCase ||
      u.incomplete ||
      u.status === "missing" ||
      u.condition === "defective" ||
      u.condition === "damaged" ||
      discrepancies(u, byKey.get(rowKey(u))),
  );
  // The custody unit is the set. A member can have a separate seal but
  // is never a second unit in the same quantity or identity requirement.
  const functions = plan?.functionKinds ?? [];
  const groups = [...checks, ...(functions.length ? ["function"] : [])].map(
    (check) => {
      const candidates = units.filter((u) => {
        if (check === "integrity" || check === "number") {
          const owner = u.parent ? units.find((p) => p.item === u.parent) : u;
          return (
            !!u.seal &&
            (owner?.kind === "place" ||
              owner?.status === "stored" ||
              unknown.has(u))
          );
        }
        if (u.kind === "material") return check === "quantity";
        return (
          !u.parent &&
          u.kind !== "place" &&
          (u.status === "stored" || unknown.has(u)) &&
          (check === "function"
            ? functions.includes(u.kind)
            : ["identity", "quantity", "condition"].includes(check))
        );
      });
      const targets = candidates.filter((u) => !unknown.has(u));
      const undecided = candidates.filter((u) => unknown.has(u));
      const missing = targets.filter((u) => {
        const reading = byKey.get(rowKey(u));
        if (!reading) return true;
        if (check === "quantity")
          return !reading.quantity || invalidCount(u, reading);
        if (check === "number")
          return !reading.number && reading.integrity !== "missing";
        return !reading[check as keyof DutyReading];
      });
      return { check, targets, missing, undecided };
    },
  );
  const scope = groups.filter((group) => group.targets.length);
  const deferred = groups.filter((group) => group.undecided.length);
  return {
    byKey,
    expectedCount,
    discrepancies,
    open,
    functions,
    scope,
    unknown,
    deferred,
  };
}

export function DutyInventoryPanel({
  stock,
  plan,
  readings,
  edit,
  reader,
  action,
  linked,
  historical = false,
  reviews,
}: {
  stock?: DutyInventory | null;
  plan?: DutyPlan | null;
  readings?: DutyReading[] | null;
  edit?: { draft: Survey; change: (draft: Survey) => void };
  reader?: StockReader;
  action?: (item: string) => ReactNode;
  linked?: boolean;
  historical?: boolean;
  reviews?: DutyStockReview[];
}) {
  const l = useLanguage();
  const [chosen, select] = useState("");
  const [moving, move] = useState("");
  const [scan, resetScan] = useState(0);
  if (!stock) return null;
  const { units, places, checks } = stock;

  const labels: Record<string, string> = {
    retired: l("Ausgesondert", "Retired"),
    stored: l("Verwahrt", "Stored"),
    issued: l("Ausgegeben", "Issued"),
    personal: l("Persönlich überlassen", "On personal loan"),
    uncertain: l("Ungeklärter Verbleib", "Custody uncertain"),
    unchecked: l("Ungeprüft", "Unchecked"),
    contained: l("Im Satz", "Set member"),
    missing: l("Fehlt", "Missing"),
    place: l("Verwahrungsort", "Storage location"),
    material: l("Material", "Consumable"),
    good: l("In Ordnung", "Good"),
    damaged: l("Beschädigt", "Damaged"),
    defective: l("Defekt", "Defective"),
    working: l("Funktioniert", "Working"),
    failed: l("Ohne Funktion", "Not working"),
    yes: l("Ja", "Yes"),
    no: l("Nein", "No"),
    limited: l("Eingeschränkt", "Limited"),
    seen: l("Identität geprüft", "Identity checked"),
    different: l("Anderer Gegenstand", "Different item"),
    intact: l("Unversehrt", "Intact"),
    broken: l("Beschädigt", "Broken"),
    opened: l("Geöffnet", "Opened"),
    unauthorized: l("Unbefugt geöffnet", "Unauthorized opening"),
    mismatch: l("Nummer weicht ab", "Number mismatch"),
    identity: l("Einzelidentität", "Individual identity"),
    quantity: l("Menge", "Quantity"),
    condition: l("Zustand", "Condition"),
    integrity: l("Plombenunversehrtheit", "Seal integrity"),
    number: l("Plombennummer", "Seal number"),
    access: l("Zugriff möglich", "Accessible"),
    function: l("Funktion", "Function"),
    usability: l("Verwendbar", "Usable"),
    shared: l("Gemeinsam", "Shared"),
    exclusive: l("Exklusiv", "Exclusive"),
    partial: l("Teilzugriff", "Partial access"),
  };
  const reasons: Record<string, string> = {
    unavailable: l(
      "Ereigniszeit nicht mehr belegbar. Reihenfolge offen.",
      "Movement evidence no longer establishes event time. Order unknown.",
    ),
    earlier: l(
      "Frühere Bewegung nachträglich erfasst",
      "Earlier movement recorded later",
    ),
    overlap: l(
      "Zeitliche Reihenfolge unklar",
      "Movement and declaration times overlap",
    ),
    competing: l(
      "Konkurrierende Bewegung zur selben Ausgangslage",
      "Competing movement from the same starting point",
    ),
    unresolved: l("Bewegung noch in Klärung", "Movement still under review"),
    corrected: l(
      "Bewegungsbeleg nachträglich berichtigt",
      "Movement receipt corrected later",
    ),
  };
  const display = (key: string) => labels[key] ?? key;
  const name = (id?: string | null) => places.find((p) => p.id === id)?.name;
  const locate = (u: DutyUnit) =>
    u.parent ? units.find((p) => p.item === u.parent)?.name : name(u.place);
  const {
    byKey,
    expectedCount,
    discrepancies,
    open,
    functions,
    scope,
    unknown,
    deferred,
  } = inventoryReview(stock, plan, readings);
  const known = units.filter((u) => !unknown.has(u));
  const provisional = known.some((u) => u.pending);
  const uncertain = units.filter((u) => u.uncertain || unknown.has(u));
  const uncertainLabel = (u: DutyUnit) =>
    u.kind === "material" || u.kind === "place"
      ? l("Soll ungeklärt", "Expectation unresolved")
      : display("uncertain");
  const description = (u: DutyUnit) =>
    unknown.has(u)
      ? [title(u), uncertainLabel(u), u.kind === "material" && locate(u)]
      : [title(u), locate(u), display(u.status)];
  const external = known.filter(
    (u) => !u.parent && ["issued", "personal"].includes(u.status),
  );
  const pendingLabel = l(
    "Pflichtumfang am Verwahrungsort",
    "Required checks in storage",
  );
  const expectedLabel = l(
    "Dokumentierter Sollbestand",
    "Recorded stock expectation",
  );
  const observationLabel = l(
    "Eigene Bestandsbeobachtungen",
    "My stock observations",
  );
  const currentUnits = new Map(units.map((u) => [draftKey(u), u]));
  const changed =
    edit &&
    Object.values(edit.draft).filter(({ basis }) => {
      const current = currentUnits.get(draftKey(basis));
      return !current || !byKey.has(rowKey(current));
    });
  function discard(key: string) {
    if (!edit) return;
    const next = { ...edit.draft };
    delete next[key];
    edit.change(next);
  }
  // An issue changes the custody slot. Keep the independent movement
  // form and its result mounted while the declaration refreshes.
  const selected = currentUnits.get(chosen);
  function choose(value: string) {
    const unit = units.find((u) => rowKey(u) === value);
    select(unit ? draftKey(unit) : "");
    if (!unit || unit.item !== moving) move("");
  }
  function row(u: DutyUnit) {
    const key = rowKey(u);
    const id = draftKey(u);
    const saved = edit?.draft[id];
    const pending = saved && !byKey.has(key);
    const material = u.kind === "material";
    const unit = !material && u.kind !== "place";
    const countable =
      material ||
      (!u.parent && u.status === "stored" && checks.includes("quantity"));
    const previous = saved?.reading;
    const omitCount = !countable && !!previous?.quantity;
    const omitLocation = !!previous?.found && !name(previous.found);
    const r: DutyReading = byKey.get(key) ?? {
      ...previous,
      item: u.item,
      place: u.place,
      ...(omitCount && { quantity: null }),
      ...(omitLocation && { found: null }),
    };
    function update(patch: Partial<DutyReading>, reassessed = false) {
      if (!edit) return;
      const reading = { ...r, ...patch };
      const next = { ...edit.draft };
      if (
        Object.entries(reading).some(
          ([field, value]) => field !== "item" && field !== "place" && !!value,
        )
      )
        next[id] =
          pending && !reassessed
            ? {
                basis: saved.basis,
                reading: { ...saved.reading, ...patch },
                recheck: true,
              }
            : { basis: u, reading };
      else delete next[id];
      edit.change(next);
    }
    function field(
      field:
        | "identity"
        | "access"
        | "condition"
        | "function"
        | "usability"
        | "integrity",
      options: string[],
    ) {
      const value = r[field];
      const label = display(field);
      return edit ? (
        <NativeSelect
          label={label}
          value={value ?? ""}
          data={[
            { value: "", label: display("unchecked") },
            ...options.map((value) => ({ value, label: display(value) })),
          ]}
          onChange={(event) => {
            const next = event.currentTarget.value || null;
            update({
              [field]: next,
              ...(field === "identity" ? { found: null, other: null } : {}),
              ...(field === "integrity" && next === "missing"
                ? { number: null }
                : {}),
            });
          }}
        />
      ) : (
        <Text>
          {label} · {display(value ?? "unchecked")}
        </Text>
      );
    }
    const number = l("Vorgefundene Plombennummer", "Observed seal number");
    const quantity =
      l("Gezählte Menge", "Counted amount") +
      " · " +
      (u.unit ?? l("Stück", "pieces"));
    const found = l("Tatsächlicher Fundort", "Actual location");
    return (
      <Paper p="sm" withBorder key={key}>
        <Stack gap="xs">
          <Text fw={700}>{title(u)}</Text>
          <Text>
            {[
              unknown.has(u) ? uncertainLabel(u) : display(u.status),
              unknown.has(u) && locate(u)
                ? l("Letzter Sollort", "Last expected location") +
                  " · " +
                  locate(u)
                : locate(u),
              u.balance != null ? u.balance + " " + u.unit : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </Text>
          {unit && (
            <Text>
              {l("Dokumentierter Zustand", "Recorded condition")} ·{" "}
              {display(u.condition)} ·{" "}
              {u.usable && !unknown.has(u)
                ? l("verwendbar", "usable")
                : l("Verwendbarkeit nicht bestätigt", "usability unconfirmed")}
            </Text>
          )}
          {u.kind === "keyset" && (
            <Text>
              {l("Einzeln zu prüfen", "Check separately")} ·{" "}
              {units
                .filter((p) => p.parent === u.item)
                .map(title)
                .join(", ") || display("unchecked")}
            </Text>
          )}
          {u.seal && (
            <Text>
              {l("Sollnummer", "Expected number")} · {u.seal} ·{" "}
              {display(u.integrity ?? "unchecked")}
            </Text>
          )}
          {(u.case || u.sealCase || u.incomplete || u.uncertain) && (
            <Alert>
              {l(
                "Offene Bestandsklärung. Vorgeschichte und aktuelle Feststellung getrennt beurteilen.",
                "Stock review open. Assess prior custody and the present observation separately.",
              )}
            </Alert>
          )}
          {discrepancies(u, r) && (
            <Alert>
              {l("Abweichung festgestellt", "Discrepancy observed")}
            </Alert>
          )}
          {deferred.some((g) => g.undecided.includes(u)) && (
            <Text fw={600}>
              {l(
                "Pflichtumfang ungeklärt. Eigene Feststellungen bleiben möglich.",
                "Required checks undetermined. You can still record observations.",
              )}
            </Text>
          )}
          {scope.some(
            (g) => g.check === "function" && g.targets.includes(u),
          ) && (
            <Text fw={600}>
              {l("Funktionsprüfung erforderlich", "Function check required")}
            </Text>
          )}
          <Text fw={600}>
            {l("Eigene Feststellung", "Personal observation")}
          </Text>
          {field("access", ["yes", "limited", "no"])}
          {unit && field("identity", ["seen", "missing", "different"])}
          {r.identity === "different" &&
            (edit ? (
              <TextInput
                required
                label={l("Vorgefundene Identität", "Observed identity")}
                maxLength={120}
                value={r.other ?? ""}
                onChange={(e) =>
                  update({ other: e.currentTarget.value || null })
                }
              />
            ) : (
              <Text>{r.other}</Text>
            ))}
          {["different", "seen"].includes(r.identity ?? "") &&
            (edit ? (
              <NativeSelect
                label={found}
                data={[
                  { value: "", label: display("unchecked") },
                  ...places.map((p) => ({ value: p.id, label: p.name })),
                ]}
                value={r.found ?? ""}
                onChange={(e) =>
                  update({ found: e.currentTarget.value || null })
                }
              />
            ) : (
              <Text>
                {found} · {name(r.found) ?? display("unchecked")}
              </Text>
            ))}
          {countable && !material && (
            <Text>
              {unknown.has(u)
                ? l("Letzte Sollmenge", "Last expected quantity")
                : l("Sollmenge", "Expected quantity")}{" "}
              · {expectedCount(u)}
            </Text>
          )}
          {countable &&
            (edit ? (
              <TextInput
                label={quantity}
                maxLength={28}
                inputMode="decimal"
                value={r.quantity ?? ""}
                error={
                  invalidCount(u, r)
                    ? l("Menge prüfen", "Check amount")
                    : undefined
                }
                onChange={(e) =>
                  update({
                    quantity: e.currentTarget.value.replace(",", ".") || null,
                  })
                }
              />
            ) : (
              <Text>
                {quantity} · {r.quantity ?? display("unchecked")}
              </Text>
            ))}
          {field("condition", ["good", "damaged", "defective"])}
          {unit && field("function", ["working", "failed"])}
          {unit && field("usability", ["yes", "no"])}
          {!material && field("integrity", ["intact", "broken", "missing"])}
          {!material &&
            r.integrity !== "missing" &&
            (edit ? (
              <TextInput
                label={number}
                maxLength={120}
                value={r.number ?? ""}
                onChange={(e) =>
                  update({ number: e.currentTarget.value || null })
                }
              />
            ) : (
              <Text>
                {number} · {r.number ?? display("unchecked")}
              </Text>
            ))}
          {r.number && u.seal && r.number !== u.seal && (
            <Text fw={700}>
              {display("mismatch")} · {u.seal} ≠ {r.number}
            </Text>
          )}
          {edit ? (
            <Textarea
              label={l("Beobachtung am Bestand", "Stock observation")}
              value={r.note ?? ""}
              maxLength={500}
              onChange={(e) => update({ note: e.currentTarget.value || null })}
            />
          ) : (
            <Text>{r.note}</Text>
          )}
          {pending && (
            <Alert>
              <Stack gap="xs">
                <Text>
                  {l("Bisheriges Soll", "Previous expectation")} ·{" "}
                  {[
                    display(saved.basis.status),
                    locate(saved.basis),
                    saved.basis.balance,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </Text>
                <Text>
                  {l(
                    "Eingaben sind vorläufig. Bitte am neuen Soll prüfen.",
                    "These entries are provisional. Check them against the new expectation.",
                  )}
                </Text>
                {omitCount && (
                  <Text>
                    {l("Menge entfällt", "Count no longer applicable")} ·{" "}
                    {previous.quantity}
                  </Text>
                )}
                {omitLocation && (
                  <Text>
                    {l(
                      "Bisheriger Fundort entfällt",
                      "Previous location no longer available",
                    )}
                  </Text>
                )}
                <Button
                  className={styles.wrappingButton}
                  onClick={() => update({}, true)}
                >
                  {l(
                    "Beobachtung erneut geprüft",
                    "Confirm rechecked observation",
                  )}
                </Button>
                <Button
                  className={styles.wrappingButton}
                  variant="subtle"
                  onClick={() => discard(id)}
                >
                  {l("Beobachtung verwerfen", "Discard observation")}
                </Button>
              </Stack>
            </Alert>
          )}
          {edit && action && !u.parent && unit && (
            <>
              <Button
                className={styles.wrappingButton}
                variant="light"
                onClick={() => move(moving ? "" : u.item)}
              >
                {moving
                  ? l("Zurück zur Prüfung", "Back to inspection")
                  : l(
                      "Gesonderte Bestandsbuchung öffnen",
                      "Open separate stock movement",
                    )}
              </Button>
            </>
          )}
        </Stack>
      </Paper>
    );
  }
  return (
    <Stack gap="xs">
      <Title order={3}>
        {l("Soll und Ist", "Expected and observed stock")}
      </Title>
      {reviews && reviews.length > 0 && (
        <Alert title={l("Bestand neu bewerten", "Reassess stock")}>
          <Text>
            {l(
              "Der ursprüngliche Sollstand bleibt im Beleg erhalten. Prüfen Sie die später eingegangenen Angaben im Bestand.",
              "The receipt retains the original expectation. Review later information in equipment history.",
            )}
          </Text>
          {reviews.map((v) => {
            const u = units.find(
              (row) => row.item === v.item && row.place === v.place,
            );
            return (
              u && (
                <Text key={[v.item, v.place, v.reason].join("/")} fw={600}>
                  {[title(u), locate(u), reasons[v.reason]]
                    .filter(Boolean)
                    .join(" · ")}
                </Text>
              )
            );
          })}
        </Alert>
      )}
      {uncertain.length > 0 && (
        <Alert title={l("Unsicherer Sollstand", "Uncertain expected stock")}>
          {uncertain
            .map((u) => description(u).filter(Boolean).join(" · "))
            .join(", ")}
          {unknown.size > 0 && (
            <Text fw={700}>
              {historical
                ? l(
                    "Der Verbleib war bei der Erklärung ungeklärt. Ortsangaben zeigen das damalige Soll.",
                    "Custody was unresolved at declaration. Locations reflect the original expectation.",
                  )
                : l(
                    "Bestandsabgleich erforderlich. Der letzte Sollort belegt keinen aktuellen Verbleib.",
                    "Reconcile stock. The last expected location does not establish current custody.",
                  )}
            </Text>
          )}
          {provisional && (
            <Text>
              {historical
                ? l(
                    "Bei Erklärung war der Sollstand vorläufig.",
                    "The expectation was provisional at declaration.",
                  )
                : l(
                    "Vorläufiger Sollstand. Bestandsabgleich erforderlich.",
                    "Provisional expectation. Reconcile stock.",
                  )}
            </Text>
          )}
          {provisional && linked != null && (
            <Text fw={700}>
              {linked
                ? l(
                    "Bewegungsbezüge geprüft. Der damalige Sollstand bleibt vorläufig.",
                    "Movement references verified. The original expectation remains provisional.",
                  )
                : l(
                    "Bewegungsfolge ungeklärt. Bestandsabgleich ausstehend.",
                    "Movement sequence unresolved. Reconciliation pending.",
                  )}
            </Text>
          )}
        </Alert>
      )}
      {open.length > 0 && (
        <Alert
          title={l(
            "Abweichungen und Klärungsbedarf",
            "Discrepancies and open reviews",
          )}
        >
          {open.map(title).join(" · ")}
        </Alert>
      )}
      <Paper withBorder p="xs" role="region" aria-label={pendingLabel}>
        <Text fw={700}>{pendingLabel}</Text>
        {plan && functions.length > 0 && (
          <Text size="sm">
            {plan.company
              ? l("Unternehmensstandard", "Company default")
              : l("Bereichsregel", "Duty area rule")}{" "}
            · {l("Fassung", "Version")} {plan.ordinal}
          </Text>
        )}
        {deferred.length > 0 && (
          <Text fw={700}>
            {l(
              "Pflichtumfang bis zum Bestandsabgleich ungeklärt",
              "Required checks undetermined until reconciliation",
            )}{" "}
            ·{" "}
            {deferred
              .map(
                (g) =>
                  display(g.check) +
                  " (" +
                  g.undecided.map(title).join(", ") +
                  ")",
              )
              .join(" · ")}
          </Text>
        )}
        {scope.length === 0 && deferred.length === 0 && (
          <Text>
            {l(
              "Keine anwendbare Pflichtprüfung",
              "No applicable required checks",
            )}
          </Text>
        )}
        {scope.map(({ check, targets, missing }) => (
          <Text key={check}>
            {display(check)} · {l("Offen", "Open")} {missing.length} /{" "}
            {targets.length}
            {missing.length > 0 &&
              " · " +
                missing
                  .map((u) => [title(u), locate(u)].filter(Boolean).join(" · "))
                  .join(", ")}
          </Text>
        ))}
      </Paper>
      {changed && changed.length > 0 && (
        <Alert>
          {l("Soll geändert. Erneut prüfen", "Expectation changed. Recheck")} ·{" "}
          {changed.map(({ basis }) => {
            const id = draftKey(basis);
            const current = currentUnits.get(id);
            const label = [title(basis), locate(basis)]
              .filter(Boolean)
              .join(" · ");
            return current ? (
              <Button
                key={id}
                className={styles.wrappingButton}
                variant="subtle"
                onClick={() => choose(rowKey(current))}
              >
                {label}
              </Button>
            ) : (
              <Button
                key={id}
                className={styles.wrappingButton}
                variant="subtle"
                onClick={() => discard(id)}
              >
                {l(
                  "Nicht mehr im Soll. Beobachtung verwerfen",
                  "No longer listed. Discard observation",
                )}{" "}
                · {label}
              </Button>
            );
          })}
        </Alert>
      )}
      <Text>
        {l(
          "Prüfen und Zählen buchen nichts. Eine intakte Plombe bestätigt keinen Inhalt. Offene Pflichten und Abweichungen werden getrennt ausgewiesen.",
          "Inspection and counting do not move stock. A seal cannot confirm contents. Outstanding checks and discrepancies are shown separately.",
        )}
      </Text>
      <Stack gap="xs" role="region" aria-label={expectedLabel}>
        <Text fw={700}>{expectedLabel}</Text>
        {places.map((p) => {
          const pending = uncertain.some((u) => u.place === p.id);
          const items = known.filter(
            (u) => u.place === p.id && !u.parent && u.status === "stored",
          );
          const materials = known.filter(
            (u) => u.place === p.id && u.kind === "material",
          );
          const container = known.find((u) => u.item === p.id);
          return (
            <Paper key={p.id} withBorder p="xs">
              <Text fw={600}>
                {p.name} · {display(p.control)} ·{" "}
                {pending
                  ? l("Soll unsicher", "Expected · uncertain")
                  : l("Soll", "Expected")}{" "}
                {items.length}
              </Text>
              {container?.seal && (
                <Text>
                  {l("Plombe", "Seal")} · {container.seal} ·{" "}
                  {display(container.integrity ?? "unchecked")}
                </Text>
              )}
              <Text>{items.map(title).join(" · ")}</Text>
              {materials.map((m) => (
                <Text key={m.item}>
                  {m.name} · {m.balance} {m.unit}
                </Text>
              ))}
            </Paper>
          );
        })}
        {[...unknown]
          .filter((u) => !u.parent)
          .map((u) => (
            <Text key={rowKey(u)}>
              {title(u)} · {uncertainLabel(u)}
              {locate(u) && (
                <>
                  {" "}
                  · {l("Letzter Sollort", "Last expected location")} ·{" "}
                  {locate(u)}
                </>
              )}
              {u.balance != null && (
                <>
                  {" "}
                  · {l("Letzte Sollmenge", "Last expected quantity")} ·{" "}
                  {u.balance} {u.unit}
                </>
              )}
            </Text>
          ))}
        {external.length > 0 && (
          <Text fw={600}>
            {l("Außerhalb der Verwahrungsorte", "Outside storage")}
          </Text>
        )}
        {["personal", "issued", "uncertain", "unchecked"].map((status) => {
          const list = known.filter((u) => u.status === status && !u.parent);
          return list.length ? (
            <Text key={status}>
              {display(status)} · {list.map(title).join(", ")}
            </Text>
          ) : null;
        })}
      </Stack>
      <Stack gap="xs" role="region" aria-label={observationLabel}>
        <Text fw={700}>{observationLabel}</Text>
        {edit ? (
          <Stack>
            {reader && (
              <EquipmentScan
                key={scan}
                picking
                view={reader.view}
                nfc={reader.nfc}
                reload={reader.reload}
                select={(label) => {
                  const candidate =
                    label && units.find((u) => u.item === label.item);
                  choose(candidate ? rowKey(candidate) : "");
                }}
              />
            )}
            <NativeSelect
              label={l("Bestand prüfen", "Inspect stock")}
              value={selected ? rowKey(selected) : ""}
              data={[
                { value: "", label: "–" },
                ...units.map((u) => ({
                  value: rowKey(u),
                  label: description(u).filter(Boolean).join(" · "),
                })),
              ]}
              onChange={(event) => {
                resetScan((v) => v + 1);
                choose(event.currentTarget.value);
              }}
            />
            {selected && row(selected)}
            {moving && action && (
              <Paper
                withBorder
                p="sm"
                role="region"
                aria-label={l(
                  "Gesonderte Bestandsbuchung",
                  "Separate stock movement",
                )}
              >
                <Text fw={700}>
                  {l(
                    "Bestandsbuchung mit eigenem Beleg",
                    "Stock movement with its own receipt",
                  )}
                </Text>
                <Text>
                  {l(
                    "Verwerfen der Diensterklärung nimmt eine Buchung nicht zurück.",
                    "Discarding the duty declaration leaves recorded movements in place.",
                  )}
                </Text>
                {action(moving)}
              </Paper>
            )}
          </Stack>
        ) : (
          units.filter((u) => byKey.has(rowKey(u))).map(row)
        )}
      </Stack>
    </Stack>
  );
}
