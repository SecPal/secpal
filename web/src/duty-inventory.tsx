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
import type { DutyInventory, DutyReading, DutyUnit } from "./api.schema";
import { useLanguage } from "./equipment";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import type { View } from "./equipment";

type DraftRow = { basis: DutyUnit; reading: DutyReading };
export type Survey = Record<string, DraftRow>;
export type StockReader = {
  view: View;
  reload: () => Promise<View | undefined>;
  nfc?: EquipmentNfc;
};
const rowKey = (row: DutyUnit | DutyReading) =>
  row.item + "/" + (row.place ?? "");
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
    const row = draft[rowKey(u)];
    return row && same(row.basis, u) ? [row.reading] : [];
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
  return (
    !!r.quantity &&
    (!/^\d{1,21}(\.\d{1,6})?$/.test(r.quantity) ||
      (u.indivisible && amount(r.quantity) % 1000000n !== 0n))
  );
}
export function readyReadings(
  stock: DutyInventory | null | undefined,
  readings: DutyReading[],
) {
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

export function DutyInventoryPanel({
  stock,
  readings,
  edit,
  reader,
  action,
  linked,
}: {
  stock?: DutyInventory | null;
  readings?: DutyReading[] | null;
  edit?: { draft: Survey; change: (draft: Survey) => void };
  reader?: StockReader;
  action?: (item: string) => ReactNode;
  linked?: boolean;
}) {
  const l = useLanguage();
  const [chosen, select] = useState("");
  const [moving, move] = useState("");
  const [scan, resetScan] = useState(0);
  if (!stock) return null;
  const { units, places, checks } = stock;
  const provisional = units.filter((u) => u.pending);
  const uncertain = units.filter((u) => u.uncertain);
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
  const display = (key: string) => labels[key] ?? key;
  const name = (id?: string | null) => places.find((p) => p.id === id)?.name;
  const locate = (u: DutyUnit) =>
    u.parent ? units.find((p) => p.item === u.parent)?.name : name(u.place);
  const byKey = new Map((readings ?? []).map((r) => [rowKey(r), r]));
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
        u.balance &&
        !invalidCount(u, r) &&
        amount(r.quantity) !== amount(u.balance)));
  const open = units.filter(
    (u) =>
      u.uncertain ||
      u.case ||
      u.sealCase ||
      u.incomplete ||
      u.status === "missing" ||
      u.condition === "defective" ||
      u.condition === "damaged" ||
      discrepancies(u, byKey.get(rowKey(u))),
  );
  const missingIdentities = units.filter(
    (u) =>
      u.kind !== "place" &&
      u.kind !== "material" &&
      u.status !== "retired" &&
      !byKey.get(rowKey(u))?.identity,
  );
  const missingCounts = units.filter(
    (u) => u.kind === "material" && !byKey.get(rowKey(u))?.quantity,
  );
  const changed =
    edit &&
    Object.values(edit.draft).filter((r) => !byKey.has(rowKey(r.basis)));
  // An issue changes the custody slot. Keep the independent movement
  // form and its result mounted while the declaration refreshes.
  const selected =
    units.find((u) => rowKey(u) === chosen) ??
    units.find((u) => u.kind !== "material" && u.item === moving);
  function choose(value: string) {
    select(value);
    move("");
  }
  function row(u: DutyUnit) {
    const key = rowKey(u);
    const r: DutyReading = byKey.get(key) ?? { item: u.item, place: u.place };
    const material = u.kind === "material";
    const unit = !material && u.kind !== "place";
    function update(patch: Partial<DutyReading>) {
      if (!edit) return;
      edit.change({
        ...edit.draft,
        [key]: { basis: u, reading: { ...r, ...patch } },
      });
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
    const quantity = l("Gezählte Menge", "Counted amount") + " · " + u.unit;
    const found = l("Tatsächlicher Fundort", "Actual location");
    return (
      <Paper p="sm" withBorder key={key}>
        <Stack gap="xs">
          <Text fw={700}>{title(u)}</Text>
          <Text>
            {[
              display(u.status),
              locate(u),
              u.balance != null ? u.balance + " " + u.unit : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </Text>
          {unit && (
            <Text>
              {l("Dokumentierter Zustand", "Recorded condition")} ·{" "}
              {display(u.condition)} ·{" "}
              {u.usable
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
          {material &&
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
          {edit && action && !u.parent && unit && (
            <>
              <Button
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
      {uncertain.length > 0 && (
        <Alert title={l("Unsicherer Sollstand", "Uncertain expected stock")}>
          {uncertain
            .map((u) => [title(u), locate(u)].filter(Boolean).join(" · "))
            .join(", ")}
          {provisional.length > 0 && (
            <Text>
              {l(
                "Bei Erklärung waren lokale Bestandsvorgänge noch nicht bestätigt.",
                "Local movements were unconfirmed at declaration.",
              )}
            </Text>
          )}
          {provisional.length > 0 && (
            <Text fw={700}>
              {linked
                ? l(
                    "Inzwischen sind die Bewegungsbezüge geprüft. Der damalige Sollstand bleibt vorläufig.",
                    "Movement references have since been verified. The original expectation remains provisional.",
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
      {(missingIdentities.length > 0 || missingCounts.length > 0) && (
        <Text>
          {l("Ungeprüfte Einzelidentitäten", "Unchecked identities")} ·{" "}
          {missingIdentities.length}
          {" · "}
          {l(
            "Ungezählte Materialbestände",
            "Uncounted material balances",
          )} · {missingCounts.length}
        </Text>
      )}
      {changed && changed.length > 0 && (
        <Alert>
          {l("Soll geändert. Erneut prüfen", "Expectation changed. Recheck")} ·{" "}
          {changed.map((x) => title(x.basis)).join(", ")}
        </Alert>
      )}
      <Text>
        {l(
          "Prüfen und Zählen buchen nichts. Ein Siegel bestätigt keinen Inhalt. Ungeprüft bleibt alles ohne eigene Feststellung.",
          "Inspection and counting do not move stock. A seal cannot confirm contents. Unrecorded checks remain open.",
        )}
      </Text>
      {checks.length > 0 && (
        <Text>
          {l("Bestandsregeln", "Stock checks")} ·{" "}
          {checks.map(display).join(" · ")}
        </Text>
      )}
      {places.map((p) => {
        const pending = uncertain.some((u) => u.place === p.id);
        const items = units.filter(
          (u) => u.place === p.id && !u.parent && u.status === "stored",
        );
        const materials = units.filter(
          (u) => u.place === p.id && u.kind === "material",
        );
        const container = units.find((u) => u.item === p.id);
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
      {["personal", "issued", "uncertain", "unchecked"].map((status) => {
        const list = units.filter((u) => u.status === status && !u.parent);
        return list.length ? (
          <Text key={status}>
            {display(status)} · {list.map(title).join(", ")}
          </Text>
        ) : null;
      })}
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
                label: [title(u), locate(u), display(u.status)]
                  .filter(Boolean)
                  .join(" · "),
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
  );
}
