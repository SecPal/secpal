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
import { useState } from "react";
import type { EquipmentItem, Movement, StockRecord } from "./api.schema";
import { date, instant, useLanguage, type View } from "./equipment";
import type { Save } from "./equipment-receipt";
import { guardCan, guardStatus } from "./guard-client";

export function actions(l: ReturnType<typeof useLanguage>) {
  return [
    ["consume", l("Verbrauch", "Consume"), 42],
    ["supply", l("Anfangsbestand oder Zugang", "Opening stock or receipt"), 43],
    ["relocate", l("Umlagern", "Move stock"), 42],
    ["count", l("Ist-Bestand feststellen", "Record physical count"), 44],
    ["adjust", l("Bestand korrigieren", "Adjust balance"), 48],
    ["settle", l("Ohne Buchung klären", "Resolve without booking"), 48],
    ["seal", l("Einwegplombe verbraucht", "Disposable seal used"), 42],
  ] as const;
}

export function unitName(unit: string, l: ReturnType<typeof useLanguage>) {
  return unit === "seal" ? l("Plomben", "seals") : unit;
}

export function StockLine({
  record: r,
  view,
}: {
  record: StockRecord;
  view: View;
}) {
  const l = useLanguage(),
    name = (id: string) => view.places.find((p) => p.id === id)?.name;
  return (
    <Stack gap={2}>
      <Text size="sm">
        {instant(r.at, view.zone)} ·{" "}
        {actions(l).find(([key]) => key === r.kind)?.[1]} ·{" "}
        {name(r.input.place)}
        {r.input.destination && " → " + name(r.input.destination)} ·{" "}
        {r.input.amount} {unitName(r.unit, l)}
        {r.input.expected != null &&
          " · " + l("Soll", "Expected") + " " + r.input.expected}
        {" · " + l("Saldo", "Balance") + " " + r.balance}
        {r.destinationBalance != null && " / " + r.destinationBalance}
      </Text>
      {(r.stale || r.overlap || r.destinationOverlap) && (
        <Text c="orange">
          {l(
            "Zeitliche Überschneidung oder älterer Stand",
            "Time overlap or stale snapshot",
          )}
        </Text>
      )}
      {r.input.case && (
        <Text size="xs">
          {l("Bezug zur Abweichung", "Related discrepancy")} · {r.input.case}
        </Text>
      )}
    </Stack>
  );
}

// Decimal strings stay exact through browser, WebView and signed outbox.
function total(item: EquipmentItem) {
  let sum = 0n;
  for (const { balance } of item.current.levels ?? []) {
    const [whole, fraction = ""] = balance.replace("-", "").split(".");
    sum +=
      BigInt(whole + fraction.padEnd(6, "0")) *
      (balance.startsWith("-") ? -1n : 1n);
  }
  const digits = (sum < 0n ? -sum : sum).toString().padStart(7, "0");
  return (
    (sum < 0n ? "-" : "") +
    digits.slice(0, -6) +
    ("." + digits.slice(-6)).replace(/\.?0+$/, "")
  );
}

export function Material({
  view,
  item,
  save,
}: {
  view: View;
  item: EquipmentItem;
  save: Save;
}) {
  const l = useLanguage(),
    unit = unitName(item.details.unit!, l);
  const [place, select] = useState(item.details.home);
  const [destination, to] = useState("");
  const [amount, enter] = useState("");
  const [reason, explain] = useState("");
  const [kind, pick] = useState("");
  const [retry, remember] = useState<Movement>();
  const [busy, wait] = useState(false);
  const [saved, done] = useState(false);
  const [rejected, reject] = useState(false);
  const [late, setLate] = useState(false);
  const [when, setWhen] = useState("");
  const occurred = late ? date(when) : null;
  const [basis, freeze] = useState<string | null>();
  const pending = (item as EquipmentItem & { pending?: boolean }).pending;
  const level = item.current.levels?.find((s) => s.place === place);
  const value = kind === "settle" ? "0" : amount.trim().replace(",", ".");
  const correction = kind === "adjust" || kind === "settle";
  const changed =
    (kind === "count" || correction) && basis !== (level?.last ?? null);
  const valid =
    !changed &&
    (!late || (!!occurred && occurred <= Number(view.latest ?? view.now))) &&
    /^-?\d{1,21}(\.\d{1,6})?$/.test(value) &&
    (!item.details.disposableSeal || !value.includes(".")) &&
    (kind === "adjust" || !value.startsWith("-")) &&
    (kind === "count" || kind === "settle" || /[1-9]/.test(value)) &&
    (!(correction || late) || !!reason.trim()) &&
    (kind !== "relocate" || (!!destination && place !== destination));
  const choices = actions(l).filter(
    ([id, , bit]) =>
      guardCan(view.permissions, bit) &&
      id !== "seal" &&
      (id !== "relocate" || view.places.length > 1) &&
      (id !== "settle" || (level?.case && !level.balance.startsWith("-"))),
  );
  const review = level?.case;
  const history =
    view.history?.filter((h) => h.input.material === item.id) ?? [];
  const blocked = (item as EquipmentItem & { stockUncertain?: boolean })
    .stockUncertain;
  async function submit() {
    if (busy) return;
    const previous = item.current.last ?? null;
    const movement: Movement = retry ?? {
      id: crypto.randomUUID(),
      item: item.id,
      kind,
      confirmed: true,
      policy: view.revision,
      revision: item.revision,
      previous,
      ...(late && { late, occurred }),
      reason: reason.trim() || undefined,
      stock: {
        material: item.id,
        place,
        amount: value,
        previous,
        ...(kind === "relocate" && { destination }),
        ...((kind === "count" || correction) && {
          basis: level?.last,
          expected: level?.balance ?? "0",
        }),
        ...(correction && { case: review }),
      },
    };
    reject(false);
    wait(true);
    try {
      await save(movement);
      remember(undefined);
      pick("");
      enter("");
      explain("");
      done(true);
    } catch (error) {
      const status = error instanceof Error ? guardStatus(error) : 0;
      if ([400, 401, 403, 404, 409, 413, 422, 429].includes(status)) {
        remember(undefined);
        reject(true);
      } else remember(movement);
    } finally {
      wait(false);
    }
  }
  return (
    <Stack gap="sm">
      <Text fw={700}>
        {l("Gesamt", "Total")} · {total(item)} {unit}
      </Text>
      {view.places.map((p) => {
        const bin = item.current.levels?.find((s) => s.place === p.id);
        return (
          <Stack key={p.id} gap={2}>
            <Text>
              {p.name} · {bin?.balance ?? "0"} {unit}
            </Text>
            {bin?.counted != null && (
              <Text size="sm">
                {l("Gezählt", "Counted")} {bin.counted} ·{" "}
                {l("Soll bei Zählung", "Expected at count")} {bin.expected}
              </Text>
            )}
            {bin?.case && (
              <Alert color="orange">
                {l("Klärung offen", "Review pending")}{" "}
                {bin.stale &&
                  l(
                    "· Überschneidung oder veralteter Stand",
                    "· Overlap or stale snapshot",
                  )}{" "}
                · {bin.case}
              </Alert>
            )}
          </Stack>
        );
      })}
      {blocked && (
        <Alert color="orange">
          {l(
            "Saldo unbestätigt. Vor weiterer Buchung synchronisieren.",
            "Balance unconfirmed. Sync before recording another movement.",
          )}
        </Alert>
      )}
      {rejected && (
        <Alert color="red">
          {l(
            "Abgelehnt. Bestand, Angaben und Berechtigung prüfen.",
            "Rejected. Check stock, details and permission.",
          )}
        </Alert>
      )}
      {!saved && pending && !blocked && (
        <Text>
          {l(
            "Lokal gespeichert, Bestätigung ausstehend",
            "Saved locally, confirmation pending",
          )}
        </Text>
      )}
      {saved && !blocked && (
        <Alert color="green">
          {view.validForMillis == null
            ? l("Serverbestätigt", "Server confirmed")
            : l("Lokal gespeichert", "Saved locally")}
        </Alert>
      )}
      {view.policy && !blocked && choices.length > 0 && (
        <Stack gap="xs" inert={busy || !!retry}>
          <NativeSelect
            label={l("Bestandsort", "Stock location")}
            value={place}
            onChange={(e) => {
              select(e.currentTarget.value);
              pick("");
              done(false);
            }}
            data={view.places.map((p) => ({ value: p.id, label: p.name }))}
          />
          <Group gap="xs">
            {choices.map(([id, label]) => (
              <Button
                key={id}
                variant={kind === id ? "filled" : "light"}
                onClick={() => {
                  pick(id);
                  freeze(level?.last ?? null);
                  reject(false);
                  setLate(false);
                  setWhen("");
                  done(false);
                  enter("");
                  explain("");
                  to("");
                }}
              >
                {label}
              </Button>
            ))}
          </Group>
          {choices.some(([id]) => id === kind) && (
            <>
              {kind === "relocate" && (
                <NativeSelect
                  required
                  label={l("Zielort", "Destination")}
                  value={destination}
                  onChange={(e) => to(e.currentTarget.value)}
                  data={[
                    "",
                    ...view.places
                      .filter((p) => p.id !== place)
                      .map((p) => ({ value: p.id, label: p.name })),
                  ]}
                />
              )}
              {kind === "count" && (
                <Text>
                  {l(
                    "Die Zählung verändert den Saldo nicht.",
                    "Counting leaves the balance unchanged.",
                  )}
                </Text>
              )}
              {kind !== "settle" && (
                <TextInput
                  required
                  inputMode={kind === "adjust" ? "text" : "decimal"}
                  label={
                    (kind === "adjust"
                      ? l("Änderung mit Vorzeichen", "Signed adjustment")
                      : l("Menge", "Quantity")) +
                    " · " +
                    unit
                  }
                  value={amount}
                  onChange={(e) => enter(e.currentTarget.value)}
                  description={
                    item.details.disposableSeal
                      ? l("Ganze Stückzahl", "Whole units")
                      : l(
                          "Bis zu sechs Nachkommastellen",
                          "Up to six decimal places",
                        )
                  }
                />
              )}
              {changed && (
                <Alert color="orange">
                  {l(
                    "Bestand geändert. Aktion erneut auswählen.",
                    "Stock changed. Select the action again.",
                  )}
                </Alert>
              )}
              {!correction && (
                <Checkbox
                  label={l("Nacherfassung", "Late documentation")}
                  checked={late}
                  onChange={(e) => setLate(e.currentTarget.checked)}
                />
              )}
              {late && (
                <TextInput
                  required
                  label={l(
                    "Tatsächlicher Zeitpunkt mit UTC-Versatz",
                    "Actual time with UTC offset",
                  )}
                  placeholder="2026-12-16T08:30+01:00"
                  value={when}
                  onChange={(e) => setWhen(e.currentTarget.value)}
                />
              )}
              {(correction || late) && (
                <TextInput
                  required
                  label={l("Grund", "Reason")}
                  maxLength={250}
                  value={reason}
                  onChange={(e) => explain(e.currentTarget.value)}
                />
              )}
              <Button disabled={!valid} onClick={submit}>
                {l("Vorgang bestätigen", "Confirm movement")}
              </Button>
              <Button variant="subtle" onClick={() => pick("")}>
                {l("Abbrechen", "Cancel")}
              </Button>
            </>
          )}
        </Stack>
      )}
      {retry && (
        <Alert color="orange">
          {l(
            "Keine Bestätigung. Denselben Vorgang erneut senden oder Bestand prüfen.",
            "No confirmation. Retry the same movement or check stock.",
          )}
          <Group>
            <Button disabled={busy} onClick={submit}>
              {l("Erneut senden", "Retry")}
            </Button>
            <Button
              disabled={busy}
              variant="light"
              onClick={() => {
                remember(undefined);
                pick("");
              }}
            >
              {l("Schließen", "Close")}
            </Button>
          </Group>
        </Alert>
      )}
      {guardCan(view.permissions, 49) && history.length > 0 && (
        <details>
          <summary>{l("Letzte Bewegungen", "Recent movements")}</summary>
          {history.map((r) => (
            <StockLine key={r.id} record={r} view={view} />
          ))}
        </details>
      )}
    </Stack>
  );
}
