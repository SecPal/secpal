// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Group,
  NativeSelect,
  Stack,
  TextInput,
} from "@mantine/core";
import { useState } from "react";
import type { EquipmentItem } from "./api.schema";
import { options, useLanguage, type View } from "./equipment";
import { identity } from "./equipment-keysets";
import { EquipmentScan, type EquipmentNfc } from "./equipment-scan";
import { sealClosed, sealUncertain } from "./equipment-seals";

export type Fields = Record<string, string>;
export type Draft = {
  id: string;
  item: string;
  label?: string;
  version: string;
  fields: Fields;
};

export function supportsBatch(view: View) {
  // Grants predating explicit seal checks support only single movements.
  return view.validForMillis == null || view.policy?.checks != null;
}

export function matches(item: EquipmentItem, filter: string) {
  return [
    item.details.name,
    item.details.inventory,
    item.details.serial,
    item.details.mark,
    item.seal?.number,
    item.id,
  ].some((t) => t?.toLowerCase().includes(filter.toLowerCase()));
}

export function validSet(
  item: EquipmentItem,
  keys: Map<string, EquipmentItem>,
) {
  return (
    item.details.kind !== "keyset" ||
    !!item.members?.every((id) => {
      const key = keys.get(id);
      return key?.details.kind === "key" && key.containedIn === item.id;
    })
  );
}

export function canIssue(item: EquipmentItem) {
  const c = item.current;
  return (
    c.status === "stored" &&
    c.usable &&
    !c.loan &&
    !c.incomplete &&
    !c.absent?.length &&
    (!item.seal || (sealClosed(item.seal) && !item.seal.case)) &&
    !sealUncertain(item)
  );
}

export function cannotCheck(item: EquipmentItem, view: View) {
  return (
    sealUncertain(item) &&
    view.policy?.checks?.some((k) => k === "integrity" || k === "number")
  );
}

// Pin every line, including the rules of individually registered keys, to
// what the operator saw. Never rebase an open draft onto a newer loan.
export function versionOf(
  item: EquipmentItem,
  view: View,
  keys: Map<string, EquipmentItem>,
  label?: string,
) {
  const binding = label
    ? view.labels?.find((x) => x.id === label && x.item === item.id)
    : undefined;
  return JSON.stringify([
    binding && [
      binding.id,
      binding.kind,
      binding.digest,
      binding.starts,
      binding.ends,
    ],
    view.revision,
    item.revision,
    item.current.last,
    item.current.loan,
    item.current.case,
    item.seal?.last,
    item.seal?.id,
    item.sealUncertain,
    view.blocked?.includes(item.id),
    item.members?.map((id) => [id, keys.get(id)?.revision]),
  ]);
}

export function draft(
  item: EquipmentItem,
  view: View,
  keys: Map<string, EquipmentItem>,
  label?: string,
): Draft {
  return {
    id: crypto.randomUUID(),
    item: item.id,
    label,
    version: versionOf(item, view, keys, label),
    fields: {},
  };
}

export function selectable(
  item: EquipmentItem,
  kind: string,
  view: View,
  keys: Map<string, EquipmentItem>,
) {
  return (
    !item.containedIn &&
    !["contained", "missing"].includes(item.current.status ?? "") &&
    item.details.kind !== "place" &&
    validSet(item, keys) &&
    (kind === "issue"
      ? canIssue(item)
      : !!item.current.loan && !cannotCheck(item, view))
  );
}

export function AddItem({
  view,
  kind,
  nfc,
  reload,
  keys,
  lines,
  add,
  done,
}: {
  view: View;
  kind: string;
  nfc?: EquipmentNfc;
  reload: () => Promise<View | undefined>;
  keys: Map<string, EquipmentItem>;
  lines: Draft[];
  add: (line: Draft) => void;
  done: () => void;
}) {
  const l = useLanguage();
  const [filter, search] = useState("");
  const [selected, select] = useState("");
  const [error, fail] = useState("");
  const [manual, reset] = useState(0);
  const taken = new Set(
    lines.flatMap((line) => [
      line.item,
      ...(keys.get(line.item)?.members ?? []),
    ]),
  );
  function duplicate(item: EquipmentItem) {
    return taken.has(item.id) || item.members?.some((id) => taken.has(id));
  }
  function choose(id: string, label?: string) {
    const item = keys.get(id);
    if (!item || !selectable(item, kind, view, keys)) {
      fail(
        item?.containedIn
          ? l(
              "Nur den vollständigen Satz auswählen.",
              "Select the set as a unit.",
            )
          : kind === "issue"
            ? l(
                "Ausgabe gesperrt. Bestand, Satz und Plombe prüfen.",
                "Issue blocked. Check stock, set and seal.",
              )
            : l(
                "Keine offene Ausgabe oder Zuordnung unklar. Bestand prüfen.",
                "No open loan or unclear assignment. Check stock.",
              ),
      );
    } else if (duplicate(item)) {
      fail(
        identity(item) + l(" ist bereits ausgewählt.", " is already selected."),
      );
    } else {
      fail("");
      add(draft(item, view, keys, label));
      search("");
      select("");
    }
  }
  const choices = view.items
    .filter(
      (i) =>
        selectable(i, kind, view, keys) && !duplicate(i) && matches(i, filter),
    )
    .map((i) => ({
      id: i.id,
      name: [
        i.details.name,
        i.details.inventory,
        i.details.mark,
        i.details.serial,
      ]
        .filter(Boolean)
        .join(" · "),
    }));
  return (
    <Stack gap="xs">
      <TextInput
        label={l("Name oder Kennzeichen", "Name or identifier")}
        value={filter}
        onChange={(e) => {
          search(e.currentTarget.value);
          select("");
          reset((n) => n + 1);
          fail("");
        }}
      />
      <NativeSelect
        label={l("Gegenstand oder Satz hinzufügen", "Add item or set")}
        value={selected}
        data={options(choices)}
        disabled={!choices.length}
        description={
          !choices.length
            ? l(
                "Keine weiteren passenden Positionen. Auswahl und Filter prüfen.",
                "No other matching items. Check your selection and filter.",
              )
            : undefined
        }
        onChange={(e) => {
          select(e.currentTarget.value);
          reset((n) => n + 1);
          fail("");
        }}
      />
      <Group>
        <Button disabled={!selected} onClick={() => choose(selected)}>
          {l("Hinzufügen", "Add")}
        </Button>
        <Button variant="default" disabled={!lines.length} onClick={done}>
          {l("Auswahl abschließen", "Finish selection")}
        </Button>
      </Group>
      {view.labelScope && (
        <EquipmentScan
          key={manual}
          view={view}
          nfc={nfc}
          reload={reload}
          picking
          select={(label) => {
            fail("");
            select("");
            if (label) choose(label.item, label.id);
          }}
        />
      )}
      {error && <Alert color="orange">{error}</Alert>}
    </Stack>
  );
}
