// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  Alert,
  Button,
  Checkbox,
  NativeSelect,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useState } from "react";
import type {
  EquipmentLabel,
  EquipmentItem,
  EquipmentChange,
} from "./api.schema";
import { guardCan, type GuardRequest } from "./guard-client";
import { instant, useLanguage, type View } from "./equipment";

type Lifetime = {
  label: EquipmentLabel;
  registeredBy?: string;
  retiredBy?: string;
  replacement?: string;
};
export const formats = [
  { value: "qr", label: "QR" },
  { value: "barcode", label: "Code 128" },
  { value: "ean8", label: "EAN-8" },
  { value: "ean13", label: "EAN-13" },
  { value: "nfc", label: "NFC · UID" },
];

export function LabelAdmin({
  item,
  view,
  request,
  refresh,
}: {
  item: EquipmentItem;
  view: View;
  request: GuardRequest;
  refresh: () => Promise<void>;
}) {
  const l = useLanguage();
  const [busy, setBusy] = useState(false);
  const [failed, fail] = useState(false);
  const [history, show] = useState<Lifetime[]>();
  const [retire, choose] = useState("");
  const [remove, detach] = useState(false);
  const [kind, format] = useState("qr");
  const [value, edit] = useState("");
  const [confirmed, confirm] = useState(false);
  const manage =
    item.details.kind !== "place" && guardCan(view.permissions, 45);
  const current =
    view.labels?.filter((x) => x.item === item.id && x.id !== item.seal?.id) ??
    [];
  const describe = (x: EquipmentLabel) =>
    [
      formats.find((f) => f.value === x.kind)?.label,
      instant(x.starts, view.zone),
      x.id.slice(-8),
    ].join(" · ");
  const valid =
    (!retire || current.some((x) => x.id === retire)) &&
    (remove ? !!retire : !!value.trim());
  async function send(change: EquipmentChange) {
    setBusy(true);
    fail(false);
    try {
      const data = await request<Lifetime[]>("equipment-admin", change);
      if (change.action === "labels") show(data);
      else {
        show(undefined);
        edit("");
        choose("");
        detach(false);
        confirm(false);
        await refresh();
      }
    } catch {
      fail(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <details
      onToggle={(e) => {
        if (!e.currentTarget.open) {
          edit("");
          show(undefined);
          confirm(false);
        }
      }}
    >
      <summary>
        {manage
          ? l("Kennzeichen verwalten und prüfen", "Manage and review labels")
          : l("Kennzeichen prüfen", "Review labels")}
      </summary>
      <Stack gap="sm" pt="sm">
        <Text size="sm">{item.id}</Text>
        {current.map((x) => (
          <Text key={x.id} size="sm">
            {describe(x)}
          </Text>
        ))}
        {manage && view.policy && (
          <>
            <NativeSelect
              label={l("Zuordnung", "Assignment")}
              value={retire}
              disabled={busy}
              data={[
                { value: "", label: l("Kennzeichen hinzufügen", "Add label") },
                ...current.map((x) => ({
                  value: x.id,
                  label:
                    l("Ersetzen / ablösen", "Replace / retire") +
                    " · " +
                    describe(x),
                })),
              ]}
              onChange={(e) => {
                choose(e.currentTarget.value);
                detach(false);
                confirm(false);
                edit("");
              }}
            />
            {retire && (
              <Checkbox
                label={l("Ohne Ersatz ablösen", "Retire without replacement")}
                checked={remove}
                disabled={busy}
                onChange={(e) => {
                  detach(e.currentTarget.checked);
                  confirm(false);
                  edit("");
                }}
              />
            )}
            {!remove && (
              <>
                <NativeSelect
                  label={l("Neuer Typ", "New format")}
                  value={kind}
                  data={formats}
                  disabled={busy}
                  onChange={(e) => {
                    format(e.currentTarget.value);
                    edit("");
                    confirm(false);
                  }}
                />
                <TextInput
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  disabled={busy}
                  maxLength={256}
                  label={l("Exakter Kennzeichenwert", "Exact label value")}
                  value={value}
                  description={
                    kind === "nfc"
                      ? l(
                          "Statische UID in Android-Reihenfolge, Großhex ohne Trennzeichen.",
                          "Static UID in Android order, uppercase hex without separators.",
                        )
                      : l(
                          "Auch führende Nullen und Leerzeichen zählen.",
                          "Leading zeroes and spaces matter.",
                        )
                  }
                  onChange={(e) => {
                    edit(e.currentTarget.value);
                    confirm(false);
                  }}
                />
                <Text size="sm">
                  {l(
                    "Nur neutrale Kennzeichen ohne Personen- oder Zutrittsdaten verwenden.",
                    "Use neutral labels without personal data or access credentials.",
                  )}
                </Text>
              </>
            )}
            <Checkbox
              disabled={busy}
              checked={confirmed}
              onChange={(e) => confirm(e.currentTarget.checked)}
              label={l(
                "Gegenstand und Kennzeichen geprüft",
                "Item and label checked",
              )}
            />
            <Button
              loading={busy}
              disabled={!valid || !confirmed}
              onClick={() =>
                void send({
                  action: "label",
                  id: item.id,
                  retire: retire || null,
                  label: remove ? null : { kind, value },
                })
              }
            >
              {remove
                ? l("Ablösen", "Retire")
                : retire
                  ? l("Ersetzen", "Replace")
                  : l("Zuordnen", "Assign")}
            </Button>
          </>
        )}
        {guardCan(view.permissions, 49) && (
          <Button
            loading={busy}
            variant="light"
            onClick={() => void send({ action: "labels", id: item.id })}
          >
            {l("Kennzeichenverlauf", "Label history")}
          </Button>
        )}
        {history?.map((x) => (
          <Text size="sm" key={x.label.id} style={{ overflowWrap: "anywhere" }}>
            {describe(x.label)} · {x.registeredBy} ·{" "}
            {x.label.ends
              ? instant(x.label.ends, view.zone)
              : l("aktiv", "active")}{" "}
            {x.retiredBy} {x.replacement && " → " + x.replacement.slice(-8)}
          </Text>
        ))}
        {failed && (
          <Alert role="alert">
            {l(
              "Änderung oder Abruf nicht möglich. Kennzeichen, Sperrfrist und Freigabe prüfen.",
              "Change or lookup unavailable. Check label, reuse interval and approval.",
            )}
          </Alert>
        )}
      </Stack>
    </details>
  );
}
