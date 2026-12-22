// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Button, Checkbox, Stack, Text } from "@mantine/core";
import { useState } from "react";
import type { EquipmentChange, EquipmentItem } from "./api.schema";
import { instant, useLanguage, type View } from "./equipment";
import { guardCan, guardStatus, type GuardRequest } from "./guard-client";
import styles from "./tenants.module.css";

export function itemName(view: View, id: string) {
  const item = view.items.find((i) => i.id === id);
  return item ? identity(item) : id;
}

export function identity(item: EquipmentItem) {
  const { name, inventory, mark, serial } = item.details;
  return [name, inventory, mark, serial, item.id.slice(-6)]
    .filter(Boolean)
    .join(" · ");
}

export function Contents({
  view,
  members,
  absent,
  inspection,
}: {
  view: View;
  members: string[];
  absent?: string[] | null;
  inspection?: string | null;
}) {
  const l = useLanguage();
  const missing = new Set(absent);
  const items = new Map(view.items.map((i) => [i.id, i]));
  const name = (id: string) => {
    const key = items.get(id);
    return key ? identity(key) : id;
  };
  const listed = members.filter((id) => !missing.has(id));
  const keys = listed.map((id) => (
    <Text key={id} size="sm">
      {name(id)}
    </Text>
  ));
  return (
    <Stack gap={4}>
      <Text fw={600}>
        {l("Schlüsselsatz", "Key set")} ·{" "}
        {members.length
          ? members.length +
            " " +
            l("einzeln erfasst", "individually registered")
          : l("Ohne Einzelregistrierung", "No individually registered keys")}
      </Text>
      {inspection && (
        <Text>
          {inspection === "complete"
            ? l("Vollständigkeit geprüft", "Verified complete")
            : inspection === "incomplete"
              ? l("Unvollständig", "Incomplete")
              : l("Vollständigkeit ungeprüft", "Completeness unchecked")}
        </Text>
      )}
      {absent?.map((id) => (
        <Text key={id} size="sm">
          <strong>{l("Fehlt", "Missing")} · </strong>
          {name(id)}
        </Text>
      ))}
      {keys.length > 6 ? (
        <details className={styles.disclosure}>
          <summary>
            {l("Erfasste Schlüssel anzeigen", "View registered keys")}
          </summary>
          {keys}
        </details>
      ) : (
        keys
      )}
    </Stack>
  );
}

type Composition = {
  id: string;
  item: string;
  starts: number | string;
  ends?: number | string | null;
  members: string[];
  placeId: string;
  operatorId?: string | null;
};

function available(item: EquipmentItem) {
  const c = item.current;
  return (
    c.status === "stored" &&
    c.usable &&
    c.place &&
    !c.loan &&
    !c.case &&
    !c.incomplete
  );
}

export function CompositionAdmin({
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
  const members = item.members ?? [];
  const placeId = item.current.place;
  const [selected, select] = useState(members);
  const [confirmed, confirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, fail] = useState<"capacity" | "other">();
  const [history, show] = useState<Composition[]>();
  const candidates = view.items.filter(
    (i) =>
      i.details.kind === "key" &&
      (i.containedIn === item.id ||
        (!i.containedIn && available(i) && i.current.place === placeId)),
  );
  const availableIds = new Set(candidates.map((i) => i.id));
  const selectedIds = new Set(selected);
  const valid = selected.every((id) => availableIds.has(id));
  const changed =
    selected.length !== members.length ||
    members.some((id) => !selectedIds.has(id));

  async function send(input: EquipmentChange) {
    setBusy(true);
    fail(undefined);
    try {
      const result = await request<Composition[]>("equipment-admin", input);
      if (input.action === "compositions") show(result);
      else {
        confirm(false);
        show(undefined);
        await refresh();
      }
    } catch (error) {
      fail(
        input.action === "compose" &&
          error instanceof Error &&
          guardStatus(error) === 422
          ? "capacity"
          : "other",
      );
      confirm(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <details
      className={styles.disclosure}
      onToggle={(e) => {
        if (!e.currentTarget.open) {
          select(members);
          confirm(false);
          show(undefined);
        }
      }}
    >
      <summary>
        {item.members && guardCan(view.permissions, 45)
          ? l(
              "Zusammensetzung verwalten und prüfen",
              "Manage and review composition",
            )
          : l("Zuordnung zu Schlüsselsätzen", "Key set membership")}
      </summary>
      <Stack gap="sm">
        {item.members && guardCan(view.permissions, 45) && view.policy && (
          <>
            <Text size="sm">
              {l(
                "Satz und Schlüssel müssen am selben Ort verwahrt, nutzbar und ohne offene Klärung sein. Nur einzeln erfasste Schlüssel auswählen.",
                "The set and keys must be usable, stored together and free of pending reviews. Select only individually registered keys.",
              )}
            </Text>
            {available(item) && placeId && (
              <>
                <Text fw={600}>
                  {view.places.find((p) => p.id === placeId)?.name}
                </Text>
                {candidates.length === 0 && (
                  <Text>
                    {l("Keine Schlüssel verfügbar.", "No keys available.")}
                  </Text>
                )}
                {candidates.map((i) => (
                  <Checkbox
                    key={i.id}
                    disabled={busy}
                    checked={selectedIds.has(i.id)}
                    onChange={(e) => {
                      fail(undefined);
                      select(
                        e.currentTarget.checked
                          ? [...selected, i.id]
                          : selected.filter((id) => id !== i.id),
                      );
                      confirm(false);
                    }}
                    label={identity(i)}
                  />
                ))}
                {changed && (
                  <>
                    {selected.length === 0 ? (
                      <Alert color="orange">
                        {l(
                          "Alle Schlüssel werden wieder einzeln geführt. Der Satz wird gesperrt, bis sein Bestand vor Ort erneut festgestellt wurde.",
                          "All keys return to individual stock. The set is blocked until its physical contents have been verified again.",
                        )}
                      </Alert>
                    ) : (
                      <Text size="sm">
                        {l(
                          "Ausgewählte Schlüssel sind nur im Satz buchbar. Abgewählte Schlüssel werden wieder einzeln geführt.",
                          "Selected keys can only move with the set. Deselected keys return to individual stock.",
                        )}
                      </Text>
                    )}
                    {!valid && (
                      <Alert color="orange">
                        {l(
                          "Bestand geändert. Zuordnung schließen und erneut öffnen.",
                          "Stock changed. Close and reopen the composition.",
                        )}
                      </Alert>
                    )}
                    <Checkbox
                      disabled={busy || !valid}
                      checked={confirmed}
                      onChange={(e) => confirm(e.currentTarget.checked)}
                      label={l(
                        "Satz, Zuordnung und Verwahrungsort vor Ort geprüft",
                        "Set, membership and storage physically checked",
                      )}
                    />
                    <Button
                      disabled={!confirmed || !valid}
                      loading={busy}
                      onClick={() =>
                        void send({
                          action: "compose",
                          id: item.id,
                          revision: item.revision,
                          placeId,
                          members: [...selected].sort(),
                          confirmed,
                        })
                      }
                    >
                      {selected.length === 0
                        ? l("Alle Schlüssel trennen", "Detach all keys")
                        : l("Zuordnung speichern", "Save composition")}
                    </Button>
                  </>
                )}
              </>
            )}
          </>
        )}
        {guardCan(view.permissions, 49) && (
          <Button
            variant="light"
            loading={busy}
            onClick={() => void send({ action: "compositions", id: item.id })}
          >
            {l("Verlauf der Zuordnung", "Composition history")}
          </Button>
        )}
        {history?.length === 0 && (
          <Text>{l("Keine Änderungen.", "No changes.")}</Text>
        )}
        {history?.map((row) => (
          <Stack key={row.id} gap={4}>
            <Text>
              {itemName(view, row.item)} ·{" "}
              {view.places.find((p) => p.id === row.placeId)?.name}
            </Text>
            <Text size="sm">
              {instant(row.starts, view.zone)} –{" "}
              {row.ends != null
                ? instant(row.ends, view.zone)
                : l("aktiv", "active")}
            </Text>
            {row.members.length === 0 ? (
              <Text>{l("Alle Schlüssel getrennt", "All keys detached")}</Text>
            ) : (
              <Contents view={view} members={row.members} />
            )}
            {row.operatorId && (
              <Text size="sm">
                {l("Bearbeitet durch", "Operator")} · {row.operatorId}
              </Text>
            )}
          </Stack>
        ))}
        {failed && (
          <Alert role="alert" color="red">
            {failed === "capacity"
              ? l(
                  "Satzumfang zu groß für eine Offline-Buchung mit Empfangsnachweis. Zuordnung prüfen.",
                  "Set too large for an offline movement with a receipt. Check the composition.",
                )
              : l(
                  "Zuordnung nicht bestätigt. Bestand, Rechte und Hardwarebestätigung prüfen.",
                  "Composition unconfirmed. Check stock, permissions and hardware proof.",
                )}
          </Alert>
        )}
      </Stack>
    </details>
  );
}
