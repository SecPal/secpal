// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { Alert, Text } from "@mantine/core";
import { useTranslation } from "react-i18next";
import type { DutyBrief, DutyUnit } from "./api.schema";

const slot = (u: DutyUnit) => u.item + "/" + (u.place ?? "");

// Compare with the last deliberate review. Never redisplay the prior
// text, an expired notice or a unit outside the current projection.
export function DutyChanges({
  previous,
  current,
}: {
  previous: DutyBrief | null;
  current: DutyBrief;
}) {
  const { t } = useTranslation();
  const affected = new Set<string>();
  if (previous) {
    if (
      previous.company !== current.company ||
      previous.site !== current.site ||
      previous.book !== current.book ||
      previous.zone !== current.zone
    )
      affected.add(t("dutyBook"));
    if (
      (previous.notices ?? []).map((n) => n.id).join() !==
      (current.notices ?? []).map((n) => n.id).join()
    )
      affected.add(t("dutyActive"));
    for (const standalone of [true, false]) {
      const selection = (brief: DutyBrief) =>
        brief.sources.filter((s) => !!s.standalone === standalone);
      if (
        JSON.stringify(selection(previous)) !==
        JSON.stringify(selection(current))
      )
        affected.add(t(standalone ? "dutyStandalone" : "dutyMatters"));
    }
    if (
      previous.plan?.version !== current.plan?.version ||
      JSON.stringify(previous.journalReady) !==
        JSON.stringify(current.journalReady)
    ) {
      const was = new Map(previous.plan?.points.map((p) => [p.id, p]));
      const names =
        current.plan?.points
          .filter(
            (p) =>
              JSON.stringify(was.get(p.id)) !== JSON.stringify(p) ||
              !!previous.journalReady?.includes(p.id) !==
                !!current.journalReady?.includes(p.id),
          )
          .map((p) => p.label) ?? [];
      affected.add([t("checkList"), ...names].join(" · "));
    }
    if (JSON.stringify(previous.stock) !== JSON.stringify(current.stock)) {
      const was = new Map(previous.stock?.units.map((u) => [slot(u), u]));
      const names =
        current.stock?.units
          .filter((u) => JSON.stringify(was.get(slot(u))) !== JSON.stringify(u))
          .map((u) => u.name) ?? [];
      affected.add([t("dutyStockChanges"), ...new Set(names)].join(" · "));
    }
  }
  return (
    <Alert role="alert">
      <Text>{t("dutyChanged")}</Text>
      {Array.from(affected, (label) => (
        <Text fw={600} key={label}>
          {label}
        </Text>
      ))}
    </Alert>
  );
}
