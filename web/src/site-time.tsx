// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { useTranslation } from "react-i18next";

export function SiteTime({ iso, zone }: { iso: string; zone: string }) {
  const { i18n } = useTranslation();
  const instant = new Date(iso);
  const offset = new Intl.DateTimeFormat("en", {
    timeZone: zone,
    timeZoneName: "longOffset",
  })
    .formatToParts(instant)
    .find((p) => p.type === "timeZoneName")!
    .value.slice(3);
  return (
    <time dateTime={iso}>
      {instant.toLocaleString(i18n.language, { timeZone: zone })}{" "}
      <span style={{ whiteSpace: "nowrap" }}>UTC{offset || "+00:00"}</span> ·{" "}
      {zone}
    </time>
  );
}
