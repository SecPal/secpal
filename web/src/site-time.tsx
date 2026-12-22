// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { useTranslation } from "react-i18next";

export function siteTimeParts(iso: string, zone: string, language: string) {
  const instant = new Date(iso);
  const offset = new Intl.DateTimeFormat("en", {
    timeZone: zone,
    timeZoneName: "longOffset",
  })
    .formatToParts(instant)
    .find((p) => p.type === "timeZoneName")!
    .value.slice(3);
  return {
    local: instant.toLocaleString(language, { timeZone: zone }),
    offset: "UTC" + (offset || "+00:00"),
  };
}

export function SiteTime({ iso, zone }: { iso: string; zone: string }) {
  const { i18n } = useTranslation();
  const { local, offset } = siteTimeParts(iso, zone, i18n.language);
  return (
    <time dateTime={iso}>
      {local} <span style={{ whiteSpace: "nowrap" }}>{offset}</span> · {zone}
    </time>
  );
}
