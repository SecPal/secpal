// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

export async function checkDutyAlerts(
  page: Page,
  mode: "appearance" | "system",
  ...titles: string[]
) {
  const labels = page.locator(".mantine-Alert-label:visible");
  const appearance = page.getByLabel("Appearance", { exact: true });
  for (const colorScheme of ["light", "dark"] as const) {
    if (mode === "system") await page.emulateMedia({ colorScheme });
    else await appearance.selectOption(colorScheme);
    await expect(page.locator("html")).toHaveAttribute(
      "data-mantine-color-scheme",
      colorScheme,
    );
    for (const title of titles)
      await expect(labels.filter({ hasText: title }).first()).toBeVisible();
    expect(
      await labels.evaluateAll((nodes) =>
        nodes
          .filter((n) => n.scrollWidth > n.clientWidth)
          .map((n) => n.textContent),
      ),
    ).toEqual([]);
    const scan = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
      .analyze();
    expect(scan.violations, colorScheme).toEqual([]);
  }
  if (mode === "system") await page.emulateMedia({ colorScheme: null });
  else await appearance.selectOption("auto");
}
