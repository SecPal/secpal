// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("reads the installation and supports accessible, persistent preferences", async ({
  page,
}) => {
  await page.emulateMedia({ colorScheme: "dark" });
  const api = page.waitForResponse(
    (response) => new URL(response.url()).pathname === "/api/installation",
  );
  await page.goto("/");
  expect((await api).ok()).toBe(true);
  await expect(
    page.getByRole("heading", { name: "Setup required" }),
  ).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute(
    "data-mantine-color-scheme",
    "dark",
  );
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(page.viewportSize()!.width);
  const logo = page.getByRole("link", { name: "SecPal" }).locator("img");
  const expectLogo = async (scheme: "light" | "dark") => {
    await expect(logo).toHaveAttribute("src", `/brand/logo-${scheme}.svg`);
    await expect
      .poll(() =>
        logo.evaluate((image) =>
          image instanceof HTMLImageElement ? image.naturalWidth : 0,
        ),
      )
      .toBeGreaterThan(0);
  };
  await expectLogo("dark");
  for (const asset of [
    "/brand/logo-source.svg",
    "/brand/favicon-light.ico",
    "/brand/favicon-dark.ico",
    "/brand/apple-touch-icon.png",
    "/licenses/AGPL-3.0-or-later.txt",
  ]) {
    expect((await page.request.get(asset)).status(), asset).toBe(200);
  }
  await expect(page.locator('link[rel="apple-touch-icon"]')).toHaveAttribute(
    "href",
    "/brand/apple-touch-icon.png",
  );
  const scan = () =>
    new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
      .analyze();
  expect((await scan()).violations).toEqual([]);

  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "SecPal" })).toBeFocused();
  expect(
    await page
      .getByRole("link", { name: "SecPal" })
      .evaluate((link) => getComputedStyle(link).outlineStyle),
  ).not.toBe("none");
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Language")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveAttribute("lang", "de");
  await expect(
    page.getByRole("heading", { name: "Einrichtung erforderlich" }),
  ).toBeVisible();
  await page.getByLabel("Darstellung").selectOption("light");
  await expect(page.locator("html")).toHaveAttribute(
    "data-mantine-color-scheme",
    "light",
  );
  await expectLogo("light");
  expect((await scan()).violations).toEqual([]);

  await page.reload();
  await expect(page.getByLabel("Sprache")).toHaveValue("de");
  await expect(page.getByLabel("Darstellung")).toHaveValue("light");
  await page.getByLabel("Darstellung").selectOption("dark");
  await expect(page.locator("html")).toHaveAttribute(
    "data-mantine-color-scheme",
    "dark",
  );
  await expectLogo("dark");
  await page.getByLabel("Darstellung").selectOption("auto");
  await page.emulateMedia({ colorScheme: "light" });
  await expect(page.locator("html")).toHaveAttribute(
    "data-mantine-color-scheme",
    "light",
  );
  await expectLogo("light");
});

test("shows an unavailable status and retries on request", async ({ page }) => {
  const pattern = "**/api/installation";
  await page.route(pattern, (route) => route.fulfill({ status: 503 }));
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Status unavailable" }),
  ).toBeVisible();
  await page.unroute(pattern);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(
    page.getByRole("heading", { name: "Setup required" }),
  ).toBeVisible();
});

test("administrator recovery offers an accessible bilingual form", async ({
  page,
}) => {
  await page.goto("/recovery");
  await expect(
    page.getByRole("heading", { name: "Administrator recovery" }),
  ).toBeVisible();
  const code = page.getByLabel("One-time recovery code");
  await code.focus();
  await page.keyboard.type("invalid");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("alert")).toContainText(
    "expired or already used",
  );
  await page.getByLabel("Language").selectOption("de");
  await page.getByLabel("Darstellung").selectOption("dark");
  await expect(
    page.getByRole("button", { name: "Wiederherstellung beginnen" }),
  ).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute(
    "data-mantine-color-scheme",
    "dark",
  );
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(page.viewportSize()!.width);
  expect(
    (
      await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
        .analyze()
    ).violations,
  ).toEqual([]);
});
