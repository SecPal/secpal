// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { build } from "vite";

// Exercise optional capabilities without granting them to an application route.
let html: string;
test.beforeAll(async () => {
  const bundle = await build({
    configFile: false,
    define: { "process.env.NODE_ENV": JSON.stringify("production") },
    logLevel: "error",
    build: {
      write: false,
      lib: { entry: "tests/document-viewer.fixture.tsx", formats: ["es"] },
    },
  });
  const result = Array.isArray(bundle) ? bundle[0] : bundle;
  if (!result || !("output" in result)) throw new Error("Missing fixture");
  const js = result.output.find((file) => file.type === "chunk");
  const css = result.output.find(
    (file) => file.type === "asset" && file.fileName.endsWith(".css"),
  );
  if (!js || !css || css.type !== "asset") throw new Error("Missing assets");
  html = `<meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>${css.source}</style><div id="root"></div><script type="module">${js.code.replaceAll("</script", "<\\/script")}</script>`;
});

async function open(page: Page, mode: string) {
  await page.route("https://viewer.test/", (route) =>
    route.fulfill({ contentType: "text/html", body: html }),
  );
  await page.goto(`https://viewer.test/#${mode}`);
  await expect(page.getByRole("img")).toBeVisible();
}

test("raster only: bounded overview, jump, erase and no implicit text", async ({
  page,
}) => {
  await open(page, "raster");
  await page.getByRole("button", { name: "Page overview" }).click();
  const tiles = page.locator("canvas");
  await expect(tiles).toHaveCount(4);
  await expect(page.getByRole("button", { name: "Page 2 of 5" })).toBeEnabled();
  const thumb = await tiles.nth(1).elementHandle();
  await page.getByRole("button", { name: "Next pages" }).click();
  await expect(tiles).toHaveCount(1);
  expect(await thumb!.evaluate((c: HTMLCanvasElement) => c.width)).toBe(0);
  await page.getByRole("button", { name: "Page 5 of 5" }).click();
  await page.getByRole("combobox").selectOption("2");
  await expect(page.getByText("Page 2 of 5", { exact: true })).toBeVisible();
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByText(/Tür|uncertain/)).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(
    await page.evaluate(() =>
      window.viewerFixture.buffers.every((b) => !b.some(Boolean)),
    ),
  ).toBe(true);
});

test("German: find visible words across pages, rotate the highlight and copy only a selection", async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem("secpal-language", "de"));
  await open(page, "all");
  await expect(page.getByText(/Keine Texterkennung/)).toBeVisible();
  const search = page.getByRole("searchbox");
  await search.fill("TÜR");
  await search.press("Enter");
  await expect(page.getByText(/Unsichere Texterkennung/)).toBeVisible();
  const pixel = (x: number, y: number) =>
    page
      .locator("canvas")
      .evaluate(
        (c: HTMLCanvasElement, [x, y]: [number, number]) =>
          c.getContext("2d")!.getImageData(x, y, 1, 1).data[2],
        [x, y] as [number, number],
      );
  expect(await pixel(15, 22)).toBeLessThan(255);
  expect(await pixel(65, 22)).toBe(255);
  await page.getByRole("button", { name: "Um 90° drehen" }).click();
  expect(await pixel(77, 15)).toBeLessThan(255);
  await page.getByRole("button", { name: "Text anzeigen" }).click();
  const text = page.getByRole("textbox", { name: "Erkannter Text" });
  await expect(text).toHaveValue("Tür <img>");
  await expect(page.locator("img,object,embed,iframe")).toHaveCount(0);
  await text.focus();
  await page.keyboard.press("Control+a");
  for (let i = 0; i < 6; i++) await page.keyboard.press("Shift+ArrowLeft");
  await page.getByRole("button", { name: "Auswahl kopieren" }).click();
  await expect
    .poll(() =>
      page.evaluate(() => window.viewerFixture.copies.map((v) => v.trim())),
    )
    .toEqual(["Tür"]);
  expect(
    await page
      .locator("dialog")
      .evaluate((d) => d.scrollWidth <= d.clientWidth),
  ).toBe(true);
  const scan = await new AxeBuilder({ page })
    .include("dialog")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(scan.violations).toEqual([]);
  await search.fill("nicht vorhanden");
  await search.press("Enter");
  await expect(page.getByText(/Kein Treffer/)).toBeVisible();
  expect(await pixel(15, 22)).toBe(255);
});

for (const mode of ["read", "select"])
  test(`${mode} does not grant copy`, async ({ page }) => {
    await open(page, mode);
    await page.getByRole("combobox").selectOption("2");
    await page.getByRole("button", { name: "Show text" }).click();
    await expect(
      page.getByRole("button", { name: "Copy selection" }),
    ).toHaveCount(0);
    if (mode === "read") {
      await expect(page.getByRole("searchbox")).toHaveCount(0);
      await expect(page.getByText("Tür <img>")).toHaveCSS(
        "user-select",
        "none",
      );
    } else {
      const text = page.getByRole("textbox", { name: "Recognized text" });
      await text.selectText();
      expect(
        await text.evaluate((area) =>
          area.dispatchEvent(
            new ClipboardEvent("copy", { bubbles: true, cancelable: true }),
          ),
        ),
      ).toBe(false);
    }
    expect(await page.evaluate(() => window.viewerFixture.copies)).toEqual([]);
  });

test("denied copy removes text, pixels, search and selection", async ({
  page,
}) => {
  await open(page, "all");
  await page.getByRole("combobox").selectOption("2");
  await page.getByRole("button", { name: "Show text" }).click();
  const area = page.getByRole("textbox", { name: "Recognized text" });
  await area.selectText();
  await page.evaluate(() => {
    window.viewerFixture.denied = true;
  });
  await page.getByRole("button", { name: "Copy selection" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.locator("textarea, canvas, input")).toHaveCount(0);
  expect(await page.evaluate(() => window.viewerFixture.copies)).toEqual([]);
});

test("leaving the page cancels pending clipboard verification and erases controls", async ({
  page,
}) => {
  await open(page, "all");
  const search = page.getByRole("searchbox");
  await search.fill("Tür");
  await search.press("Enter");
  await page.getByRole("button", { name: "Show text" }).click();
  const text = page.getByRole("textbox", { name: "Recognized text" });
  await text.selectText();
  const input = await text.elementHandle();
  await page.evaluate(() => {
    window.viewerFixture.holdCheck = true;
  });
  await page.keyboard.press("Control+c");
  await page.waitForFunction(() => !!window.viewerFixture.release);
  await page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent("pagehide"));
    window.viewerFixture.release!();
  });
  await expect(page.locator("dialog")).toHaveCount(0);
  expect(await input!.evaluate((el: HTMLTextAreaElement) => el.value)).toBe("");
  expect(await page.evaluate(() => window.viewerFixture.copies)).toEqual([]);
});

test("a timed-out overview fails closed and clears even late pixels", async ({
  page,
}) => {
  await page.clock.install();
  await open(page, "all");
  await page.evaluate(() => {
    window.viewerFixture.hold = 3;
  });
  await page.getByRole("button", { name: "Page overview" }).click();
  await page.waitForFunction(() => !!window.viewerFixture.release);
  await page.clock.fastForward(31000);
  await expect(page.getByRole("alert")).toBeVisible();
  await page.evaluate(() => window.viewerFixture.release!());
  await expect(page.locator("canvas")).toHaveCount(0);
  expect(
    await page.evaluate(() =>
      window.viewerFixture.buffers.every((b) => !b.some(Boolean)),
    ),
  ).toBe(true);
});

test("late search cannot repopulate a revoked viewer", async ({ page }) => {
  await open(page, "all");
  await page.evaluate(() => {
    window.viewerFixture.hold = 2;
  });
  const search = page.getByRole("searchbox");
  await search.fill("Tür");
  await search.press("Enter");
  await page.waitForFunction(() => !!window.viewerFixture.release);
  await page.evaluate(() => {
    window.viewerFixture.authority.abort();
    window.viewerFixture.release!();
  });
  await expect(page.locator("dialog")).toHaveCount(0);
  expect(
    await page.evaluate(() =>
      window.viewerFixture.buffers.every((b) => !b.some(Boolean)),
    ),
  ).toBe(true);
});
