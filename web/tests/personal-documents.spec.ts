// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Request } from "@playwright/test";
import { resolve } from "node:path";
import { deflateSync } from "node:zlib";

const id = "418f4143-7d16-4443-883f-491d6bc85c00";
const base = "/api/identity/documents";
const pdf = {
  name: "proof.pdf",
  mimeType: "application/pdf",
  buffer: Buffer.from("%PDF-1.7\nSynthetic\0proof"),
};

test.use({
  launchOptions: {
    args: [
      "--use-fake-device-for-media-stream",
      "--use-fake-ui-for-media-stream",
    ],
  },
});

async function open(
  page: Page,
  language = "en",
  initial = "open",
  unavailable = 0,
) {
  const state = {
    item: {
      id,
      employer: "Current Ltd",
      purpose: "qualification",
      deleteAt: "2099-12-31T12:00:00Z",
      status: initial,
      pageCount: initial === "accepted" ? 2 : 0,
      confirmation: "session-one",
    },
    unavailable,
    detailError: 0,
    submitError: 0,
    rejected: false,
    beforePost: () => {},
    waitForUpload: Promise.resolve(),
    writes: [] as Request[],
    reads: [] as string[],
    csrf: 0,
    issued: 0,
  };
  await page.addInitScript(
    (lang) => localStorage.setItem("secpal-language", lang),
    language,
  );
  await page.route("https://personal.test/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/account/employment")
      return route.fulfill({
        path: resolve("dist/index.html"),
        headers: {
          "Content-Security-Policy":
            "default-src 'self'; img-src 'self' blob:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        },
      });
    if (/^\/(assets|brand)\/[\w.-]+$/.test(path))
      return route.fulfill({ path: resolve("dist", `.${path}`) });
    if (path === "/api/identity/tenants/employment")
      return route.fulfill({
        json: [
          {
            legalName: "Current Ltd",
            personnelReference: "EMP-123",
            startsOn: "2020-01-01",
            terms: [],
          },
        ],
      });
    if (path === "/api/identity/csrf") {
      state.beforePost();
      return route.fulfill({ json: { token: `fresh-${++state.csrf}` } });
    }
    if (!path.startsWith(base)) throw new Error(`Unexpected route: ${path}`);
    if (request.method() === "GET") state.reads.push(path);
    const fresh = () => ({
      ...state.item,
      confirmation: `${state.item.confirmation}-${++state.issued}`,
    });
    if (path === base)
      return state.unavailable
        ? route.fulfill({ status: state.unavailable })
        : route.fulfill({ json: state.rejected ? [] : [fresh()] });
    if (path === `${base}/${id}/use`) return route.fulfill({ status: 404 });
    if (path === `${base}/${id}`) {
      const proof = request.headers()["x-document-confirmation"];
      if (proof && !proof.startsWith(state.item.confirmation + "-"))
        return route.fulfill({ status: 409 });
      return state.detailError
        ? route.fulfill({ status: state.detailError })
        : route.fulfill({ json: fresh() });
    }
    if (path === `${base}/${id}/submit`) {
      state.writes.push(request);
      await state.waitForUpload;
      if (state.submitError) {
        state.rejected = state.submitError === 422;
        return route.fulfill({ status: state.submitError });
      }
      state.item.status = "queued";
      return route.fulfill({ json: state.item });
    }
    if (path === `${base}/${id}/resume`) {
      state.writes.push(request);
      state.item.status = state.item.status === "queued" ? "retry" : "accepted";
      state.item.pageCount = state.item.status === "accepted" ? 2 : 0;
      return route.fulfill({ json: state.item });
    }
    if (path.startsWith(`${base}/${id}/pages/`))
      return route.fulfill({
        json: {
          page: Number(path.at(-1)),
          pageCount: 2,
          width: 2,
          height: 1,
          bytes: deflateSync(Buffer.from([10, 20, 30, 40, 50, 60])).toString(
            "base64",
          ),
        },
      });
    throw new Error(`Unexpected document action: ${path}`);
  });
  await page.goto("https://personal.test/account/employment");
  await expect(page.getByText(/EMP-123/)).toBeVisible();
  return state;
}

const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });
async function choose(page: Page, file = pdf, name = "Choose file") {
  const picker = page.waitForEvent("filechooser");
  await button(page, name).click();
  const chooser = await picker;
  expect(chooser.isMultiple()).toBe(false);
  await chooser.setFiles(file);
}

test("personal employment binds one original to its request, resumes without resending and shows only processed pages", async ({
  page,
}) => {
  const state = await open(page);
  await expect(page.getByText(id, { exact: false })).toBeVisible();
  await expect(page.getByText(/Qualification evidence/)).toBeVisible();
  await choose(page);
  await expect(page.getByText(/proof\.pdf/)).toBeVisible();
  await expect(
    page.locator("iframe, object, embed, [src^='blob:'], canvas"),
  ).toHaveCount(0);
  await expect(button(page, "Submit document")).toBeDisabled();
  expect(state.reads).toContain(`${base}/${id}`);
  expect(state.writes).toHaveLength(0);
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect(page.getByText(/Received.*waiting/)).toBeVisible();
  const request = state.writes[0]!;
  expect(request.method()).toBe("POST");
  expect(request.headers()).toMatchObject({
    "x-document-confirmation": "session-one-1",
    "x-csrf-token": "fresh-1",
    "content-type": "application/octet-stream",
  });
  expect(request.postDataBuffer()).toEqual(pdf.buffer);
  expect(
    state.reads.filter((p) => p === `${base}/${id}`).length,
  ).toBeGreaterThanOrEqual(2);
  await expect(button(page, "Choose file")).toHaveCount(0);
  await expect(button(page, "Open preview")).toHaveCount(0);
  await button(page, "Resume processing").click();
  await expect(page.getByText(/technical issue/i)).toBeVisible();
  await button(page, "Resume processing").click();
  await expect(page.getByText(/not a qualification approval/i)).toBeVisible();
  expect(state.writes.map((r) => r.url().split("/").at(-1))).toEqual([
    "submit",
    "resume",
    "resume",
  ]);
  expect(state.writes[1]!.postDataBuffer()).toBeNull();
  expect(state.writes[2]!.headers()["x-csrf-token"]).toBe("fresh-3");
  await button(page, "Open preview").click();
  await button(page, "Next page").click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  const canvas = await page.locator("canvas").elementHandle();
  state.detailError = 401;
  await button(page, "Previous page").click();
  await expect(page.locator("dialog")).toHaveCount(0);
  expect(await canvas!.evaluate((el: HTMLCanvasElement) => el.width)).toBe(0);
  expect(state.reads.filter((p) => p.includes("/pages/"))).toEqual([
    `${base}/${id}/pages/1`,
    `${base}/${id}/pages/2`,
  ]);
  await expect(page.getByText(id, { exact: false })).toHaveCount(0);
  expect(
    await page.evaluate(() => JSON.stringify([localStorage, sessionStorage])),
  ).not.toMatch(/proof\.pdf|session-one/);
});

test("changed session on picker return or immediately before sending never transfers a file", async ({
  page,
}) => {
  const state = await open(page);
  await expect(button(page, "Choose file")).toBeVisible();
  state.detailError = 409;
  await choose(page);
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  state.detailError = 0;
  await button(page, "Refresh status").click();
  await choose(page);
  await page.getByRole("checkbox").check();
  state.beforePost = () => {
    state.item.employer = "Different Ltd";
  };
  await button(page, "Submit document").click();
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("a new session with the identical request fails preflight before any file POST", async ({
  page,
}) => {
  const state = await open(page);
  await choose(page);
  await page.getByRole("checkbox").check();
  state.beforePost = () => {
    state.item.confirmation = "session-two";
  };
  await button(page, "Submit document").click();
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("German camera preview, discard, validation, rejection and empty list", async ({
  page,
}) => {
  const state = await open(page, "de");
  await button(page, "Kamera öffnen").click();
  await expect(button(page, "Foto aufnehmen")).toBeEnabled();
  const track = await page
    .locator("video")
    .evaluateHandle(
      (el: HTMLVideoElement) =>
        (el.srcObject as MediaStream).getVideoTracks()[0]!,
    );
  await button(page, "Foto aufnehmen").click();
  await expect(page.getByRole("checkbox")).toBeVisible();
  expect(await track.evaluate((t) => t.readyState)).toBe("ended");
  const photo = page.getByRole("img", { name: "Neues Foto" });
  await expect
    .poll(() => photo.evaluate((image: HTMLImageElement) => image.naturalWidth))
    .toBeGreaterThan(0);
  await button(page, "Auswahl verwerfen").click();
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  await choose(page, { ...pdf, buffer: Buffer.alloc(0) }, "Datei auswählen");
  await expect(page.getByRole("alert")).toContainText(/32 MiB/);
  await button(page, "Status aktualisieren").click();
  await choose(page, pdf, "Datei auswählen");
  await page.getByRole("checkbox").check();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  const scan = await new AxeBuilder({ page })
    .include("section[aria-label]")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(scan.violations).toEqual([]);
  state.submitError = 422;
  await button(page, "Unterlage einreichen").click();
  await expect(page.getByRole("alert")).toContainText(/abgelehnt/);
  await expect(page.getByText(/Keine Anforderungen/)).toBeVisible();
  await expect(page.getByText(id, { exact: false })).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
});

for (const status of [404, 503])
  test(`unavailable endpoint ${status} does not offer a file`, async ({
    page,
  }) => {
    await open(page, "en", "open", status);
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(button(page, "Choose file")).toHaveCount(0);
  });

test("returning to the page and a later withdrawal clear a pending confirmation", async ({
  page,
}) => {
  await page.clock.install();
  const state = await open(page);
  await choose(page);
  await page.getByRole("checkbox").check();
  await page.evaluate(() =>
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    ),
  );
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  await page.evaluate(() =>
    window.dispatchEvent(
      new PageTransitionEvent("pageshow", { persisted: true }),
    ),
  );
  await choose(page);
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  state.unavailable = 403;
  await page.clock.fastForward(16000);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("an expired server proof is not replaced or automatically replayed", async ({
  page,
}) => {
  const state = await open(page);
  await choose(page);
  await page.getByRole("checkbox").check();
  state.submitError = 409;
  await button(page, "Submit document").click();
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0]!.headers()["x-document-confirmation"]).toBe(
    "session-one-1",
  );
});

test("interrupted submission checks status instead of retrying the original", async ({
  page,
}) => {
  const state = await open(page);
  let release!: () => void;
  state.waitForUpload = new Promise((resolve) => {
    release = resolve;
  });
  await choose(page);
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect.poll(() => state.writes.length).toBe(1);
  await button(page, "Cancel").click();
  await expect(page.getByRole("alert")).toContainText(/unknown/i);
  await expect(page.getByText(/proof\.pdf/)).toHaveCount(0);
  release();
  await expect.poll(() => state.item.status).toBe("queued");
  await button(page, "Refresh status").click();
  await expect(button(page, "Resume processing")).toBeVisible();
  expect(state.writes).toHaveLength(1);
});
