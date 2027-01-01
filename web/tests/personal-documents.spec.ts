// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Request } from "@playwright/test";
import { resolve } from "node:path";
import { deflateSync } from "node:zlib";
import { captureBody } from "../src/personal-capture";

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
  twoEmployers = false,
) {
  const state = {
    item: {
      id,
      employer: "Current Ltd",
      purpose: "qualification",
      qualification: "First aid",
      deleteAt: "2099-12-31T12:00:00Z",
      retentionUntil: "2099-12-31T12:00:00Z",
      status: initial,
      pageCount: initial === "accepted" ? 2 : 0,
      reviewId: null as string | null,
      confirmation: "session-one",
    },
    unavailable,
    twoEmployers,
    employmentError: 0,
    detailError: 0,
    submitError: 0,
    rejected: false,
    unclear: false,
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
    if (path === "/api/identity/tenants/employment" && state.employmentError)
      return route.fulfill({ status: state.employmentError });
    if (path === "/api/identity/tenants/employment")
      return route.fulfill({
        json: [
          {
            legalName: "Current Ltd",
            personnelReference: "EMP-123",
            startsOn: "2020-01-01",
            terms: [],
          },
          ...(state.twoEmployers
            ? [
                {
                  legalName: "Other Ltd",
                  personnelReference: "EMP-456",
                  startsOn: "2020-01-01",
                  terms: [],
                },
              ]
            : []),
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
        : route.fulfill({
            json: state.rejected
              ? []
              : [
                  ...(state.twoEmployers
                    ? [
                        {
                          ...state.item,
                          id: second,
                          employer: "Other Ltd",
                          confirmation: "other",
                        },
                      ]
                    : []),
                  fresh(),
                ],
          });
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
      state.item.status = state.unclear
        ? "legibilityUnclear"
        : state.item.status === "queued"
          ? "retry"
          : "accepted";
      state.item.reviewId = state.unclear ? second : null;
      state.item.pageCount =
        state.item.status === "accepted" || state.unclear ? 2 : 0;
      return route.fulfill({ json: state.item });
    }
    const review = `${base}/${id}/review/${second}`;
    if (path === `${review}/readable` || path === `${review}/discard`) {
      state.writes.push(request);
      state.item.reviewId = null;
      state.item.status = path.endsWith("readable") ? "accepted" : "open";
      state.item.pageCount = state.item.status === "accepted" ? 2 : 0;
      return route.fulfill({ json: state.item });
    }
    if (
      path.startsWith(`${base}/${id}/pages/`) ||
      path.startsWith(`${review}/pages/`)
    )
      return route.fulfill({
        headers: {
          "X-Document-View": second,
          "X-Document-Review": "receipt-" + path.at(-1),
        },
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
  const list = page.waitForResponse("**/api/identity/documents");
  await page.goto("https://personal.test/account/employment");
  await list;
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

for (const [language, resume, message] of [
  [
    "en",
    "Resume processing",
    /legibility is unclear.*neither accepted nor rejected.*deadline/i,
  ],
  [
    "de",
    "Verarbeitung fortsetzen",
    /Lesbarkeit unklar.*weder angenommen noch abgelehnt.*Löschfrist/i,
  ],
] as const) {
  test(`${language}: unclear legibility stops processing until personal review`, async ({
    page,
  }) => {
    const state = await open(page, language, "retry");
    state.unclear = true;
    state.item.deleteAt = "2098-01-01T12:00:00Z";
    await page.reload();
    await expect(
      page.getByText(/(Unless accepted|Ohne Annahme).*2098/),
    ).toBeVisible();
    await expect(
      page.getByText(/(After acceptance|Nach Annahme).*2099/),
    ).toBeVisible();
    await button(page, resume).click();
    for (const reload of [false, true]) {
      if (reload) await page.reload();
      await expect(
        button(page, language === "en" ? "Check pages" : "Seiten prüfen"),
      ).toBeVisible();
      await expect(page.getByText(message)).toBeVisible();
      await expect(button(page, resume)).toHaveCount(0);
      await expect(
        page.getByRole("button", {
          name: /Choose file|Datei auswählen|Open preview|Vorschau öffnen/,
        }),
      ).toHaveCount(0);
      await expect(page.locator("canvas, iframe, object, embed")).toHaveCount(
        0,
      );
    }
    expect(state.writes.map((request) => request.url())).toEqual([
      `https://personal.test${base}/${id}/resume`,
    ]);
    expect(state.writes[0]!.postDataBuffer()).toBeNull();
    expect(state.writes[0]!.headers()["x-document-confirmation"]).toBe(
      "session-one-2",
    );
  });
}

for (const failure of ["overview", "missing", "draw"] as const) {
  test(`review: ${failure} cannot confirm the second page`, async ({
    page,
  }) => {
    const state = await open(page, "en", "retry");
    state.unclear = true;
    await button(page, "Resume processing").click();
    await button(page, "Check pages").click();
    const accept = button(page, "All pages are readable");
    await expect(accept).toBeDisabled();
    if (failure === "overview") {
      await button(page, "Page overview").click();
      await expect(page.locator("canvas")).toHaveCount(2);
      await expect(accept).toHaveCount(0);
      await button(page, "Back to page").click();
      await expect(accept).toBeDisabled();
    } else {
      if (failure === "missing")
        await page.route("**/review/*/pages/2", (route) =>
          route.fulfill({ status: 404 }),
        );
      else
        await page.evaluate(() => {
          CanvasRenderingContext2D.prototype.putImageData = () => {
            throw new Error("Synthetic display failure");
          };
        });
      await button(page, "Next page").click();
      await expect(page.getByRole("alert")).toBeVisible();
      await expect(accept).toHaveCount(0);
      await expect(page.locator("canvas")).toHaveCount(0);
    }
    expect(state.writes).toHaveLength(1);
  });
}

for (const outcome of ["readable", "discard", "switch", "expiry"] as const) {
  test(`review: ${outcome} after showing both pages`, async ({ page }) => {
    const state = await open(page, "en", "retry");
    state.unclear = true;
    if (outcome === "expiry") {
      await page.clock.install();
      state.item.deleteAt = new Date(Date.now() + 10000).toISOString();
      await page.reload();
    }
    await button(page, "Resume processing").click();
    await button(page, "Check pages").click();
    const accept = button(page, "All pages are readable");
    await expect(accept).toBeDisabled();
    if (outcome === "readable") {
      await page.keyboard.press("Escape");
      await button(page, "Check pages").click();
      await expect(accept).toBeDisabled();
    }
    await button(page, "Next page").click();
    await expect(accept).toBeEnabled();
    const canvas = await page.locator("canvas").elementHandle();
    expect(state.reads.filter((p) => p.includes("/use"))).toEqual([]);
    if (outcome === "expiry") await page.clock.fastForward(11000);
    else {
      if (outcome === "switch")
        state.beforePost = () => {
          state.item.confirmation = "switched";
        };
      await (
        outcome === "discard"
          ? button(page, "Delete this version and submit another")
          : accept
      ).click();
    }
    await expect(page.getByRole("dialog")).toHaveCount(0);
    expect(await canvas!.evaluate((el: HTMLCanvasElement) => el.width)).toBe(0);
    if (outcome === "switch" || outcome === "expiry") {
      await expect(page.getByRole("alert")).toBeVisible();
      expect(state.writes).toHaveLength(1);
    } else {
      await expect(
        button(page, outcome === "discard" ? "Choose file" : "Open preview"),
      ).toBeVisible();
      expect(state.writes).toHaveLength(2);
      const decision = state.writes[1]!;
      expect(decision.url()).toContain(`/review/${second}/${outcome}`);
      expect(decision.postData()).toBe(
        outcome === "discard"
          ? null
          : JSON.stringify(["receipt-1", "receipt-2"]),
      );
    }
  });
}

test("personal employment binds one original to its request, resumes without resending and shows only processed pages", async ({
  page,
}) => {
  const state = await open(page);
  await expect(page.getByText(id, { exact: false })).toBeVisible();
  await expect(page.getByText(/Qualification evidence/)).toBeVisible();
  await expect(page.getByText("First aid")).toBeVisible();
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

// Distinct video frames, real browser JPEG encoder. Observe the first output
// bytes independently of the preview and of the submit body.
async function syntheticCamera(page: Page, edge = 320, twoEmployers = false) {
  await page.addInitScript((width) => {
    let count = 0;
    navigator.mediaDevices.getUserMedia = async () => {
      const canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = width === 320 ? 200 : width;
      const ctx = canvas.getContext("2d")!;
      ctx.fillStyle = `hsl(${++count * 67} 80% 50%)`;
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      return canvas.captureStream(10);
    };
    const encode = HTMLCanvasElement.prototype.toBlob;
    const originals: Blob[] = [];
    Object.assign(window, { originals });
    HTMLCanvasElement.prototype.toBlob = function (callback, type, quality) {
      encode.call(
        this,
        (blob) => {
          if (blob && type === "image/jpeg") originals.push(blob);
          callback(blob);
        },
        type,
        quality,
      );
    };
  }, edge);
  return open(page, "en", "open", 0, twoEmployers);
}

function cameraTrack(page: Page) {
  return page
    .locator("video")
    .evaluateHandle(
      (video: HTMLVideoElement) =>
        (video.srcObject as MediaStream).getVideoTracks()[0]!,
    );
}

async function take(page: Page, action = "Open camera") {
  await button(page, action).press("Enter");
  await expect(button(page, "Take photo")).toBeEnabled();
  await button(page, "Take photo").press("Enter");
  await expect(page.getByRole("checkbox")).toBeVisible();
}

async function originals(page: Page) {
  const values = await page.evaluate(() =>
    Promise.all(
      (
        window as Window & typeof globalThis & { originals: Blob[] }
      ).originals.map(async (blob) =>
        Array.from(new Uint8Array(await blob.arrayBuffer())),
      ),
    ),
  );
  return values.map((bytes) => Buffer.from(bytes));
}

function checkPhotos(request: Request, pages: [Buffer, number][]) {
  expect(request.method()).toBe("POST");
  expect(request.url()).toBe(`https://personal.test${base}/${id}/submit`);
  expect(request.headers()).toMatchObject({
    "x-document-confirmation": "session-one-1",
    "x-csrf-token": "fresh-1",
    "content-type": "application/octet-stream",
  });
  const body = request.postDataBuffer()!;
  expect(body.toString("latin1", 0, 8)).toBe("SPCAP001");
  expect(body[8]).toBe(pages.length);
  let offset = 9;
  for (const [jpeg, turns] of pages) {
    expect(body[offset]).toBe(turns);
    expect(body.readUInt32BE(offset + 1)).toBe(jpeg.length);
    offset += 5;
    expect(body.subarray(offset, offset + jpeg.length)).toEqual(jpeg);
    offset += jpeg.length;
  }
  expect(body.length).toBe(offset);
}

test("camera pages: framing counts against the byte limit and never truncates at 100 pages", () => {
  const max = 32 * 1024 ** 2;
  const jpeg = new Blob([new Uint8Array(max)], { type: "image/jpeg" });
  const page = { jpeg, width: 320, height: 200, turns: 0 };
  const small = { ...page, jpeg: jpeg.slice(0, 100, jpeg.type) };
  expect(captureBody([page])).toBe(jpeg);
  expect(() => captureBody([{ ...page, turns: 1 }])).toThrow();
  const exact = { ...page, jpeg: jpeg.slice(0, max - 19 - 100, jpeg.type) };
  expect(captureBody([exact, small]).size).toBe(max);
  expect(() =>
    captureBody([exact, { ...small, jpeg: jpeg.slice(0, 101, jpeg.type) }]),
  ).toThrow();
  expect(captureBody(Array(100).fill(small)).size).toBe(10509);
  expect(() => captureBody(Array(101).fill(small))).toThrow();
  expect(() => captureBody([])).toThrow();
  expect(() => captureBody([{ ...small, turns: 4 }])).toThrow();
  // The worker scales the longer edge to 1600 before charging RGB bytes.
  const large = { ...small, width: 3200, height: 3200 };
  expect(captureBody(Array(17).fill(large)).size).toBe(1794);
  expect(() => captureBody(Array(18).fill(large))).toThrow();
});

test("camera pages: charge 200 MP before scaling, independently of RGB and bytes", () => {
  const jpeg = new Blob(["frame"], { type: "image/jpeg" });
  const page = { jpeg, width: 4000, height: 4000, turns: 1 };
  const full = [...Array(12).fill(page), { ...page, width: 2000 }];
  expect(captureBody(full).size).toBe(139);
  expect(() =>
    captureBody([...full, { ...page, width: 1, height: 1 }]),
  ).toThrow();
});

test("camera pages: a late second frame cannot restore the draft after leaving", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  await take(page);
  await page.evaluate(() => {
    const encode = HTMLCanvasElement.prototype.toBlob;
    HTMLCanvasElement.prototype.toBlob = function (callback, type, quality) {
      encode.call(
        this,
        (blob) => {
          window.addEventListener("release-frame", () => callback(blob), {
            once: true,
          });
          document.title = "encoded";
        },
        type,
        quality,
      );
    };
  });
  await button(page, "Add page").click();
  await button(page, "Take photo").click();
  await expect(page).toHaveTitle("encoded");
  await page.evaluate(() => {
    window.dispatchEvent(
      new PageTransitionEvent("pagehide", { persisted: true }),
    );
    window.dispatchEvent(
      new PageTransitionEvent("pageshow", { persisted: true }),
    );
  });
  await expect(button(page, "Open camera")).toBeVisible();
  const requests = state.reads.length;
  await page.evaluate(() => window.dispatchEvent(new Event("release-frame")));
  await expect(button(page, "Open camera")).toBeVisible();
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  expect(state.reads).toHaveLength(requests);
  expect(state.writes).toHaveLength(0);
});

test("camera pages: loaded video data does not enable capture before playback", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  // Hold autoplay so the gap between loadeddata and playing cannot depend on
  // how quickly Playwright reaches the shutter.
  await page.evaluate(() => {
    document.addEventListener(
      "loadstart",
      (event) => (event.target as HTMLVideoElement).pause(),
      { capture: true, once: true },
    );
  });
  await button(page, "Open camera").press("Enter");
  await page.waitForFunction(() => {
    const video = document.querySelector("video");
    return video && video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA;
  });
  const video = page.locator("video");
  const shutter = button(page, "Take photo");
  await expect(video).toHaveJSProperty("paused", true);
  await expect(shutter).toBeDisabled();
  await video.evaluate((element: HTMLVideoElement) => element.play());
  await expect(shutter).toBeEnabled();
  await shutter.press("Enter");
  await expect(page.getByRole("checkbox")).toBeVisible();
  expect(await originals(page)).toHaveLength(1);
  expect(state.writes).toHaveLength(0);
});

test("camera pages: keyboard review, reorder, retake, remove and submit unchanged JPEGs once", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  await take(page);
  const check = page.getByRole("checkbox");
  const send = button(page, "Submit document");
  await check.check();
  await take(page, "Add page");
  await expect(check).not.toBeChecked();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await expect(button(page, "Choose file")).toHaveCount(0);
  await expect(page.getByRole("img", { name: "New photo" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(button(page, "Previous page")).toBeFocused();
  await check.check();
  await button(page, "Move earlier").press("Enter");
  await expect(check).not.toBeChecked();
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await button(page, "Next page").press("Enter");
  await check.check();
  await take(page, "Retake page");
  await expect(check).not.toBeChecked();
  await take(page, "Add page");
  await check.check();
  await button(page, "Remove page").press("Enter");
  await expect(check).not.toBeChecked();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await button(page, "Previous page").press("Enter");
  await check.check();
  await button(page, "Rotate 90°").press("Enter");
  await expect(send).toBeDisabled();
  const preview = page.getByRole("img", { name: "New photo" });
  await expect(preview).toHaveCSS("transform", "matrix(0, 1, -1, 0, 0, 0)");
  // Page 2's synthetic frame is green; it is now the visible first page.
  const pixel = await preview.evaluate(async (image: HTMLImageElement) => {
    await image.decode();
    const ctx = document.createElement("canvas").getContext("2d")!;
    ctx.drawImage(image, 0, 0);
    return Array.from(ctx.getImageData(0, 0, 1, 1).data);
  });
  expect(pixel[0]).toBeLessThan(50);
  expect(pixel[1]).toBeGreaterThan(200);
  await expect(page.locator("video")).toHaveCount(0);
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
  const frames = await originals(page);
  expect(frames).toHaveLength(4);
  expect(frames[1]).not.toEqual(frames[2]);
  expect(state.writes).toHaveLength(0);
  await check.check();
  await send.press("Enter");
  await expect(page.getByText(/Received.*waiting/)).toBeVisible();
  expect(state.writes).toHaveLength(1);
  checkPhotos(state.writes[0]!, [
    [frames[1]!, 1],
    [frames[2]!, 0],
  ]);
  await expect(preview).toHaveCount(0);
});

for (const turns of [0, 3])
  test(`camera pages: one photo with ${turns} turns`, async ({ page }) => {
    const state = await syntheticCamera(page);
    await take(page);
    for (let n = 0; n < turns; n++) await button(page, "Rotate 90°").click();
    const [jpeg] = await originals(page);
    expect(jpeg!.readUInt16BE()).toBe(0xffd8);
    await page.getByRole("checkbox").check();
    await button(page, "Submit document").click();
    await expect(page.getByText(/Received.*waiting/)).toBeVisible();
    expect(state.writes).toHaveLength(1);
    if (turns) checkPhotos(state.writes[0]!, [[jpeg!, turns]]);
    else expect(state.writes[0]!.postDataBuffer()).toEqual(jpeg);
  });

test("camera pages: cancel a retake, discard, then import JPEG without preview or framing", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  await take(page);
  await take(page, "Add page");
  await page.getByRole("checkbox").check();
  await button(page, "Retake page").click();
  await expect(button(page, "Take photo")).toBeEnabled();
  const track = await cameraTrack(page);
  await button(page, "Cancel").click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  expect(await track.evaluate((t) => t.readyState)).toBe("ended");
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  await button(page, "Discard selection").click();
  const [buffer] = await originals(page);
  await choose(page, {
    name: "selected.jpeg",
    mimeType: "image/jpeg",
    buffer: buffer!,
  });
  await expect(page.getByText(/selected.jpeg/)).toBeVisible();
  await expect(page.locator("video, canvas, [src^='blob:']")).toHaveCount(0);
  await expect(button(page, "Add page")).toHaveCount(0);
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect(page.getByText(/Received.*waiting/)).toBeVisible();
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0]!.postDataBuffer()).toEqual(buffer);
});

async function paused(page: Page) {
  await expect(page.getByRole("alert")).toContainText(/photos are hidden/i);
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  await expect(button(page, "Submit document")).toHaveCount(0);
  await expect(page.getByText(`Request: ${id}`)).toHaveCount(0);
}

test("camera pages: rapid series crosses a 90/minute window and submits every original once", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  // Count the initial collection too. Advance the fixed window, not the proof.
  let start = Date.now();
  let requests = state.reads.length;
  await page.route(/\/api\/identity\/documents(\/.*)?$/, (route) => {
    if (Date.now() - start >= 60_000) {
      start = Date.now();
      requests = 0;
    }
    return ++requests > 90 ? route.fulfill({ status: 429 }) : route.fallback();
  });
  await take(page);
  for (let i = 2; i <= 22; i++) await take(page, "Add page");
  await button(page, "Add page").press("Enter");
  await paused(page);
  expect(requests).toBe(91);
  expect(state.writes).toHaveLength(0);
  await button(page, "Refresh status").click();
  await paused(page);
  start -= 60_000;
  await button(page, "Refresh status").click();
  await expect(page.getByText("Page 22 of 22")).toBeVisible();
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  await take(page, "Add page");
  const frames = await originals(page);
  expect(frames).toHaveLength(23);
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect(page.getByText(/Received.*waiting/)).toBeVisible();
  expect(state.writes).toHaveLength(1);
  checkPhotos(
    state.writes[0]!,
    frames.map((frame) => [frame, 0]),
  );
});

test("camera pages: keep the new frame on return, but never replay a throttled POST", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  await take(page);
  await button(page, "Add page").click();
  await expect(button(page, "Take photo")).toBeEnabled();
  state.unavailable = 429;
  await button(page, "Take photo").click();
  await paused(page);
  state.unavailable = 0;
  await button(page, "Refresh status").click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  state.submitError = 429;
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await paused(page);
  await button(page, "Refresh status").click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await expect(button(page, "Submit document")).toBeDisabled();
  expect(state.writes).toHaveLength(1);
  checkPhotos(
    state.writes[0]!,
    (await originals(page)).map((frame) => [frame, 0]),
  );
});

for (const loss of ["session", "withdrawal", "expiry", "leave"] as const)
  test(`camera pages: no recovery across ${loss} during throttling`, async ({
    page,
  }) => {
    await page.clock.install();
    const state = await syntheticCamera(page);
    await take(page);
    state.detailError = 429;
    await page.getByRole("checkbox").check();
    await button(page, "Submit document").click();
    await paused(page);
    state.detailError = 0;
    if (loss === "session") state.item.confirmation = "session-two";
    if (loss === "withdrawal") state.detailError = 403;
    if (loss === "expiry") await page.clock.fastForward(601_000);
    if (loss === "leave") {
      await page.evaluate(() => {
        window.dispatchEvent(
          new PageTransitionEvent("pagehide", { persisted: true }),
        );
        window.dispatchEvent(
          new PageTransitionEvent("pageshow", { persisted: true }),
        );
      });
    } else {
      await button(page, "Refresh status").click();
      if (loss !== "expiry") {
        await expect(page.getByRole("alert")).toContainText(
          /changed|no longer available/i,
        );
        state.detailError = 0;
        await button(page, "Refresh status").click();
      }
    }
    await expect(button(page, "Open camera")).toBeVisible();
    await expect(page.locator("[src^='blob:']")).toHaveCount(0);
    expect(state.writes).toHaveLength(0);
  });

test("camera pages: a throttled authority check hides the draft only until the original deletion deadline", async ({
  page,
}) => {
  await page.clock.install();
  const state = await syntheticCamera(page);
  state.item.deleteAt = new Date(
    (await page.evaluate(() => Date.now())) + 30_000,
  ).toISOString();
  await button(page, "Refresh status").click();
  await take(page);
  await page.getByRole("checkbox").check();
  state.unavailable = 429;
  await page.clock.fastForward(16000);
  await paused(page);
  await page.clock.fastForward(15000);
  await expect(page.getByRole("alert")).toContainText(
    /changed|no longer available/i,
  );
  await expect(button(page, "Discard selection")).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("camera pages: the employment poll shares the window and cannot unmount the paused draft", async ({
  page,
}) => {
  await page.clock.install();
  const state = await syntheticCamera(page);
  await take(page);
  state.unavailable = 429;
  await button(page, "Refresh status").click();
  await paused(page);
  state.employmentError = 429;
  await page.clock.fastForward(16000);
  await expect(page.getByText(/EMP-123/)).toHaveCount(0);
  await expect(page.getByText(/photos are hidden/i)).toBeVisible();
  state.employmentError = state.unavailable = 0;
  await page.clock.fastForward(16000);
  await expect(page.getByText(/EMP-123/)).toBeVisible();
  await expect(page.locator("[src^='blob:']")).toHaveCount(0);
  await button(page, "Refresh status").click();
  await expect(page.getByText("Page 1 of 1")).toBeVisible();
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  expect(state.writes).toHaveLength(0);
});

test("a throttled import cannot be restored as a camera draft", async ({
  page,
}) => {
  const state = await open(page);
  state.detailError = 429;
  await choose(page, {
    name: "import.jpeg",
    mimeType: "image/jpeg",
    buffer: Buffer.from([255, 216, 255, 217]),
  });
  await expect(page.getByRole("alert")).toContainText(/Cannot check requests/);
  state.detailError = 0;
  await button(page, "Refresh status").click();
  await expect(button(page, "Choose file")).toBeVisible();
  await expect(page.getByText(/import.jpeg/)).toHaveCount(0);
  await expect(page.locator("canvas, [src^='blob:']")).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("camera pages: losing the first employer leaves only the rechecked second selection", async ({
  page,
}) => {
  await page.clock.install();
  const state = await syntheticCamera(page, 320, true);
  await expect(button(page, "Open camera")).toHaveCount(2);
  await button(page, "Open camera").last().click();
  await button(page, "Take photo").click();
  await expect(page.getByText(`Request: ${id}`)).toBeVisible();
  await expect(page.getByRole("checkbox")).toBeVisible();
  state.twoEmployers = false;
  const before = state.reads.length;
  await page.clock.fastForward(16000);
  await expect.poll(() => state.reads.slice(before)).toContain(`${base}/${id}`);
  await take(page, "Add page");
  await expect(page.getByText("Employer:")).toContainText("Current Ltd");
  await expect(page.getByText(`Request: ${second}`)).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect(page.getByText(/Received.*waiting/)).toBeVisible();
  expect(state.writes).toHaveLength(1);
  checkPhotos(
    state.writes[0]!,
    (await originals(page)).map((frame) => [frame, 0]),
  );
});

test("camera pages: re-login during a retake stops the camera even for the same request", async ({
  page,
}) => {
  await page.clock.install();
  const state = await syntheticCamera(page);
  await take(page);
  await take(page, "Add page");
  await button(page, "Retake page").click();
  await expect(button(page, "Take photo")).toBeEnabled();
  const track = await cameraTrack(page);
  state.item.confirmation = "session-two";
  await page.clock.fastForward(16000);
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  expect(await track.evaluate((t) => t.readyState)).toBe("ended");
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("camera pages: revocation on return and re-login before POST clear the whole draft", async ({
  page,
}) => {
  const state = await syntheticCamera(page);
  await take(page);
  await button(page, "Add page").click();
  await expect(button(page, "Take photo")).toBeEnabled();
  state.detailError = 403;
  await button(page, "Take photo").click();
  await expect(page.getByRole("alert")).toContainText(/no longer available/);
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  state.detailError = 0;
  await button(page, "Refresh status").click();
  await take(page);
  await take(page, "Add page");
  state.beforePost = () => {
    state.item.confirmation = "session-two";
  };
  await page.getByRole("checkbox").check();
  await button(page, "Submit document").click();
  await expect(page.getByRole("alert")).toContainText(/changed/i);
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  await button(page, "Refresh status").click();
  await take(page);
  await expect(page.getByText("Page 1 of 1")).toBeVisible();
  await expect(page.getByRole("checkbox")).not.toBeChecked();
  expect(state.writes).toHaveLength(0);
});

test("camera pages: reject the page exceeding the rendered RGB budget without silently submitting fewer", async ({
  page,
}) => {
  test.setTimeout(60_000);
  const state = await syntheticCamera(page, 1600);
  await take(page);
  for (let n = 2; n <= 17; n++) await take(page, "Add page");
  await expect(page.getByText("Page 17 of 17")).toBeVisible();
  await page.getByRole("checkbox").check();
  await take(page, "Add page");
  await expect(page.getByRole("alert")).toContainText(/not added/);
  await expect(page.getByText("Page 17 of 17")).toBeVisible();
  await expect(button(page, "Submit document")).toBeDisabled();
  await button(page, "Remove page").click();
  await expect(page.getByText("Page 16 of 16")).toBeVisible();
  await button(page, "Discard selection").click();
  await expect(page.locator("video, [src^='blob:']")).toHaveCount(0);
  expect(state.writes).toHaveLength(0);
});

test("German camera preview, discard, validation, rejection and empty list", async ({
  page,
}) => {
  const state = await open(page, "de");
  await button(page, "Kamera öffnen").click();
  await expect(button(page, "Foto aufnehmen")).toBeEnabled();
  const track = await cameraTrack(page);
  await button(page, "Foto aufnehmen").click();
  await expect(page.getByRole("checkbox")).toBeVisible();
  expect(await track.evaluate((t) => t.readyState)).toBe("ended");
  const photo = page.getByRole("img", { name: "Neues Foto" });
  await expect
    .poll(() => photo.evaluate((image: HTMLImageElement) => image.naturalWidth))
    .toBeGreaterThan(0);
  await button(page, "Seite hinzufügen").press("Enter");
  await button(page, "Foto aufnehmen").click();
  await expect(page.getByText("Seite 2 von 2", { exact: false })).toBeVisible();
  await button(page, "Um 90° drehen").press("Enter");
  await button(page, "Nach vorne").press("Enter");
  await expect(page.getByText("Seite 1 von 2 · 90°")).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await button(page, "Seite entfernen").click();
  await expect(page.getByText("Seite 1 von 1 · 0°")).toBeVisible();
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

test("regular employment without document routes has no document panel or alarm", async ({
  page,
}) => {
  await page.clock.install();
  const state = await open(page, "en", "open", 404);
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByText("Requested documents")).toHaveCount(0);
  await expect(page.locator('input[type="file"]')).toHaveCount(0);
  await page.clock.fastForward(16000);
  await expect(page.getByText(/EMP-123/)).toBeVisible();
  expect(state.reads).toEqual([base]);
});

test("a later list 404 clears an enabled panel and reports withdrawn access", async ({
  page,
}) => {
  const state = await open(page, "en", "accepted");
  await button(page, "Open preview").click();
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  state.unavailable = 404;
  await page.keyboard.press("Escape");
  await button(page, "Refresh status").click();
  await expect(page.getByRole("alert")).toContainText(/no longer available/);
  await expect(button(page, "Open preview")).toHaveCount(0);
  await expect(page.getByText(id, { exact: false })).toHaveCount(0);
});

for (const status of [403, 503])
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

const second = "518f4143-7d16-4443-883f-491d6bc85c00";
const viewId = "618f4143-7d16-4443-883f-491d6bc85c00";
const otherView = "718f4143-7d16-4443-883f-491d6bc85c00";
const hit = { id: second, viewId: otherView, page: 2, first: 1, last: 1 };
const missing = { id, viewId, page: 1, retry: true };

async function released(page: Page, language = "en", pages = 2) {
  const state = await open(page, language, "accepted");
  state.item.pageCount = pages;
  const use = {
    requests: [] as string[],
    single: false,
    export: true,
    recognized: false,
    retry: false,
    revoke: "",
    change: false,
    binding: "A".repeat(64),
    wrongRaster: false,
    pdfStatus: 200,
    pdfText: "incomplete",
    afterPdf: () => {},
    afterSearch: () => {},
    hits: [hit],
    missing: [missing],
    posts: [] as string[],
    query: "Orchid",
    words: (_page: number) => ["Blue", "Orchid"],
  };
  const items = [
    state.item,
    {
      ...state.item,
      id: second,
      employer: "Second Ltd",
      confirmation: "session-other",
    },
  ];
  await page.route(/\/api\/identity\/documents(\/.*)?$/, async (route) => {
    const req = route.request();
    expect(new URL(req.url()).search).toBe("");
    const path = new URL(req.url()).pathname.slice(base.length);
    use.requests.push(path);
    // Count even the list and grant checks in one identity-management window.
    if (use.requests.length > 90) return route.fulfill({ status: 429 });
    if (!path) return route.fulfill({ json: items });
    if (req.method() === "POST") {
      use.posts.push(path);
      expect(req.headers()["x-csrf-token"]).toBe(`fresh-${use.posts.length}`);
    }
    if (path === "/search" || path === "/search/check") {
      const binding = use.single
        ? use.binding
        : [use.binding, "B".repeat(64)].join(".");
      expect(req.headers()["content-type"]).toBe("application/json");
      expect(req.postDataJSON()).toEqual({
        ...(path === "/search" ? { query: use.query } : {}),
        documents: (use.single ? [items[0]!] : items).map(
          ({ id, confirmation }, i) => ({
            id,
            confirmation,
            viewId: i ? otherView : viewId,
          }),
        ),
      });
      if (path === "/search/check") {
        if (use.revoke) return route.fulfill({ status: 404 });
        return route.fulfill({ json: { binding } });
      }
      expect(req.headers()["x-document-use"]).toBe(binding);
      use.afterSearch();
      return route.fulfill({ json: { hits: use.hits, missing: use.missing } });
    }
    const [, key, action, version, kind, number] = path.split("/");
    const item = items.find((row) => row.id === key)!;
    if (action === "pages")
      return route.fulfill({
        headers: {
          "X-Document-View":
            use.wrongRaster || key === second ? otherView : viewId,
        },
        json: {
          page: Number(version),
          pageCount: pages,
          width: 8,
          height: 4,
          bytes: deflateSync(Buffer.alloc(8 * 4 * 3, 40)).toString("base64"),
        },
      });
    expect(req.headers()["x-document-confirmation"]).toBe(item.confirmation);
    if (!action) return route.fulfill({ json: item });
    expect(action).toBe("use");
    if (key === use.revoke) return route.fulfill({ status: 404 });
    const versionId = key === id ? viewId : otherView;
    if (!version)
      return route.fulfill({
        json: {
          viewId: use.change ? otherView : versionId,
          export: use.export,
          binding: key === id ? use.binding : "B".repeat(64),
        },
      });
    expect(version).toBe(versionId);
    expect(req.headers()["x-document-use"]).toBe(
      key === id ? use.binding : "B".repeat(64),
    );
    expect(req.postDataBuffer()).toBeNull();
    if (kind === "pdf") {
      expect(req.method()).toBe("POST");
      use.afterPdf();
      return route.fulfill({
        status: use.pdfStatus,
        contentType: "application/pdf",
        headers: {
          "X-Document-Text": use.pdfText,
          "Content-Disposition": "attachment; filename=copy.pdf",
        },
        body: pdf.buffer,
      });
    }
    expect(kind).toBe("pages");
    if (req.method() === "POST") use.recognized = !use.retry;
    const available = use.recognized || Number(number) === pages;
    return route.fulfill({
      json: {
        status: available ? "uncertain" : "missing",
        retry: !available,
        words: available
          ? use.words(Number(number)).map((text, order) => ({
              text,
              order,
              left: order * 4,
              top: 0,
              width: 4,
              height: 4,
            }))
          : [],
      },
    });
  });
  await page
    .getByRole("button", { name: /Refresh status|Status aktualisieren/ })
    .click();
  await expect(
    page.getByText("Second Ltd", { exact: true }).first(),
  ).toBeVisible();
  return use;
}

test("explicit OCR and separate PDF permission, including an incomplete text layer", async ({
  page,
}) => {
  const use = await released(page);
  await button(page, "Open preview").first().click();
  await expect(page.getByText(/No text recognition/)).toBeVisible();
  expect(use.posts).toEqual([]);
  await button(page, "Run text recognition").click();
  await expect(page.getByText(/Uncertain text recognition/)).toBeVisible();
  await button(page, "Show text").click();
  await expect(
    page.getByRole("textbox", { name: "Recognized text" }),
  ).toHaveValue("Blue Orchid");
  const download = page.waitForEvent("download");
  await button(page, "Download PDF copy").click();
  expect((await download).suggestedFilename()).toBe("document.pdf");
  await expect(page.getByText(/PDF.*missing text/)).toBeVisible();
  expect(use.posts).toEqual([
    `/${id}/use/${viewId}/pages/1`,
    `/${id}/use/${viewId}/pdf`,
  ]);
  await page.keyboard.press("Escape");
  use.export = false;
  await button(page, "Open preview").first().click();
  await expect(button(page, "Show text")).toBeVisible();
  await expect(button(page, "Download PDF copy")).toHaveCount(0);
});

async function searchAll(page: Page) {
  const search = page.getByRole("searchbox", {
    name: "Search selected documents",
  });
  await search.fill("Orchid");
  for (const box of await page.getByRole("checkbox").all()) await box.check();
  await button(page, "Search selected documents").click();
}

test("search names every missing page and highlights the first hit on its authorized page", async ({
  page,
}) => {
  const use = await released(page);
  await searchAll(page);
  await expect(page.getByText(/Missing text.*1/)).toBeVisible();
  await expect(page.getByText(/unverified/i).first()).toBeVisible();
  expect(use.posts).toEqual(["/search", "/search/check"]);
  await page.getByRole("button", { name: /Match.*2/ }).click();
  await expect(page.getByText("Page 2 of 2")).toBeVisible();
  await expect(page.getByText(/Match highlighted/)).toBeVisible();
  await expect(page.getByRole("dialog")).toContainText("Second Ltd");
  expect(
    await page
      .locator("canvas")
      .evaluate(
        (c: HTMLCanvasElement) =>
          c.getContext("2d")!.getImageData(6, 2, 1, 1).data[0],
      ),
  ).toBeGreaterThan(40);
  expect(
    await page.evaluate(() => JSON.stringify([localStorage, sessionStorage])),
  ).not.toMatch(/Orchid|session-other/);
});

for (const found of [true, false])
  test(`viewer search in 30 pages stays within one request window: ${found ? "last page" : "no match"}`, async ({
    page,
  }) => {
    const use = await released(page, "en", 30);
    use.single = true;
    use.query = found ? "Orchid" : "Daisy";
    use.hits = found ? [{ ...hit, id, viewId, page: 30 }] : [];
    use.missing = [];
    use.recognized = true;
    use.words = (number) => ["Blue", number === 30 ? "Orchid" : "Rose"];
    await button(page, "Open preview").first().click();
    const search = page.getByRole("searchbox", { name: "Search document" });
    await search.fill(use.query);
    const before = use.requests.length;
    await search.press("Enter");
    await expect(
      page.getByText(
        found ? /Match highlighted/ : /No match in recognized text/,
      ),
    ).toBeVisible();
    const target = found ? 30 : 1;
    await expect(page.getByText(`Page ${target} of 30`)).toBeVisible();
    expect(use.posts).toEqual(["/search"]);
    expect(use.requests.slice(before)).toEqual([
      "/search",
      `/${id}`,
      `/${id}/pages/${target}`,
      `/${id}/use/${viewId}/pages/${target}`,
      `/${id}/use`,
    ]);
  });

test("viewer continues within a hit page, wraps, and rejects changed word ranges", async ({
  page,
}) => {
  const use = await released(page);
  use.single = true;
  use.recognized = true;
  use.words = () => ["Orchid", "Orchid"];
  use.hits = [1, 2].map((page) => ({ id, viewId, page, first: 0, last: 0 }));
  use.missing = [];
  await button(page, "Open preview").first().click();
  const search = page.getByRole("searchbox", { name: "Search document" });
  await search.fill(use.query);
  for (const [number, word] of [
    [1, 0],
    [1, 1],
    [2, 0],
    [2, 1],
    [1, 0],
  ] as const) {
    await search.press("Enter");
    await expect(page.getByText(/Match highlighted/)).toBeVisible();
    await expect(page.getByText(`Page ${number} of 2`)).toBeVisible();
    const marked = await page
      .locator("canvas")
      .evaluate((c: HTMLCanvasElement) =>
        [2, 6].map(
          (x) => c.getContext("2d")!.getImageData(x, 2, 1, 1).data[0]! > 40,
        ),
      );
    expect(marked).toEqual([word === 0, word === 1]);
  }
  use.words = () => ["Blue", "Orchid"];
  await search.press("Enter");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.locator("canvas, textarea")).toHaveCount(0);
});

test("viewer search drops the document on withdrawal after a no-hit response", async ({
  page,
}) => {
  const use = await released(page, "en", 30);
  use.single = true;
  use.recognized = true;
  use.missing = [];
  use.hits = [];
  use.query = "Daisy";
  use.afterSearch = () => {
    use.revoke = id;
  };
  await button(page, "Open preview").first().click();
  const search = page.getByRole("searchbox", { name: "Search document" });
  await search.fill(use.query);
  await search.press("Enter");
  await expect(page.getByRole("alert")).toContainText(/no longer available/);
  await expect(page.locator("dialog, canvas, textarea")).toHaveCount(0);
  await expect(page.getByText(/No match|Match highlighted/)).toHaveCount(0);
});

test("no partial search results after one document loses access", async ({
  page,
}) => {
  const use = await released(page);
  use.afterSearch = () => {
    use.revoke = id;
  };
  await searchAll(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/Missing text|Match.*2/)).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toHaveCount(0);
});

test("a visual-only document cannot enter the search or silently narrow the selection", async ({
  page,
}) => {
  const use = await released(page);
  use.revoke = second;
  await page.getByRole("checkbox").first().check();
  await page.getByRole("checkbox").last().click();
  await expect(page.getByRole("alert")).toContainText(/selection cleared/i);
  await expect(page.getByRole("checkbox").first()).not.toBeChecked();
  await expect(button(page, "Search selected documents")).toBeDisabled();
  await button(page, "Open preview").last().click();
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await expect(page.getByRole("dialog").getByRole("searchbox")).toHaveCount(0);
  await expect(button(page, "Download PDF copy")).toHaveCount(0);
  expect(use.posts).toEqual([]);
});

test("opening a visual-only preview discards previously authorized search results", async ({
  page,
}) => {
  const use = await released(page);
  await searchAll(page);
  await expect(page.getByRole("button", { name: /Match.*2/ })).toBeVisible();
  use.revoke = second;
  await button(page, "Open preview").last().click();
  await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByText(/Missing text|Match.*2/)).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toHaveValue("");
});

test("wrong rendition in one search result invalidates the entire response", async ({
  page,
}) => {
  const use = await released(page);
  use.hits = [{ ...hit, viewId }];
  await searchAll(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/Missing text|Match.*2/)).toHaveCount(0);
});

test("never combine text with a different raster version", async ({ page }) => {
  const use = await released(page);
  use.wrongRaster = true;
  await button(page, "Open preview").first().click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.locator("canvas, textarea")).toHaveCount(0);
});

test("German: OCR resume is explicit, never loops, and checks stay accessible", async ({
  page,
}) => {
  const use = await released(page, "de");
  use.retry = true;
  await page
    .getByRole("button", { name: /Vorschau/ })
    .first()
    .click();
  const ocr = button(page, "Texterkennung starten");
  await ocr.click();
  await expect.poll(() => use.posts.length).toBe(1);
  await expect(ocr).toBeEnabled();
  await expect(button(page, "PDF-Kopie herunterladen")).toBeEnabled();
  const scan = await new AxeBuilder({ page })
    .include("dialog")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(scan.violations).toEqual([]);
  expect(use.posts).toHaveLength(1);
});

test("a visible search is discarded on withdrawal, even for a document without hits", async ({
  page,
}) => {
  await page.clock.install();
  const use = await released(page);
  await searchAll(page);
  await expect(page.getByRole("button", { name: /Match.*2/ })).toBeVisible();
  const scan = await new AxeBuilder({ page })
    .include("section[aria-label]")
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(scan.violations).toEqual([]);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  use.revoke = id;
  await page.clock.fastForward(16000);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/Missing text|Match.*2/)).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toHaveCount(0);
});

for (const action of ["PDF", "clipboard", "search"] as const) {
  test(`new use binding alone blocks late ${action} until deliberate reselection`, async ({
    page,
  }) => {
    const use = await released(page);
    use.recognized = true;
    const replace = () => {
      use.binding = "C".repeat(64);
    };
    const downloads: string[] = [];
    page.on("download", (file) => downloads.push(file.suggestedFilename()));
    const copies: string[] = [];
    await page.exposeFunction("recordCopy", (text: string) =>
      copies.push(text),
    );
    await page.evaluate(() =>
      Object.defineProperty(navigator, "clipboard", {
        value: {
          writeText: (window as Window & { recordCopy?: unknown }).recordCopy,
        },
      }),
    );
    async function perform() {
      if (action === "search") return searchAll(page);
      await button(page, "Open preview").first().click();
      if (action === "PDF") return button(page, "Download PDF copy").click();
      await button(page, "Show text").click();
      await page
        .getByRole("textbox", { name: "Recognized text" })
        .evaluate((field: HTMLTextAreaElement) => field.select());
      replace();
      await button(page, "Copy selection").click();
    }
    use.afterPdf = use.afterSearch = replace;
    await perform();
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.locator("dialog, textarea")).toHaveCount(0);
    await expect(page.getByText(/Missing text|Match.*2/)).toHaveCount(0);
    expect(downloads).toEqual([]);
    expect(copies).toEqual([]);

    await button(page, "Refresh status").click();
    await perform();
    if (action === "search")
      await expect(
        page.getByRole("button", { name: /Match.*2/ }),
      ).toBeVisible();
    else if (action === "PDF")
      await expect.poll(() => downloads).toEqual(["document.pdf"]);
    else await expect.poll(() => copies).toEqual(["Blue Orchid"]);
  });
}

test("an absent use binding cannot open a released view", async ({ page }) => {
  const use = await released(page);
  use.binding = "";
  await button(page, "Open preview").first().click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(use.requests.some((path) => path.includes("/pages/"))).toBe(false);
});

test("a rendition change during copy erases the view and never writes to the clipboard", async ({
  page,
}) => {
  const use = await released(page);
  use.recognized = true;
  await page.evaluate(() =>
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: () => (document.title = "copied") },
    }),
  );
  await button(page, "Open preview").first().click();
  await button(page, "Show text").click();
  const field = await page
    .getByRole("textbox", { name: "Recognized text" })
    .elementHandle();
  await field!.evaluate((input: HTMLTextAreaElement) => input.select());
  use.change = true;
  await button(page, "Copy selection").click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.locator("canvas, textarea")).toHaveCount(0);
  expect(
    await field!.evaluate((input: HTMLTextAreaElement) => input.value),
  ).toBe("");
  expect(await page.title()).not.toBe("copied");
});

test("PDF output limits never mean rejection of the submission; no release after revocation", async ({
  page,
}) => {
  const use = await released(page);
  const files: string[] = [];
  page.on("download", (d) => files.push(d.suggestedFilename()));
  await button(page, "Open preview").first().click();
  use.pdfStatus = 422;
  await button(page, "Download PDF copy").click();
  await expect(page.getByText(/PDF output limit/)).toBeVisible();
  use.pdfStatus = 200;
  use.afterPdf = () => {
    use.export = false;
  };
  await button(page, "Download PDF copy").click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(files).toEqual([]);
});
