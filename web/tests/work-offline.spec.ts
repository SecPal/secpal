// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Movement } from "../src/api.schema";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { prepareZXingModule, writeBarcode } from "zxing-wasm/writer";
import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { checkDutyAlerts } from "./duty-accessibility";
import { webViewConnection } from "./work-connection";

async function importedPhoto(page: Page) {
  const bytes = await page.evaluate(
    () =>
      document.createElement("canvas").toDataURL("image/jpeg").split(",")[1]!,
  );
  return { type: "image/jpeg", bytes };
}

test("offline guard submits a required original and isolates a late import at handover", async ({
  context,
  page,
}) => {
  let session: string | undefined;
  let signIns = 0;
  const original = await importedPhoto(page);
  let releaseImport = () => {};
  const lateImport = new Promise<typeof original>((resolve) => {
    releaseImport = () => resolve(original);
  });
  let imports = 0;
  let disconnected = true;
  let polls = 0;
  let submitted:
    | { title: string; attachments?: { source: string; bytes: string }[] }
    | undefined;
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId?: string; record?: typeof submitted },
    ) => {
      if (method === "localStatus") {
        polls++;
        return {
          id: "qualified",
          noDefaultNetwork: disconnected,
          offline: session ? { sessionId: session } : { ready: true },
        };
      }
      if (method === "prepareOffline") return {};
      if (method === "signInOffline") {
        session = `offline-${++signIns}`;
        return { sessionId: session };
      }
      if (method === "addListener") return {};
      if (!session || input.sessionId !== session)
        throw new Error("Old session");
      if (method === "signOutOffline") session = undefined;
      if (method === "importOfflineGuardOriginal") {
        if (++imports === 1)
          return {
            type: "application/pdf",
            bytes: Buffer.from("%PDF-1.4").toString("base64"),
          };
        return imports === 2 ? original : lateImport;
      }
      if (method === "recordOfflineGuardEntry") submitted = input.record;
      if (method === "offlineLogbook")
        return {
          siteName: "Synthetic approved site",
          timeZone: "Europe/Berlin",
          attachmentFormats: ["image/jpeg"],
          books: [{ id: "general", name: "General" }],
          templates: [
            {
              version: "information",
              form: {
                label: { original: "Information" },
                attachmentsRequired: true,
              },
            },
          ],
          pending:
            submitted && signIns === 1
              ? [
                  { requestId: "pending", state: "pending" },
                  { requestId: "stopped", state: "pdf-check" },
                  { requestId: "cancelled", state: "pdf-aborted" },
                ]
              : [],
          entries: submitted
            ? [
                {
                  id: "pending",
                  occurredAt: "2026-12-09T12:15:00Z",
                  content: { title: submitted.title },
                  pending: true,
                },
              ]
            : [],
        };
      return {};
    },
  );
  await page.clock.install();
  await openWorkPage(page);
  await context.setOffline(true);
  const signIn = page.getByRole("button", { name: "Sign in offline" });
  const event = page.getByRole("textbox", { name: "Event", exact: true });
  await signIn.click();
  await expect(page.getByText("Synthetic approved site")).toBeVisible();
  await event.fill("Submitted ordinary entry");
  for (const lost of [false, true]) {
    const before = polls;
    disconnected = lost;
    await page.clock.fastForward(5200);
    await expect.poll(() => polls).toBeGreaterThan(before);
    await expect(event).toBeFocused();
    await expect(event).toHaveValue("Submitted ordinary entry");
    await expect(signIn).toHaveCount(0);
  }
  const save = page.getByRole("button", { name: "Save on this device" });
  const choose = page.getByRole("button", { name: "Choose files" });
  const draftOriginal = page.getByText("Imported photo original");
  await expect(save).toBeDisabled();
  await choose.click();
  await expect(
    page.getByText(/could not be read in an allowed format/),
  ).toBeVisible();
  await expect(save).toBeDisabled();
  await choose.click();
  await expect(draftOriginal).toBeVisible();
  await save.click();
  await expect(
    page.getByText("Saved on this device. Waiting for server confirmation."),
  ).toBeVisible();
  await expect(
    page.getByText(
      /PDF transfer permanently cancelled.*already recorded.*No content will be sent/,
    ),
  ).toBeVisible();
  await expect(page.getByText(/PDF submission cancelled/)).toBeVisible();
  await event.fill("Private unsubmitted draft");
  await expect(
    page.getByText("Saved on this device. Waiting for server confirmation."),
  ).toHaveCount(0);
  await choose.click();
  await expect.poll(() => imports).toBe(3);
  await page.getByRole("button", { name: "Sign out" }).click();
  await signIn.click();
  await expect(event).toHaveValue("");
  releaseImport();
  await expect(
    page.getByText(/PDF transfer permanently cancelled/),
  ).toHaveCount(0);
  await expect(page.getByText(/PDF submission cancelled/)).toHaveCount(0);
  await expect(page.getByText("Submitted ordinary entry")).toBeVisible();
  await expect(draftOriginal).toHaveCount(0);
  await expect(save).toBeDisabled();
  await expect(
    page.getByText("Your entries awaiting confirmation"),
  ).toHaveCount(0);
  expect(submitted).toEqual(
    expect.objectContaining({
      title: "Submitted ordinary entry",
      attachments: [{ source: "imported", bytes: original.bytes }],
    }),
  );
});

test("offline PNG requires an explicit grant and is never displayed as a draft image", async ({
  page,
}) => {
  const png = {
    type: "image/png",
    bytes:
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  };
  let sessionId: string | undefined;
  let allowPng = false;
  let unsupported = true;
  let saved: unknown;
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: unknown }) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          noDefaultNetwork: true,
          offline: sessionId ? { sessionId } : { ready: true },
        };
      if (method === "signInOffline") {
        sessionId = allowPng ? "with-png" : "jpeg-only";
        return { sessionId };
      }
      if (method === "signOutOffline") sessionId = undefined;
      if (method === "importOfflineGuardOriginal")
        return allowPng && unsupported
          ? { error: { code: "offline_png_profile" } }
          : png;
      if (method === "recordOfflineGuardEntry") saved = input.record;
      if (method === "offlineLogbook")
        return {
          siteName: "Approved site",
          timeZone: "Europe/Berlin",
          attachmentFormats: allowPng
            ? ["image/jpeg", "image/png"]
            : ["image/jpeg"],
          books: [{ id: "general", name: "General" }],
          templates: [
            {
              version: "information",
              form: {
                label: { original: "Information" },
                attachmentsRequired: true,
              },
            },
          ],
          entries: [],
          pending: [],
        };
      return {};
    },
  );
  await openWorkPage(page);
  const button = (name: string) => page.getByRole("button", { name });
  await button("Sign in offline").click();
  await button("Choose files").click();
  await expect(
    page.getByText(/could not be read in an allowed format/),
  ).toBeVisible();
  await expect(button("Save on this device")).toBeDisabled();
  await expect(page.getByText(/static PNG/)).toHaveCount(0);
  await button("Sign out").click();
  allowPng = true;
  await button("Sign in offline").click();
  await expect(page.getByText(/static PNG/)).toBeVisible();
  await page.getByRole("textbox", { name: "Event", exact: true }).fill("PNG");
  await button("Choose files").click();
  await expect(page.getByRole("alert")).toContainText("ICC profile");
  await expect(button("Save on this device")).toBeDisabled();
  unsupported = false;
  await button("Choose files").click();
  await expect(page.getByText(/ICC profile/)).toHaveCount(0);
  await expect(page.getByText("Imported PNG original")).toBeVisible();
  await expect(
    page.locator("img[src^='blob:'], canvas, embed, object"),
  ).toHaveCount(0);
  await button("Remove attachment 1").click();
  await expect(button("Save on this device")).toBeDisabled();
  await button("Choose files").click();
  await button("Save on this device").click();
  await expect
    .poll(() => saved)
    .toMatchObject({
      attachments: [{ source: "imported", bytes: png.bytes }],
    });
});

test("WORK shows unavailable offline authority when Android reports no default network", async ({
  page,
}) => {
  await page.exposeFunction("offlineFixture", (method: string) => {
    if (method === "localStatus")
      return {
        id: "qualified",
        noDefaultNetwork: true,
        offline: { ready: false },
      };
    return {};
  });
  const connection = await webViewConnection(page);
  await connection(false);
  await openWorkPage(page);
  expect(await page.evaluate(() => navigator.onLine)).toBe(true);
  await expect(
    page.getByText(
      "Offline work is unavailable. Connect to refresh this device’s approval.",
    ),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Sign in offline" }),
  ).toHaveCount(0);
});

async function openWorkPage(page: Page) {
  await page.addInitScript(() => {
    const bridge = {
      PluginHeaders: [
        {
          name: "WorkEndpoint",
          methods: [
            ...[
              "localStatus",
              "prepareOffline",
              "signIn",
              "signInOffline",
              "offlineLogbook",
              "importOfflineGuardOriginal",
              "recordOfflineGuardEntry",
              "readEquipmentTag",
              "cancelEquipmentTag",
              "signOutOffline",
              "removeListener",
            ].map((name) => ({ name, rtype: "promise" })),
            { name: "addListener", rtype: "callback" },
          ],
        },
      ],
      nativeCallback() {
        return "work-offline-listener";
      },
      async nativePromise(_plugin: string, method: string, input: unknown) {
        const fixture = (
          window as unknown as {
            offlineFixture: (
              method: string,
              input: unknown,
            ) => Promise<unknown>;
          }
        ).offlineFixture;
        const result = await fixture(method, input);
        // Capacitor turns the Android error payload into an Error in the
        // WebView. A rejection across Playwright's binding loses custom fields.
        if (
          (method === "signInOffline" ||
            method === "signIn" ||
            method === "importOfflineGuardOriginal") &&
          result &&
          typeof result === "object" &&
          "error" in result
        )
          throw Object.assign(new Error(), result.error);
        return result;
      },
    };
    Object.assign(window, { androidBridge: {}, Capacitor: bridge });
  });
  await page.route("https://work-offline.test/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({
      path: resolve("dist-work", path === "/" ? "index.html" : `.${path}`),
    });
  });
  await page.goto("https://work-offline.test/");
}

for (const language of ["en", "de"]) {
  test(`only the sender sees confidential PDF status without a usable form (${language})`, async ({
    page,
  }) => {
    const de = language === "de";
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    let session: string | undefined;
    let signIns = 0;
    await page.exposeFunction(
      "offlineFixture",
      (method: string, input: { sessionId?: string }) => {
        if (method === "localStatus")
          return {
            id: "qualified",
            noDefaultNetwork: true,
            offline: session ? { sessionId: session } : { ready: true },
          };
        if (method === "signInOffline") {
          session = `offline-${++signIns}`;
          return { sessionId: session };
        }
        if (!session || input.sessionId !== session) return {};
        if (method === "signOutOffline") session = undefined;
        if (method === "offlineLogbook")
          return {
            siteName: `Site ${signIns}`,
            timeZone: "UTC",
            entries: [],
            books: [],
            templates: [],
            pending: [],
            confidential: {
              validForMillis: 10000,
              routes: [],
              templates: [],
              pending: false,
              held: false,
              pdfCheck: signIns === 1,
              pdfAborted: signIns === 3,
            },
          };
        return {};
      },
    );
    await page.clock.install();
    await openWorkPage(page);
    const check = page.getByText(
      de
        ? /PDF-Versand endgültig abgebrochen.*bereits gebucht.*keine Inhalte/
        : /PDF transfer permanently cancelled.*already recorded.*No content will be sent/,
    );
    const aborted = page.getByText(
      de ? /PDF-Vorgang abgebrochen/ : /PDF submission cancelled/,
    );
    const sender = page.getByText(
      de ? "Deine vertrauliche Meldung" : "Your confidential submission",
    );
    for (const n of [1, 2, 3]) {
      await page
        .getByRole("button", {
          name: de ? "Offline anmelden" : "Sign in offline",
        })
        .click();
      await expect(page.getByText(`Site ${n}`)).toBeVisible();
      if (n !== 2) await expect(sender).toBeVisible();
      else await expect(sender).toHaveCount(0);
      if (n === 1) await expect(check).toBeVisible();
      else await expect(check).toHaveCount(0);
      if (n === 3) {
        await expect(aborted).toBeVisible();
        await page.clock.fastForward(10001);
      }
      await expect(aborted).toHaveCount(0);
      if (n === 3) await expect(sender).toHaveCount(0);
      await page
        .getByRole("button", { name: de ? "Abmelden" : "Sign out" })
        .click();
      await expect(check).toHaveCount(0);
      await expect(sender).toHaveCount(0);
    }
  });

  test(`native network status offers only usable sign-in actions (${language})`, async ({
    page,
  }, testInfo) => {
    const de = language === "de";
    await page.setViewportSize({
      width: testInfo.project.name === "mobile" ? 320 : 1280,
      height: 800,
    });
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    let disconnected = true;
    let prepared = true;
    let enrolled = true;
    const attempts: string[] = [];
    let loseOnLaunch = false;
    let reads = 0;
    await page.exposeFunction("offlineFixture", (method: string) => {
      if (method === "localStatus") {
        reads++;
        return {
          id: enrolled ? "qualified" : undefined,
          noDefaultNetwork: disconnected,
          offline: { ready: prepared },
        };
      }
      if (method === "signIn" || method === "signInOffline")
        attempts.push(method);
      if (method === "signIn" && loseOnLaunch) {
        loseOnLaunch = false;
        disconnected = true;
        prepared = true;
        return {
          error: {
            code: "work_no_network",
            message: "Synthetic private detail",
          },
        };
      }
      return {};
    });
    await page.clock.install();
    const connection = await webViewConnection(page);
    await connection(false);
    await openWorkPage(page);
    const poll = async () => {
      const before = reads;
      await page.clock.fastForward(5100);
      await expect.poll(() => reads).toBeGreaterThan(before);
    };
    const offline = page.getByRole("button", {
      name: de ? "Offline anmelden" : "Sign in offline",
    });
    const passkey = page.getByRole("button", {
      name: de ? "Mit Passkey anmelden" : "Sign in with a passkey",
    });
    const all = page.getByRole("button");
    await expect(offline).toBeEnabled();
    expect(await page.evaluate(() => navigator.onLine)).toBe(true);
    await expect(all).toHaveCount(1);
    await expect(passkey).toHaveCount(0);
    await expect(
      page.getByText(de ? /Kein Netz verfügbar/ : /No network available/),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "SecPal WORK" }),
    ).toHaveCount(1);
    await page.keyboard.press("Tab");
    await expect(offline).toBeFocused();
    await poll();
    await expect(offline).toBeFocused();
    disconnected = false;
    await poll();
    await expect(passkey).toBeEnabled();
    await expect(
      page.getByText(de ? "Netz verfügbar." : "Network available.", {
        exact: true,
      }),
    ).toBeVisible();
    await expect(offline).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(passkey).toBeFocused();
    await poll();
    await expect(passkey).toBeFocused();
    await page.keyboard.press("Tab");
    disconnected = true;
    await poll();
    await expect(all).toHaveCount(1);
    await expect(offline).toBeFocused();
    await page.keyboard.press("Enter");
    await expect.poll(() => attempts).toEqual(["signInOffline"]);
    await expect(offline).toBeEnabled();
    await checkDutyAlerts(page, "system");
    prepared = false;
    await poll();
    await expect(all).toHaveCount(0);
    await expect(
      page.getByText(
        de
          ? /Offline-Arbeit ist nicht verfügbar/
          : /Offline work is unavailable/,
      ),
    ).toBeVisible();
    enrolled = false;
    await poll();
    await expect(
      page.getByText(
        de
          ? /Registrierung ist ein Netz erforderlich/
          : /network is required to register/,
      ),
    ).toBeVisible();
    await expect(all).toHaveCount(0);
    enrolled = true;
    disconnected = false;
    await poll();
    await expect(passkey).toBeEnabled();
    // Android loses the route between the last poll and the native launch.
    loseOnLaunch = true;
    await passkey.click();
    await expect(offline).toBeEnabled();
    await expect(passkey).toHaveCount(0);
    await expect(page.getByRole("alert")).toHaveCount(0);
    disconnected = false;
    await poll();
    await passkey.click();
    await expect
      .poll(() => attempts)
      .toEqual(["signInOffline", "signIn", "signIn"]);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  });

  test(`personal offline sign-in distinguishes an unfinished dialog from unavailable access (${language})`, async ({
    page,
    context,
  }) => {
    const de = language === "de";
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    let attempts = 0;
    await page.exposeFunction("offlineFixture", (method: string) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          noDefaultNetwork: true,
          offline: { ready: attempts < 2 },
        };
      if (method === "signInOffline")
        return {
          error: {
            code:
              ++attempts === 1 ? "offline_authorization" : "offline_authority",
            message: "Synthetic private detail",
          },
        };
      return {};
    });
    await openWorkPage(page);
    await context.setOffline(true);
    const signIn = page.getByRole("button", {
      name: de ? "Offline anmelden" : "Sign in offline",
    });
    const alert = page.getByRole("alert");
    const unexpected =
      /Synthetic private detail|offline_author|connection|connect to|Verbindung|PIN|try again|erneut/i;
    await signIn.click();
    await expect(alert).toHaveText(
      de
        ? "Die persönliche Offline-Anmeldung wurde nicht abgeschlossen."
        : "Personal offline sign-in was not completed.",
    );
    await expect(page.locator("body")).not.toContainText(unexpected);
    await expect(signIn).toBeEnabled();
    expect(attempts).toBe(1);
    await signIn.click();
    await expect(alert).toHaveText(
      de
        ? "Die persönliche Offline-Anmeldung ist derzeit nicht verfügbar."
        : "Personal offline sign-in is currently unavailable.",
    );
    await expect(signIn).toHaveCount(0);
    await expect(page.locator("body")).not.toContainText(unexpected);
    expect(attempts).toBe(2);
  });

  test(`rejected offline supplement keeps the draft, photo and version (${language})`, async ({
    context,
    page,
  }) => {
    const de = language === "de";
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    const photo = await importedPhoto(page);
    const fields = Array.from({ length: 11 }, (_, i) => ({
      key: `f${i}`,
      label: { original: `Field ${i}` },
      kind: "long",
      required: false,
      choices: [],
    }));
    const answers = Object.fromEntries(
      fields.slice(0, 10).map(({ key }) => [key, "x".repeat(4000)]),
    );
    let imports = 0;
    const attempts: { answers: { f10: string } }[] = [];
    let saved = 0;
    let session = "";
    await page.exposeFunction(
      "offlineFixture",
      (method: string, input: { record: (typeof attempts)[number] }) => {
        if (method === "localStatus")
          return {
            id: "qualified",
            offline: session ? { sessionId: session } : { ready: true },
          };
        if (method === "signInOffline")
          return { sessionId: (session = "worker") };
        if (method === "importOfflineGuardOriginal") {
          imports++;
          return photo;
        }
        if (method === "recordOfflineGuardEntry") {
          attempts.push(input.record);
          // Simulate native rejection of blank text and 40,961 merged bytes.
          const value = input.record.answers.f10;
          if (value === " \u0085 " || value.length > 831)
            throw new Error("Invalid draft");
          saved++;
        }
        if (method === "offlineLogbook")
          return {
            siteName: "Gate",
            timeZone: "Europe/Berlin",
            books: [],
            templates: [],
            attachmentFormats: ["image/jpeg"],
            entries: [
              {
                id: "old",
                version: "base-version",
                ownChangePending: saved > 0,
                bookId: "gate",
                templateVersion: "template",
                form: { fields },
                occurredAt: "2024-01-02T03:04:05Z",
                content: { title: "A", notes: "N", answers },
                actions: ["supplemented"],
              },
            ],
            pending: [],
          };
        return {};
      },
    );
    await openWorkPage(page);
    await context.setOffline(true);
    const button = (name: string) =>
      page.getByRole("button", { name, exact: true });
    await button(de ? "Offline anmelden" : "Sign in offline").click();
    const supplement = button(de ? "Ergänzung" : "Supplement");
    await supplement.click();
    const notes = page.getByLabel(
      de ? "Ergänzende Angaben" : "Additional details",
    );
    const field = page.getByLabel("Field 10");
    const submit = button(
      de ? "Änderung auf diesem Gerät speichern" : "Save change on this device",
    );
    await notes.fill("M");
    await button(de ? "Dateien auswählen" : "Choose files").click();
    const original = page.getByText(
      de ? "Importiertes Fotooriginal" : "Imported photo original",
    );
    await expect(original).toBeVisible();
    for (const value of [" \u0085 ", "x".repeat(832)]) {
      await field.fill(value);
      await submit.click();
      await expect.poll(() => attempts.at(-1)?.answers.f10).toBe(value);
      await expect(
        page.getByText(de ? /Kürze bei Bedarf/ : /Shorten long answers/),
      ).toBeVisible();
      await expect(submit).toBeEnabled();
      await expect(field).toHaveValue(value);
      await expect(notes).toHaveValue("M");
      await expect(page.getByText("N", { exact: true })).toBeVisible();
      await expect(original).toBeVisible();
      expect(saved).toBe(0);
    }
    await field.fill("x".repeat(831));
    await submit.click();
    await expect(field).toHaveCount(0);
    await expect(supplement).toHaveCount(0);
    expect(imports).toBe(1);
    expect(saved).toBe(1);
    expect(attempts).toHaveLength(3);
    for (const attempt of attempts)
      expect(attempt).toMatchObject({
        title: "A",
        notes: "M",
        amendment: {
          entryId: "old",
          expectedVersion: "base-version",
          kind: "supplemented",
        },
        attachments: [{ bytes: photo.bytes, source: "imported" }],
      });
    expect(attempts[2]!.answers).toEqual({ f10: "x".repeat(831) });
  });

  test(`oversized site snapshot prevents stale offline work until reconnect (${language})`, async ({
    page,
  }) => {
    let fits = false;
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    await page.exposeFunction("offlineFixture", (method: string) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: fits
            ? { ready: true }
            : { ready: false, reason: "offline_snapshot_limit" },
        };
      return {};
    });
    await openWorkPage(page);
    const warning = page.getByRole("alert").filter({
      hasText:
        language === "de"
          ? /zu groß für die Offline-Arbeit/
          : /too large for offline work/,
    });
    const signIn = page.getByRole("button", {
      name: language === "de" ? "Offline anmelden" : "Sign in offline",
    });
    await expect(warning).toBeVisible();
    await expect(signIn).toHaveCount(0);
    fits = true;
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await expect(signIn).toBeVisible();
    await expect(warning).toHaveCount(0);
  });
}

test("confidential capture binds the selected person and keeps private state out of handover", async ({
  context,
  page,
}) => {
  let session: string | undefined;
  let employee = 0;
  let privateVersion = "restricted";
  let rejectFirstLink: (() => void) | undefined;
  const submissions: unknown[] = [];
  const original = await importedPhoto(page);
  let release = () => {};
  const late = new Promise<typeof original>((resolve) => {
    release = () => resolve(original);
  });
  let imports = 0;
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId?: string; record?: { matter?: { kind: string } } },
    ) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "prepareOffline" || method === "addListener") return {};
      if (method === "signInOffline") {
        session = "employee-" + ++employee;
        return { sessionId: session };
      }
      if (!session || session !== input.sessionId)
        throw new Error("Old session");
      if (method === "signOutOffline") session = undefined;
      if (method === "importOfflineGuardOriginal")
        return ++imports <= 2 ? original : late;
      if (method === "recordOfflineGuardEntry") {
        const kind = input.record?.matter?.kind;
        if (kind === "linked" && !rejectFirstLink) {
          return new Promise<never>((_, reject) => {
            rejectFirstLink = () =>
              reject(new Error("Synthetic storage failure"));
          });
        }
        if (kind === "closed" || kind === "reopened") privateVersion = kind;
        submissions.push(input.record);
      }
      if (method === "offlineLogbook")
        return {
          siteName: "Synthetic site",
          timeZone: "Europe/Berlin",
          attachmentFormats: ["image/jpeg"],
          books: [{ id: "general", name: "General" }],
          templates: [
            {
              version: "ordinary",
              form: { label: { original: "Information" } },
            },
          ],
          entries: [],
          pending: [],
          manageMattersForMillis: employee === 1 ? 60000 : 0,
          privateMatters:
            employee === 2
              ? {
                  validForMillis: 60000,
                  canManageMatters: true,
                  pending: [],
                  mattersTruncated: false,
                  templates: [
                    {
                      version: "fault",
                      form: { label: { original: "Fault" }, fields: [] },
                    },
                  ],
                  matters: [
                    {
                      id: "restricted",
                      bookId: "general",
                      templateVersion: "sensitive",
                      version: privateVersion,
                      after: privateVersion,
                      occurredAt: "2026-10-12T12:15:00Z",
                      content: {
                        title: "Workplace misconduct observation",
                        answers: {},
                      },
                      pending: true,
                      state: privateVersion === "closed" ? "closed" : "open",
                      events: [],
                    },
                  ],
                }
              : undefined,
          confidential:
            employee === 1
              ? {
                  validForMillis: 60000,
                  canOpenMatter: true,
                  pending: submissions.length > 0,
                  held: false,
                  routes: [
                    {
                      route: "primary",
                      membershipId: "first",
                      name: "Synthetic primary",
                    },
                    {
                      route: "alternate",
                      membershipId: "second",
                      name: "Synthetic alternate",
                    },
                  ],
                  templates: [
                    {
                      version: "sensitive",
                      form: {
                        label: { original: "Restricted observation" },
                        attachmentsRequired: true,
                        fields: [
                          {
                            key: "observed",
                            kind: "short",
                            required: true,
                            label: { original: "Observation" },
                            choices: [],
                          },
                        ],
                      },
                    },
                  ],
                }
              : undefined,
        };
      return {};
    },
  );
  await page.clock.install();
  await openWorkPage(page);
  await context.setOffline(true);
  const login = page.getByRole("button", { name: "Sign in offline" });
  await login.click();
  const confidential = page.getByRole("button", {
    name: "Confidential report",
  });
  await confidential.click();
  await expect(page.getByText(/Saving here does not deliver/)).toBeVisible();
  const route = page.getByRole("combobox", { name: /Recipient route/ });
  const save = page.getByRole("button", { name: "Save on this device" });
  const choose = page.getByRole("button", { name: "Choose files" });
  const title = page.getByRole("textbox", { name: "Event", exact: true });
  for (const [choice, recipient, incident] of [
    ["primary", "first", "Medical assistance"],
    ["alternate", "second", "Workplace misconduct observation"],
  ] as const) {
    if (choice === "alternate")
      await page
        .getByRole("combobox", { name: "Ongoing matter" })
        .selectOption("opened");
    await title.fill(incident);
    await expect(save).toBeDisabled();
    await route.selectOption(choice + ":" + recipient);
    await expect(save).toBeDisabled();
    await choose.click();
    await page
      .getByRole("textbox", { name: /Observation/ })
      .fill("Synthetic facts");
    await save.click();
    await expect(title).toHaveValue("");
    await expect(route).toHaveValue("");
    await expect(
      page.getByText(/confidential report awaiting synchronization/),
    ).toBeVisible();
    expect(submissions.at(-1)).toMatchObject({
      title: incident,
      route: choice,
      recipient,
      answers: { observed: "Synthetic facts" },
      attachments: [{ source: "imported", bytes: original.bytes }],
    });
  }
  expect(submissions[1]).toMatchObject({
    privateMatter: true,
    matter: { kind: "opened" },
  });
  await title.fill("Unsubmitted observation");
  await choose.click();
  await expect.poll(() => imports).toBe(3);
  await page.clock.fastForward(61000);
  await expect(
    page.getByText(/requires a refreshed route approval/),
  ).toBeVisible();
  await expect(route).toHaveCount(0);
  await page.getByRole("button", { name: "Ordinary entry" }).click();
  await expect(title).toHaveValue("");
  await expect(confidential).toHaveCount(0);
  await page.getByRole("button", { name: "Sign out" }).click();
  await login.click();
  await expect(title).toHaveValue("");
  release();
  await expect(confidential).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(
    /Synthetic primary|Synthetic alternate|Medical assistance|Workplace misconduct|Unsubmitted observation|confidential report awaiting|Imported photo original|Your entries awaiting/,
  );
  const inbox = page.getByRole("button", {
    name: "Confidential entries addressed to me",
  });
  await inbox.click();
  await expect(
    page.getByText("Workplace misconduct observation · Open", { exact: true }),
  ).toBeVisible();
  await expect(route).toHaveCount(0);
  const sealed = page.getByText("Confidential report sealed on this device.", {
    exact: true,
  });
  const storageError = page.getByText(
    /The entry could not be saved on this device/,
  );
  const staleSelection = page.getByText(
    /The selected matter is no longer current/,
  );
  await expect(storageError).toHaveCount(0);
  await expect(staleSelection).toHaveCount(0);
  await title.fill("Confidential follow-up");
  await expect(save).toBeDisabled();
  const select = page.getByRole("combobox", { name: "Ongoing matter" });
  await expect(select.locator("option")).toHaveCount(2);
  await select.selectOption("restricted");
  await save.click();
  await expect.poll(() => !!rejectFirstLink).toBe(true);
  await expect(title).toBeDisabled();
  await expect(select).toBeDisabled();
  await expect(sealed).toHaveCount(0);
  rejectFirstLink!();
  await expect(storageError).toBeVisible();
  await expect(title).toBeEnabled();
  await expect(sealed).toHaveCount(0);
  await expect(title).toHaveValue("Confidential follow-up");
  await expect(select).toHaveValue("restricted");
  expect(submissions).toHaveLength(2);
  await save.click();
  await expect(title).toHaveValue("");
  await expect(select).toHaveValue("");
  await expect(sealed).toBeVisible();
  await expect(storageError).toHaveCount(0);
  await expect(staleSelection).toHaveCount(0);
  await expect(save).toBeDisabled();
  expect(submissions[2]).toMatchObject({
    privateMatter: true,
    matter: {
      kind: "linked",
      entryId: "restricted",
      expectedVersion: "restricted",
      after: "restricted",
    },
  });
  expect(submissions[2]).not.toHaveProperty("route");
  await page.getByRole("button", { name: "Close matter", exact: true }).click();
  await page
    .getByRole("button", { name: "Close matter · Save change on this device" })
    .click();
  await expect.poll(() => submissions.length).toBe(4);
  expect(submissions[3]).toMatchObject({
    privateMatter: true,
    matter: { kind: "closed", entryId: "restricted" },
  });
  await expect(
    page.getByRole("button", { name: "Reopen matter", exact: true }),
  ).toBeVisible();
  await expect(storageError).toHaveCount(0);
  await expect(staleSelection).toHaveCount(0);
  await expect(sealed).toBeVisible();
  await title.fill("Follow-up on a closed matter");
  await expect(sealed).toHaveCount(0);
  await expect(save).toBeDisabled();
  await select.selectOption("restricted");
  await expect(save).toBeEnabled();
  await page
    .getByRole("button", { name: "Reopen matter", exact: true })
    .click();
  await page
    .getByRole("button", { name: "Reopen matter · Save change on this device" })
    .click();
  await expect(staleSelection).toBeVisible();
  await expect(sealed).toHaveCount(0);
  await expect(storageError).toHaveCount(0);
  await expect(save).toBeDisabled();
  await title.press("Enter");
  expect(submissions).toHaveLength(5);
  await select.selectOption("restricted");
  await expect(staleSelection).toHaveCount(0);
  await save.click();
  await expect(title).toHaveValue("");
  expect(submissions[5]).toMatchObject({
    matter: { kind: "linked", expectedVersion: "reopened", after: "reopened" },
  });
  await expect(storageError).toHaveCount(0);
  await expect(sealed).toBeVisible();

  // Each first edit starts a new draft, including a native import without
  // a DOM change event. Clearing the edit must not revive the old receipt.
  await select.selectOption("restricted");
  await expect(sealed).toHaveCount(0);
  await title.fill("Next observation");
  await save.click();
  await expect(sealed).toBeVisible();
  const notes = page.getByRole("textbox", { name: "Notes" });
  await notes.fill("Unsubmitted note");
  await expect(sealed).toHaveCount(0);
  await notes.clear();
  await expect(sealed).toHaveCount(0);
  await select.selectOption("restricted");
  await title.fill("Follow-up without notes");
  await save.click();
  await expect(sealed).toBeVisible();
  await choose.click();
  await expect(page.getByText("Imported photo original")).toBeVisible();
  await expect(sealed).toHaveCount(0);
  await expect(save).toBeDisabled();
  await page.clock.fastForward(61000);
  await expect(page.locator("body")).not.toContainText("Workplace misconduct");
  await expect(inbox).toHaveCount(0);
  await page.getByRole("button", { name: "Sign out" }).click();
  await login.click();
  await expect(inbox).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(
    /Workplace misconduct|Confidential follow-up/,
  );
});

test("amend an older confirmed version offline without rewriting the shared text", async ({
  context,
  page,
}) => {
  const changes: {
    amendment: {
      entryId: string;
      expectedVersion: string;
      kind: string;
      reason?: string;
    };
    title: string;
    attachments?: { bytes: string }[];
  }[] = [];
  const { bytes } = await importedPhoto(page);
  let session = "";
  let confirmed = false;
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId?: string; record: (typeof changes)[number] },
    ) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "signInOffline")
        return { sessionId: (session = confirmed ? "refreshed" : "worker") };
      if (method === "addListener" || method === "prepareOffline") return {};
      if (!session || input.sessionId !== session)
        throw new Error("Old session");
      if (method === "signOutOffline") session = "";
      if (method === "importOfflineGuardOriginal")
        return { type: "image/jpeg", bytes };
      if (method === "recordOfflineGuardEntry") changes.push(input.record);
      if (method === "offlineLogbook")
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          attachmentFormats: ["image/jpeg"],
          entries: [
            {
              id: "old",
              version: confirmed ? "next-version" : "base-version",
              ownChangePending: changes.length > (confirmed ? 1 : 0),
              bookId: "gate",
              templateVersion: "template",
              form: { fields: [] },
              occurredAt: "2024-01-02T03:04:05Z",
              content: {
                title: "Confirmed observation",
                notes: "Initial note",
                answers: {},
              },
              actions: ["corrected", "supplemented"],
            },
          ],
          pending: changes.slice(confirmed ? 1 : 0).map(({ amendment }, i) => ({
            requestId: String(i),
            entryId: "old",
            kind: amendment.kind,
            state: "pending",
          })),
        };
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Sign in offline").click();
  await expect(
    page.getByText("Last confirmed version", { exact: false }),
  ).toBeVisible();
  await expect(button("Cancellation")).toHaveCount(0);
  await button("Correction").click();
  const submit = button("Save change on this device");
  await expect(submit).toBeDisabled();
  await page.getByLabel("Short description").fill("Proposed correction");
  await page.getByLabel("Reason").fill("Location verified");
  await submit.click();
  await expect(
    page.getByText(/Your change is awaiting confirmation/),
  ).toBeVisible();
  await expect(button("Supplement")).toHaveCount(0);
  await expect(button("Correction")).toHaveCount(0);
  expect(changes[0]).toMatchObject({
    title: "Proposed correction",
    amendment: {
      entryId: "old",
      expectedVersion: "base-version",
      kind: "corrected",
      reason: "Location verified",
    },
  });
  await expect(
    page.getByText("Confirmed observation", { exact: true }),
  ).toBeVisible();
  await button("Sign out").click();
  confirmed = true;
  await button("Sign in offline").click();
  await button("Supplement").click();
  await expect(submit).toBeDisabled();
  await button("Choose files").click();
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(
    page.getByText(/Supplement · Confirmed observation/),
  ).toBeVisible();
  expect(changes[1]).toMatchObject({
    title: "Confirmed observation",
    amendment: {
      entryId: "old",
      expectedVersion: "next-version",
      kind: "supplemented",
    },
    attachments: [{ bytes }],
  });
});

test("only the recipient can open private versions, amend and see their pending state", async ({
  context,
  page,
}) => {
  let session = "";
  let employee = 0;
  const changes: unknown[] = [];
  const { bytes } = await importedPhoto(page);
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { sessionId?: string; record?: unknown }) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "prepareOffline" || method === "addListener") return {};
      if (method === "signInOffline")
        return { sessionId: (session = "employee-" + ++employee) };
      if (!session || input.sessionId !== session)
        throw new Error("Old session");
      if (method === "signOutOffline") session = "";
      if (method === "importOfflineGuardOriginal")
        return { type: "image/jpeg", bytes };
      if (method === "recordOfflineGuardEntry") changes.push(input.record);
      if (method === "offlineLogbook")
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          privateChanges:
            employee !== 1
              ? undefined
              : {
                  validForMillis: 60000,
                  attachmentFormats: ["image/jpeg"],
                  entries: [
                    {
                      id: "private",
                      version: "exact-base",
                      bookId: "gate",
                      templateVersion: "template",
                      form: { fields: [] },
                      occurredAt: "2024-01-02T03:04:05Z",
                      content: {
                        title: "Synthetic medical report",
                        notes: "First aid",
                        answers: {},
                      },
                      actions: ["corrected", "supplemented"],
                    },
                  ],
                  pending: changes.map(() => ({
                    kind: "supplemented",
                    state: "held",
                  })),
                },
        };
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const inbox = button("Confidential entries addressed to me");
  const secret =
    /Synthetic medical report|First aid|confidential custody|Unsubmitted change/;
  await button("Sign in offline").click();
  await expect(page.getByText(secret)).toHaveCount(0);
  await inbox.click();
  await expect(page.getByText("Synthetic medical report")).toBeVisible();
  await expect(button("Cancellation")).toHaveCount(0);
  await button("Supplement").click();
  await button("Choose files").click();
  await button("Save change on this device").click();
  await expect(
    page.getByText(/Supplement · Change held for confidential custody/),
  ).toBeVisible();
  expect(changes).toMatchObject([
    {
      privateChange: true,
      amendment: {
        entryId: "private",
        expectedVersion: "exact-base",
        kind: "supplemented",
      },
      attachments: [{ bytes }],
    },
  ]);
  await button("Ordinary entry").click();
  await expect(page.getByText(secret)).toHaveCount(0);
  await inbox.click();
  await button("Correction").click();
  await page.getByLabel("Short description").fill("Unsubmitted change");
  await button("Sign out").click();
  await button("Sign in offline").click();
  await expect(page.getByText("Gate")).toBeVisible();
  await expect(inbox).toHaveCount(0);
  await expect(page.getByText(secret)).toHaveCount(0);
  await expect(page.locator("input[value='Unsubmitted change']")).toHaveCount(
    0,
  );
});

test("a missing barrier key stays open across handover and subsequent work uses the exact local version", async ({
  page,
  context,
}) => {
  let user = 0;
  let active = false;
  const sent: {
    kind: string;
    entryId?: string;
    expectedVersion?: string;
    after?: string;
  }[] = [];
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId?: string; record?: { matter: (typeof sent)[number] } },
    ) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: active ? { sessionId: String(user) } : { ready: true },
        };
      if (method === "signInOffline") {
        active = true;
        return { sessionId: String(++user) };
      }
      if (
        method === "prepareOffline" ||
        method === "addListener" ||
        method === "removeListener"
      )
        return {};
      if (!active || input.sessionId !== String(user))
        throw new Error("Old session");
      if (method === "signOutOffline") active = false;
      if (method === "recordOfflineGuardEntry") sent.push(input.record!.matter);
      if (method === "offlineLogbook") {
        const closed = sent.at(-1)?.kind === "closed";
        const version = sent.length >= 3 ? "closure" : "root";
        const after = ["", "root", "follow", "closure", "reopen"][sent.length];
        return {
          siteName: "Synthetic depot",
          timeZone: "Europe/Berlin",
          books: [{ id: "general", name: "General" }],
          templates: [
            {
              version: "fault",
              form: { label: { original: "Fault" }, fields: [] },
            },
          ],
          manageMattersForMillis: 60000,
          pending: [],
          entries: [],
          matters: sent.length
            ? [
                {
                  id: "root",
                  bookId: "general",
                  templateVersion: "fault",
                  after,
                  version,
                  content: {
                    title: "Barrier key missing",
                    notes: "Gate cannot be operated",
                    answers: {},
                  },
                  occurredAt: "2026-10-12T12:15:00Z",
                  pending: true,
                  state: closed ? "closed" : "open",
                  events: [],
                },
              ]
            : [],
        };
      }
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const enter = page.getByRole("button", { name: "Sign in offline" });
  const event = page.getByRole("textbox", { name: "Event", exact: true });
  const select = page.getByRole("combobox", { name: "Ongoing matter" });
  const save = page.getByRole("button", { name: "Save on this device" });
  await enter.click();
  await select.selectOption("opened");
  await event.fill("Barrier key missing");
  await save.click();
  await expect(
    page.getByText("Barrier key missing · Open", { exact: true }),
  ).toBeVisible();
  await event.fill("Unsubmitted private note");
  await page.getByRole("button", { name: "Sign out" }).click();
  await enter.click();
  await expect(event).toHaveValue("");
  await select.selectOption("root");
  await event.fill("Replacement key found");
  await save.click();
  await expect(event).toHaveValue("");
  for (const action of ["Close matter", "Reopen matter"]) {
    await page.getByRole("button", { name: action, exact: true }).click();
    await page
      .getByRole("textbox", { name: "Reason" })
      .fill("Recurring equipment failure");
    await page
      .getByRole("button", { name: action + " · Save change on this device" })
      .click();
  }
  await expect
    .poll(() => sent)
    .toEqual([
      { kind: "opened" },
      {
        kind: "linked",
        entryId: "root",
        expectedVersion: "root",
        after: "root",
      },
      {
        kind: "closed",
        entryId: "root",
        expectedVersion: "root",
        after: "follow",
        reason: "Recurring equipment failure",
      },
      {
        kind: "reopened",
        entryId: "root",
        expectedVersion: "closure",
        after: "closure",
        reason: "Recurring equipment failure",
      },
    ]);
});

for (const draft of ["independent", "linked", "confidential"] as const) {
  test(`matter management expires in the open offline view (${draft} draft)`, async ({
    page,
    context,
  }) => {
    let signIns = 0;
    let reads = 0;
    const sent: unknown[] = [];
    const templates = [
      { version: "fault", form: { label: { original: "Fault" }, fields: [] } },
    ];
    await page.exposeFunction(
      "offlineFixture",
      (method: string, input: { record?: unknown }) => {
        if (method === "localStatus")
          return {
            id: "qualified",
            offline: signIns ? { sessionId: "one" } : { ready: true },
          };
        if (method === "signInOffline") {
          signIns++;
          return { sessionId: "one" };
        }
        if (method === "recordOfflineGuardEntry") sent.push(input.record);
        if (method !== "offlineLogbook") return {};
        reads++;
        return {
          siteName: "Synthetic depot",
          timeZone: "Europe/Berlin",
          books: [{ id: "general", name: "General" }],
          templates,
          entries: [],
          pending: [],
          manageMattersForMillis: reads === 1 ? 30000 : 0,
          matters: ["open", "closed"].map((state) => ({
            id: state,
            bookId: "general",
            templateVersion: "fault",
            version: "root",
            content: { title: "Gate", answers: {} },
            occurredAt: "2026-10-12T12:15:00Z",
            state,
            events: [],
          })),
          confidential: {
            validForMillis: draft === "confidential" ? 90000 : 12000,
            canOpenMatter: true,
            pending: false,
            held: false,
            routes: [
              { route: "primary", membershipId: "first", name: "Guard" },
            ],
            templates,
          },
        };
      },
    );
    await page.clock.install();
    await openWorkPage(page);
    await context.setOffline(true);
    await page.getByRole("button", { name: "Sign in offline" }).click();
    const select = page.getByRole("combobox", { name: "Ongoing matter" });
    const event = page.getByRole("textbox", { name: "Event", exact: true });
    const save = page.getByRole("button", { name: "Save on this device" });
    const transitions = page.getByRole("button", {
      name: /Close matter|Reopen matter/,
    });
    const route = page.getByRole("combobox", { name: /Recipient route/ });
    await expect(transitions).toHaveCount(2);
    if (draft === "confidential") {
      await page.getByRole("button", { name: "Confidential report" }).click();
      await route.selectOption("primary:first");
      await select.selectOption("opened");
    } else {
      if (draft === "linked") await select.selectOption("open");
      await page.getByRole("button", { name: "Reopen matter" }).click();
      await page.getByRole("textbox", { name: "Reason" }).fill("Recheck");
    }
    await event.fill("Keep this draft");
    await expect(save).toBeEnabled();
    await page.clock.fastForward(14000);
    if (draft !== "confidential") {
      await expect(
        page.getByRole("button", { name: "Confidential report" }),
      ).toHaveCount(0);
      await expect(transitions).toHaveCount(2);
      await expect(page.getByRole("textbox", { name: "Reason" })).toHaveValue(
        "Recheck",
      );
    }
    await expect(select).toBeVisible();
    await page.clock.fastForward(17000);
    await expect(transitions).toHaveCount(0);
    await expect(page.getByRole("textbox", { name: "Reason" })).toHaveCount(0);
    await expect(select).toHaveCount(0);
    await expect(event).toHaveValue("Keep this draft");
    if (draft !== "independent") {
      await expect(save).toBeDisabled();
      await page
        .getByRole("button", { name: "Continue without a matter" })
        .click();
    }
    if (draft === "confidential")
      await expect(route).toHaveValue("primary:first");
    else
      await expect(
        page.getByText("Gate · Closed", { exact: true }),
      ).toBeVisible();
    expect([signIns, reads, sent.length]).toEqual([1, 1, 0]);
    await expect(save).toBeEnabled();
    await save.click();
    await expect.poll(() => sent.length).toBe(1);
    expect(sent[0]).toMatchObject({ title: "Keep this draft" });
    expect(sent[0]).not.toHaveProperty("matter");
    if (draft === "confidential")
      expect(sent[0]).toMatchObject({ route: "primary", recipient: "first" });
  });
}

test("amend the selected confirmed matter stream independently of management", async ({
  context,
  page,
}) => {
  await page.clock.install();
  const changes: unknown[] = [];
  const { bytes } = await importedPhoto(page);
  const entry = (id: string, actions: string[]) => ({
    id,
    version: id + "-version",
    bookId: "gate",
    templateVersion: "form",
    form: { fields: [] },
    occurredAt: "2026-02-02T03:04:05Z",
    content: { title: id, notes: "Initial observation", answers: {} },
    actions,
  });
  const matter = (name: string) => ({
    ...entry(
      name,
      name === "Shared" ? ["cancelled"] : ["cancelled", "corrected"],
    ),
    ownChangePending: name === "Shared" && changes.length >= 2,
    state: "closed",
    confirmedState: "closed",
    confirmedVersion: name + "-version",
    events: [
      {
        ...entry(name + "-child", ["corrected", "supplemented"]),
        ownChangePending: changes.length >= (name === "Shared" ? 1 : 3),
      },
      { ...entry("Pending", ["corrected"]), pending: true },
      { ...entry("Cancelled", ["corrected"]), cancelled: true },
    ],
  });
  let session = "";
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { sessionId?: string; record?: unknown }) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "signInOffline")
        return { sessionId: (session = "worker") };
      if (method === "prepareOffline" || method === "addListener") return {};
      if (!session || input.sessionId !== session)
        throw new Error("Old session");
      if (method === "importOfflineGuardOriginal")
        return { type: "image/jpeg", bytes };
      if (method === "recordOfflineGuardEntry") changes.push(input.record);
      if (method === "offlineLogbook")
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          changesForMillis: 60000,
          matters: [matter("Shared")],
          privateChanges: {
            validForMillis: 60000,
            entries: [],
            pending: [],
            attachmentFormats: ["image/jpeg"],
          },
          privateMatters: {
            validForMillis: 90000,
            canManageMatters: false,
            templates: [],
            pending: [],
            matters: [matter("Personal")],
          },
        };
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Sign in offline").click();
  await page.locator("summary").click();
  await expect(button("Correction")).toHaveCount(1);
  await button("Correction").click();
  await page.getByLabel("Short description").fill("Revised");
  await page.getByLabel("Reason").fill("Checked");
  const save = button("Save change on this device");
  await save.click();
  await page.locator("summary").click();
  expect(changes[0]).toMatchObject({
    title: "Revised",
    amendment: {
      entryId: "Shared-child",
      expectedVersion: "Shared-child-version",
      kind: "corrected",
    },
  });
  expect(changes[0]).not.toHaveProperty("matter");
  await expect(
    page.getByText(/Your change is awaiting confirmation/),
  ).toBeVisible();
  await expect(button("Supplement")).toHaveCount(0);
  await button("Cancellation").click();
  await page.getByLabel("Reason").fill("Duplicate");
  await save.click();
  await button("Confidential entries addressed to me").click();
  expect(changes[1]).toMatchObject({
    amendment: {
      entryId: "Shared",
      expectedVersion: "Shared-version",
      kind: "cancelled",
    },
  });
  await page.locator("summary").click();
  await button("Supplement").click();
  await button("Choose files").click();
  await save.click();
  await page.locator("summary").click();
  expect(changes[2]).toMatchObject({
    privateChange: true,
    amendment: {
      entryId: "Personal-child",
      expectedVersion: "Personal-child-version",
      kind: "supplemented",
    },
    attachments: [{ bytes }],
  });
  expect(changes[2]).not.toHaveProperty("privateMatter");
  await expect(
    page.getByText(/Your change is awaiting confirmation/),
  ).toBeVisible();
  await expect(button("Supplement")).toHaveCount(0);
  await button("Correction").click();
  await page.clock.fastForward(61000);
  await expect(save).toHaveCount(0);
  await page.locator("summary").click();
  await expect(page.getByText("Personal-child", { exact: true })).toBeVisible();
  await expect(button("Correction")).toHaveCount(0);
  await page.clock.fastForward(31000);
  await expect(page.locator("body")).not.toContainText("Personal-child");
  await page.locator("summary").click();
  await expect(page.getByText("Shared-child", { exact: true })).toBeVisible();
  await expect(button("Correction")).toHaveCount(0);
});

test("only the editor waits on their own exact root, independently of deadlines", async ({
  context,
  page,
}) => {
  await page.clock.install();
  let employee = 0;
  let session = "";
  const template = {
    version: "form",
    form: { label: { original: "Fault" }, fields: [] },
  };
  await page.exposeFunction("offlineFixture", (method: string) => {
    if (method === "localStatus")
      return {
        id: "qualified",
        offline: session ? { sessionId: session } : { ready: true },
      };
    if (method === "signInOffline")
      return { sessionId: (session = String(++employee)) };
    if (method === "signOutOffline") session = "";
    if (method !== "offlineLogbook") return {};
    const entry = (id: string) => ({
      id,
      version: "v1",
      bookId: "gate",
      templateVersion: "form",
      form: template.form,
      occurredAt: "2026-02-02T03:04:05Z",
      content: { title: id, notes: "", answers: {} },
      actions: ["corrected"],
    });
    return {
      siteName: "Gate",
      timeZone: "Europe/Berlin",
      books: [{ id: "gate", name: "General" }],
      templates: [template],
      entries: [],
      pending: [],
      manageMattersForMillis: 60000,
      changesForMillis: 15000,
      matters: ["open", "closed"].map((state) => ({
        ...entry(state),
        state,
        ownChangePending: employee === 1,
        events: [entry(state + "-child")],
      })),
    };
  });
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Sign in offline").click();
  const waiting = page.getByText(/Your change is awaiting confirmation/);
  await expect(waiting).toHaveCount(2);
  await expect(button("Close matter")).toHaveCount(0);
  await expect(button("Reopen matter")).toHaveCount(0);
  const select = page.getByRole("combobox", { name: "Ongoing matter" });
  await select.selectOption("open");
  await expect(select).toHaveValue("open");
  await page.locator("summary").first().click();
  await expect(button("Correction")).toHaveCount(1);
  await button("Correction").click();
  await expect(page.getByLabel("Short description")).toHaveValue("open-child");
  await page.clock.fastForward(16000);
  await expect(button("Save change on this device")).toHaveCount(0);
  await expect(waiting).toHaveCount(2);
  await expect(button("Close matter")).toHaveCount(0);
  await expect(select).toHaveValue("open");
  await button("Sign out").click();
  await button("Sign in offline").click();
  await expect(button("Close matter")).toBeVisible();
  await expect(button("Reopen matter")).toBeVisible();
  await expect(waiting).toHaveCount(0);
  await page.locator("summary").first().click();
  await expect(button("Correction")).toHaveCount(2);
  await page.clock.fastForward(16000);
  await expect(button("Correction")).toHaveCount(0);
  await expect(button("Close matter")).toBeVisible();
  await expect(button("Reopen matter")).toBeVisible();
});

async function signReceipt(page: Page) {
  const canvas = page.locator("canvas");
  await canvas.scrollIntoViewIfNeeded();
  const box = (await canvas.boundingBox())!;
  await page.mouse.move(box.x + 10, box.y + 10);
  await page.mouse.down();
  await page.mouse.move(box.x + 100, box.y + 45, { steps: 10 });
  await page.mouse.up();
}

test("equipment receipt is invalidated on edit and key intake collects no returner", async ({
  page,
}) => {
  const captured: Record<string, unknown>[] = [];
  let received = false;
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { record?: { movement: Record<string, unknown> } },
    ) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-stock" } };
      if (method === "recordOfflineGuardEntry") {
        captured.push(input.record!.movement);
        received = true;
        return { state: "pending" };
      }
      if (method === "offlineLogbook")
        return {
          siteName: "Test site",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          equipment: {
            permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
            now: 1800000000000,
            validForMillis: 60000,
            zone: "Europe/Berlin",
            revision: "site-rev",
            policy: { receipt: "required" },
            parties: [],
            places: [{ id: "place", name: "Pforte" }],
            items: [
              {
                id: "key",
                details: { kind: "key", name: "K-017" },
                rules: { mode: "any", allowed: [] },
                revision: "rev",
                current: received
                  ? {
                      status: "issued",
                      loan: "loan",
                      usable: true,
                      last: "loan",
                    }
                  : {
                      status: "stored",
                      usable: true,
                      place: "place",
                      condition: "good",
                    },
              },
            ],
          },
        };
      return {};
    },
  );
  await openWorkPage(page);
  await page.getByLabel("Individual item").selectOption("key");
  await expect(
    page.getByRole("button", { name: "Issue multiple items" }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "Issue", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Add another item" }),
  ).toHaveCount(0);
  await page.getByLabel("One-time external recipient").fill("Test External");
  const confirm = page.getByLabel(
    "I confirm the actual action or observation.",
  );
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await expect(confirm).toBeVisible();
  await page.getByLabel("Purpose").fill("Repair");
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await confirm.check();
  await page.getByRole("button", { name: "Record", exact: true }).click();
  await expect.poll(() => captured.length).toBe(1);
  expect(captured[0]!.declaration).toContain("Repair");
  expect(Buffer.from(captured[0]!.ink as string, "base64")).toHaveLength(5120);
  await page.getByRole("button", { name: "Receive", exact: true }).click();
  await expect(page.getByLabel("One-time external recipient")).toHaveCount(0);
  await expect(page.locator("canvas")).toHaveCount(0);
  await page.getByLabel("Actual storage").selectOption("place");
  await confirm.check();
  await page.getByRole("button", { name: "Record", exact: true }).click();
  await expect.poll(() => captured.length).toBe(2);
  expect(captured[1]).toMatchObject({
    kind: "return",
    place: "place",
    previous: "loan",
  });
  for (const k of ["person", "visitor", "company", "ink", "declaration"])
    expect(captured[1]).not.toHaveProperty(k);
});

test("offline signature budget includes the statement and keeps optional unsigned issue available", async ({
  page,
}) => {
  const captured: Movement[] = [];
  let budget = 6000;
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { movement: Movement } }) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-budget" } };
      if (method === "recordOfflineGuardEntry") {
        captured.push(input.record!.movement);
        return { state: "pending" };
      }
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Gate",
        timeZone: "UTC",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "UTC",
          revision: "site-rev",
          movementBytes: budget,
          policy: { receipt: "optional" },
          parties: [],
          places: [],
          items: [
            {
              id: "key",
              details: { kind: "key", name: "Key / 1" },
              revision: "rev",
              rules: { mode: "any", allowed: [] },
              current: { status: "stored", usable: true },
            },
          ],
        },
      };
    },
  );
  const start = async () => {
    await page.getByLabel("Individual item").selectOption("key");
    await page.getByRole("button", { name: "Issue", exact: true }).click();
    await page
      .getByLabel("One-time external recipient")
      .fill("Visitor / Gäste");
  };
  const submit = async () => {
    await page
      .getByLabel("I confirm the actual action or observation.")
      .check();
    await page.getByRole("button", { name: "Record", exact: true }).click();
  };
  await openWorkPage(page);
  await start();
  await expect(page.getByText(/Continue without a signature/)).toBeVisible();
  await expect(page.locator("canvas")).toHaveCount(0);
  await submit();
  await expect.poll(() => captured.length).toBe(1);
  expect(captured[0]).not.toHaveProperty("declaration");
  expect(captured[0]).not.toHaveProperty("ink");
  budget = 62000;
  await page.reload();
  await start();
  await signReceipt(page);
  await submit();
  await expect.poll(() => captured.length).toBe(2);
  const signed = captured[1]!;
  expect(signed.ink).toHaveLength(6828);
  budget = Buffer.byteLength(
    JSON.stringify({ ...signed, ink: "A".repeat(6828) }).replaceAll("/", "\\/"),
  );
  await page.reload();
  await start();
  await expect(page.locator("canvas")).toBeVisible();
  // A real raster may add base64 slashes. Exercise the final size check.
  await page.locator("canvas").evaluate((element: HTMLCanvasElement) => {
    element.getContext("2d")!.fillRect(0, 0, 320, 40);
    element.dispatchEvent(new PointerEvent("pointerup", { bubbles: true }));
  });
  await expect(page.getByText(/too large to save offline/)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Record", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "Clear signature" }).click();
  await expect(page.getByText(/too large to save offline/)).toHaveCount(0);
  budget--;
  await page.reload();
  await start();
  await expect(page.getByText(/Continue without a signature/)).toBeVisible();
  await expect(page.locator("canvas")).toHaveCount(0);
});

test("equipment authority expires independently of the offline journal", async ({
  page,
}) => {
  await page.exposeFunction("offlineFixture", (method: string) => {
    if (method === "localStatus")
      return { id: "qualified", offline: { sessionId: "offline-stock-timed" } };
    if (method === "offlineLogbook")
      return {
        siteName: "Test site",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41,
          now: 1800000000000,
          validForMillis: 1300,
          zone: "Europe/Berlin",
          revision: "site-rev",
          policy: { receipt: "none" },
          parties: [],
          places: [],
          items: [],
        },
      };
    return {};
  });
  await openWorkPage(page);
  const title = page.getByRole("heading", { name: "Keys and equipment" });
  await expect(title).toBeVisible();
  await expect(title).toHaveCount(0, { timeout: 4000 });
  await expect(page.getByText("Test site", { exact: true })).toBeVisible();
});

const cameraLabels = {
  qr: ["QRCode", "00071234", "qr", "key"],
  bars: ["Code128", "00071235", "barcode", "radio"],
  seal: ["Code128", "00071236", "barcode", null],
  short: ["EAN8", "96385074", "ean8", "key"],
  long: ["EAN13", "4006381333931", "ean13", "radio"],
  sameText: ["Code128", "00071234", "barcode", "radio"],
  otherQr: ["QRCode", "00071237", "qr", "radio"],
} as const;
type CameraSymbol = keyof typeof cameraLabels;

async function openEquipmentCamera(page: Page, duty = false) {
  prepareZXingModule({
    overrides: {
      wasmBinary: new Uint8Array(
        readFileSync("node_modules/zxing-wasm/dist/writer/zxing_writer.wasm"),
      ).buffer,
    },
  });
  const symbols = Object.fromEntries(
    await Promise.all(
      Object.entries(cameraLabels).map(async ([name, [format, value]]) => {
        const image = (await writeBarcode(value, { format, scale: 5 })).image!;
        return [
          name,
          "data:image/png;base64," +
            Buffer.from(await image.arrayBuffer()).toString("base64"),
        ] as const;
      }),
    ),
  );
  const items = ["key", "radio"].map((id) => ({
    id,
    details: { name: id },
    revision: "rev",
    rules: { mode: "any", allowed: [] },
    current: { status: "stored", condition: "good", usable: true },
  }));
  function label(id: string, kind: string, value: string, item: string) {
    return {
      id,
      kind,
      starts: 100,
      item,
      digest: createHash("sha256")
        .update("site/" + kind + "/" + value)
        .digest("hex"),
    };
  }
  const tag = label("a2", "nfc", "00010203", "key");
  const labels = [
    tag,
    ...Object.entries(cameraLabels).flatMap(([id, [, value, kind, item]]) =>
      item ? [label(id, kind, value, item)] : [],
    ),
  ];
  let late: ((value: unknown) => void) | undefined;
  let calls = 0;
  let saved: unknown;
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { movement: unknown } }) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-stock" } };
      if (method === "readEquipmentTag") {
        if (!calls++)
          return new Promise((resolve) => {
            late = resolve;
          });
        return { digest: tag.digest };
      }
      if (method === "recordOfflineGuardEntry") saved = input.record;
      if (method === "offlineLogbook")
        return {
          siteName: "Site",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          duty: duty
            ? {
                canDeclare: true,
                prepared: Date.now(),
                validForMillis: 60000,
                stockRevision: "stock",
                pending: [],
                areas: [
                  {
                    revision: "area",
                    brief: {
                      company: "Test",
                      site: "Gate",
                      zone: "Europe/Berlin",
                      sources: [],
                      notices: [],
                      stock: {
                        policy: "policy",
                        checks: [],
                        places: [{ id: "A", name: "Gate", control: "shared" }],
                        units: items.map(({ id, current }) => ({
                          ...current,
                          kind: id,
                          item: id,
                          name: id,
                          place: "A",
                        })),
                      },
                    },
                  },
                ],
              }
            : undefined,
          equipment: {
            permissions: 2 ** 41 + 2 ** 42 + 2 ** 44,
            now: 1800000000000,
            validForMillis: 60000,
            zone: "Europe/Berlin",
            revision: "site-rev",
            policy: { receipt: "none", checks: [] },
            places: [{ id: "A", name: "Gate" }],
            parties: [],
            labelScope: "site",
            labels,
            items,
          },
        };
      return {};
    },
  );
  const external: string[] = [];
  page.on("request", (r) => {
    if (!r.url().startsWith("https://work-offline.test/"))
      external.push(new URL(r.url()).origin);
  });
  await openWorkPage(page);
  return {
    symbols,
    external,
    lateRead: () => late,
    tag,
    recorded: () => saved,
  };
}

// Use a real video stream, canvas and the packaged WASM decoder. Only the
// source is synthetic. Each scene is held for several source frames.
type Scene = {
  left?: CameraSymbol;
  right?: CameraSymbol;
  freeze?: boolean;
  interval?: number;
  wide?: boolean;
  rotated?: boolean;
  caption?: string;
  blurLeft?: number;
  blurRight?: number;
  offset?: number;
};
async function cameraFeed(
  page: Page,
  symbols: Record<string, string>,
  scenes: Scene[][],
) {
  await page.evaluate(
    async ({ symbols, scenes }) => {
      const images = Object.fromEntries(
        await Promise.all(
          Object.entries(symbols).map(async ([name, src]) => {
            const img = new Image();
            img.src = src;
            await img.decode();
            return [name, img] as const;
          }),
        ),
      );
      navigator.mediaDevices.getUserMedia = async () => {
        const sequence = scenes.shift()!;
        const frame = document.createElement("canvas");
        frame.width = sequence[0]?.wide ? 1280 : 1000;
        frame.height = sequence[0]?.wide ? 720 : 500;
        const rotated = sequence[0]?.rotated;
        if (rotated) [frame.width, frame.height] = [frame.height, frame.width];
        const ctx = frame.getContext("2d")!;
        const stream = frame.captureStream(0);
        const track =
          stream.getVideoTracks()[0] as CanvasCaptureMediaStreamTrack;
        let tick = 0;
        function paint() {
          if (!stream.active) return;
          const scene =
            sequence[Math.min(sequence.length - 1, Math.floor(tick++ / 4))]!;
          ctx.filter = "none";
          ctx.fillStyle = "white";
          ctx.fillRect(0, 0, frame.width, frame.height);
          ctx.save();
          if (rotated) {
            ctx.translate(frame.width, 0);
            ctx.rotate(Math.PI / 2);
          }
          if (scene.caption) {
            ctx.font = "36px sans-serif";
            ctx.fillStyle = "black";
            ctx.fillText(scene.caption, 640, 360);
          }
          for (const side of ["left", "right"] as const) {
            const index = scene[side];
            if (index == null) continue;
            const blur = side === "left" ? scene.blurLeft : scene.blurRight;
            ctx.filter = blur ? "blur(" + blur + "px)" : "none";
            if (scene.wide) {
              if (side === "left")
                ctx.drawImage(images[index]!, 80, 130, 460, 460);
              else ctx.drawImage(images[index]!, 640, 220, 555, 280);
              continue;
            }
            ctx.drawImage(
              images[index]!,
              (side === "left" ? 40 : 310) + (scene.offset ?? 0),
              100,
            );
          }
          ctx.restore();
          track.requestFrame();
          if (!scene.freeze) setTimeout(paint, scene.interval ?? 70);
        }
        paint();
        return stream;
      };
    },
    { symbols, scenes },
  );
}

test("equipment packaged camera rejects two codes and NFC cannot overtake manual choice", async ({
  page,
}) => {
  const { symbols, external, lateRead, tag, recorded } =
    await openEquipmentCamera(page);
  await cameraFeed(page, symbols, [
    [{ left: "qr", right: "bars" }],
    [{ left: "qr" }],
    [{ right: "bars" }],
    [{ right: "seal" }],
  ]);
  const choice = page.getByLabel("Individual item");
  const camera = page.getByRole("button", { name: "Scan QR / barcode" });
  await choice.selectOption("radio");
  await camera.click();
  await expect(page.getByText(/Label unreadable/)).toBeVisible();
  await expect(choice).toHaveValue("");
  await camera.click();
  await expect(choice).toHaveValue("key");
  await camera.click();
  await expect(choice).toHaveValue("radio");
  await page.getByRole("button", { name: "Apply seal" }).click();
  await page.getByLabel("New seal label").selectOption("barcode");
  await camera.click();
  await expect(page.getByLabel("Exact label value")).toHaveValue("00071236");
  await expect(page.getByLabel("New seal number")).toHaveValue("");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(external).toEqual([]);
  // A cancelled permission prompt can complete after the next stream has attached.
  await page.evaluate(() => {
    const source = document.createElement("canvas");
    source.width = 640;
    source.height = 480;
    const a = source.captureStream(10),
      b = source.captureStream(10);
    let resolveA: (stream: MediaStream) => void;
    const pending = new Promise<MediaStream>((resolve) => {
      resolveA = resolve;
    });
    let first = true;
    navigator.mediaDevices.getUserMedia = async () => {
      if (first) {
        first = false;
        return pending;
      }
      return b;
    };
    Object.assign(window, {
      releaseCamera: () => resolveA(a),
      attachedCamera: () => [
        a.active,
        b.active,
        document.querySelector("video")?.srcObject === b,
      ],
    });
  });
  const cancel = page.getByRole("button", { name: "Cancel scan" });
  await camera.click();
  await cancel.click();
  await camera.click();
  const attached = () =>
    page.evaluate(() =>
      (
        window as unknown as { attachedCamera: () => boolean[] }
      ).attachedCamera(),
    );
  await expect.poll(attached).toEqual([true, true, true]);
  await page.evaluate(() =>
    (window as unknown as { releaseCamera: () => void }).releaseCamera(),
  );
  await expect.poll(attached).toEqual([false, true, true]);
  await cancel.click();
  await expect.poll(attached).toEqual([false, false, false]);
  const nfc = page.getByRole("button", { name: "Read NFC" });
  await nfc.click();
  await expect.poll(() => !!lateRead()).toBe(true);
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await choice.selectOption("radio");
  lateRead()!({ digest: tag.digest });
  await expect(choice).toHaveValue("radio");
  await nfc.click();
  await expect(choice).toHaveValue("key");
  expect(recorded()).toBeUndefined();
  await page.getByRole("button", { name: "Record finding" }).click();
  await page.getByLabel("Actual storage").selectOption("A");
  await page.getByLabel("I confirm the actual action or observation.").check();
  await page.getByRole("button", { name: "Record", exact: true }).click();
  await expect
    .poll(recorded)
    .toMatchObject({ movement: { kind: "found", item: "key", label: "a2" } });
});

test("equipment camera rejects changing focus, movement and conflicting frames before selection", async ({
  page,
}) => {
  const { symbols, recorded } = await openEquipmentCamera(page);
  const both: Scene = { left: "qr", right: "bars" };
  const sequences: [string, Scene[]][] = [
    ["double QR", [{ left: "qr", right: "qr" }]],
    ["QR sharp first", [{ ...both, blurRight: 6 }, both]],
    ["barcode sharp first", [{ ...both, blurLeft: 6 }, both]],
    [
      "alternate focus",
      [
        { ...both, blurRight: 6 },
        { ...both, blurLeft: 6 },
      ],
    ],
    ["movement across the frame", [{ ...both, offset: -176 }, both]],
    ["focus lost between candidates", [{ left: "qr" }, {}, { right: "bars" }]],
    ["same text in two formats", [{ left: "qr" }, { right: "sameText" }]],
    ["same format with different text", [{ left: "qr" }, { left: "otherQr" }]],
    ["mixed contrast", [{ ...both, blurRight: 3 }]],
  ];
  await cameraFeed(
    page,
    symbols,
    sequences.map(([, scenes]) => scenes),
  );
  const choice = page.getByLabel("Individual item");
  const camera = page.getByRole("button", { name: "Scan QR / barcode" });
  for (const [name] of sequences) {
    await test.step(name, async () => {
      await camera.click();
      await expect(camera).toBeVisible();
      await expect(choice).toHaveValue("");
      await expect(page.getByText(/Label unreadable/)).toBeVisible();
    });
  }
  expect(recorded()).toBeUndefined();
});

test("equipment camera keeps a soft adjacent barcode from selecting a sharp QR and accepts slow single frames", async ({
  page,
}) => {
  const { symbols, recorded } = await openEquipmentCamera(page);
  const mixed: Scene[] = [0, 1, 2, 3, 4, 5, 6, 7].map((blurRight) => ({
    wide: true,
    left: "qr",
    right: "bars",
    blurRight,
  }));
  mixed.push({ ...mixed[7], rotated: true });
  await cameraFeed(page, symbols, [
    ...mixed.map((scene) => [scene]),
    [
      {
        wide: true,
        left: "qr",
        interval: 750,
        caption: "Equipment 0123456789",
      },
    ],
    [{ wide: true, right: "bars", interval: 750 }],
  ]);
  const choice = page.getByLabel("Individual item");
  const camera = page.getByRole("button", { name: "Scan QR / barcode" });
  for (const { blurRight, rotated } of mixed) {
    await test.step(
      "Persistent barcode blur " + blurRight + (rotated ? " rotated" : ""),
      async () => {
        await camera.click();
        await expect(camera).toBeVisible();
        await expect(choice).toHaveValue("");
        await expect(page.getByText(/Label unreadable/)).toBeVisible();
      },
    );
  }
  await expect(
    page.getByText(/Cover other labels and striped surfaces/),
  ).toBeVisible();
  await choice.selectOption("radio");
  await expect(choice).toHaveValue("radio");
  for (const expected of ["key", "radio"]) {
    await camera.click();
    await expect(choice).toHaveValue(expected, { timeout: 8000 });
  }
  expect(recorded()).toBeUndefined();
});

test("equipment camera accepts stable single labels after start and cancels an incomplete reading", async ({
  page,
}) => {
  const { symbols, recorded } = await openEquipmentCamera(page);
  await cameraFeed(page, symbols, [
    [{}, { left: "qr", blurLeft: 6 }, { left: "qr" }],
    [{ right: "bars", offset: -50 }, { right: "bars" }],
    [{ left: "short" }],
    [{ left: "long" }],
    [{ left: "qr", freeze: true }],
    [{ right: "bars" }],
  ]);
  const choice = page.getByLabel("Individual item");
  const camera = page.getByRole("button", { name: "Scan QR / barcode" });
  for (const expected of ["key", "radio", "key", "radio"]) {
    await camera.click();
    await expect(choice).toHaveValue(expected);
  }
  await camera.click();
  await expect(page.locator("video:visible")).toHaveJSProperty(
    "videoWidth",
    1000,
  );
  // A single frozen frame stays on screen beyond the stability interval.
  await page.waitForTimeout(850);
  await expect(choice).toHaveValue("");
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await expect(choice).toHaveValue("");
  await camera.click();
  await expect(choice).toHaveValue("radio");
  expect(recorded()).toBeUndefined();
});

test("equipment camera clears an ambiguous duty choice and never confirms an observation", async ({
  page,
}) => {
  const { symbols, recorded } = await openEquipmentCamera(page, true);
  const pair = { left: "qr", right: "bars" } as const;
  await cameraFeed(page, symbols, [
    [{ ...pair, blurRight: 6 }, pair],
    [{ left: "qr" }],
    [{ right: "bars", freeze: true }],
  ]);
  await page
    .getByRole("button", { name: "Take over duty", exact: true })
    .click();
  const panel = page.getByRole("region", { name: "My stock observations" });
  const scan = panel.getByRole("button", { name: "Scan QR / barcode" });
  const choice = panel.getByLabel("Inspect stock", { exact: true });
  await choice.selectOption("radio/A");
  await scan.click();
  await expect(panel.getByText(/Label unreadable/)).toBeVisible();
  await expect(choice).toHaveValue("");
  await scan.click();
  await expect(choice).toHaveValue("key/A");
  await expect(
    panel.getByLabel("Individual identity", { exact: true }),
  ).toHaveValue("");
  await scan.click();
  await expect(panel.locator("video:visible")).toHaveJSProperty(
    "videoWidth",
    1000,
  );
  await choice.selectOption("key/A");
  await expect(scan).toBeVisible();
  await expect(choice).toHaveValue("key/A");
  expect(recorded()).toBeUndefined();
});

test("equipment key set binds the scanned unit, combined rules, receipt and incomplete intake", async ({
  page,
}) => {
  const captured: Record<string, unknown>[] = [];
  const members = [
    "key-a",
    "key-b",
    ...Array.from(
      { length: 99 },
      (_, n) => "key-c" + String(n).padStart(2, "0"),
    ),
  ];
  const any = { mode: "any", allowed: [] };
  let tag = "key-a";
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { record?: { movement: Record<string, unknown> } },
    ) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-stock" } };
      if (method === "readEquipmentTag") return { digest: tag };
      if (method === "recordOfflineGuardEntry")
        captured.push(input.record!.movement);
      if (method !== "offlineLogbook") return {};
      const issued = captured.length === 1;
      const incomplete = captured.length >= 2;
      return {
        siteName: "Test site",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "Europe/Berlin",
          revision: "site-rev",
          policy: { receipt: "none" },
          places: [{ id: "gate", name: "Gate" }],
          parties: [{ id: "staff", kind: "person", name: "Test Operator" }],
          labelScope: "site",
          labels: ["set", "key-a"].map((item) => ({
            item,
            id: "tag-" + item,
            digest: item,
            kind: "nfc",
            starts: 1,
          })),
          items: [
            {
              id: "set",
              details: { kind: "keyset", name: "Night shift" },
              members,
              revision: "set-rev",
              rules: any,
              current: {
                status: issued ? "issued" : "stored",
                usable: true,
                condition: "good",
                loan: issued ? "loan" : null,
                last: captured.at(-1)?.id,
                incomplete,
                absent: incomplete ? ["key-b"] : null,
              },
            },
            ...members.map((id, index) => ({
              id,
              containedIn: "set",
              details: {
                kind: "key",
                name: index === 0 ? "Office" : index === 1 ? "Garage" : id,
              },
              current: {
                status: index === 1 && incomplete ? "missing" : "contained",
              },
              rules: index
                ? { ...any, purpose: true, deadline: true }
                : {
                    mode: "listed",
                    allowed: [{ party: "staff" }],
                    receipt: "required",
                  },
            })),
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  const choice = page.getByLabel("Item or key set");
  const nfc = page.getByRole("button", { name: "Read NFC", exact: true });
  const issue = page.getByRole("button", { name: "Issue", exact: true });
  const record = page.getByRole("button", { name: "Record", exact: true });
  const confirm = page.getByLabel(
    "I confirm the actual action or observation.",
  );
  await nfc.click();
  await expect(choice).toHaveValue("key-a");
  await expect(issue).toHaveCount(0);
  await page.getByRole("button", { name: "Select set manually" }).click();
  await expect(choice).toHaveValue("set");
  await expect(page.getByText(/Identified · nfc/)).toHaveCount(0);
  tag = "set";
  await nfc.click();
  await expect(page.getByText(/Identified · nfc/)).toBeVisible();
  expect(captured).toHaveLength(0);
  await issue.click();
  await page.getByLabel("One-time external recipient").fill("Visitor");
  await expect(page.getByText(/Check recipient and time window/)).toBeVisible();
  await expect(page.locator("canvas")).toHaveCount(0);
  await page.getByLabel("Recipient", { exact: true }).selectOption("staff");
  await expect(
    page.getByText(
      /One signature required · Purpose required · Deadline required/,
    ),
  ).toBeVisible();
  await page.getByLabel("Purpose").fill("Inspection");
  await page.getByLabel("Due by").fill("2030-01-01T10:00Z");
  await expect(page.locator("canvas")).toHaveCount(1);
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await confirm.check();
  await record.click();
  await page.getByRole("button", { name: "Receive", exact: true }).click();
  expect(captured[0]).toMatchObject({
    kind: "issue",
    item: "set",
    members,
    label: "tag-set",
    person: "staff",
    revision: "set-rev",
    declaration: expect.stringContaining(
      " Satzumfang: " + members.join(", ") + ".",
    ),
  });
  await expect(page.locator("canvas")).toHaveCount(0);
  await expect(page.getByLabel("Recipient")).toHaveCount(0);
  await page.getByLabel("Actual storage").selectOption("gate");
  const inspection = page.getByLabel("Set completeness");
  await expect(inspection).toHaveValue("unchecked");
  await confirm.check();
  await inspection.selectOption("incomplete");
  await page.getByLabel(/Missing · Garage/).check();
  await expect(record).toBeDisabled();
  await page.getByLabel(/Reason \/ finding/).fill("Key not on ring");
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  await record.click();
  await expect(page.getByText(/Set incomplete/)).toBeVisible();
  await expect(issue).toHaveCount(0);
  expect(captured[1]).toMatchObject({
    kind: "return",
    item: "set",
    members,
    inspection: "incomplete",
    absent: ["key-b"],
  });
  for (const field of ["person", "visitor", "company", "ink", "declaration"])
    expect(captured[1]).not.toHaveProperty(field);
  await page.getByRole("button", { name: "Record finding" }).click();
  await page.getByLabel("Actual storage").selectOption("gate");
  await confirm.check();
  await record.click();
  await expect.poll(() => captured.length).toBe(3);
  expect(captured[2]).toMatchObject({
    kind: "found",
    members,
    inspection: "unchecked",
  });
  expect(captured[2]).not.toHaveProperty("absent");
  await expect(issue).toHaveCount(0);
  await page.getByRole("button", { name: "Record finding" }).click();
  await page.getByLabel("Actual storage").selectOption("gate");
  await inspection.selectOption("incomplete");
  await expect(page.getByLabel(/Missing · Garage/)).not.toBeChecked();
  await page.getByLabel(/Missing · Office/).check();
  await page.getByLabel(/Reason \/ finding/).fill("Office key missing");
  await confirm.check();
  await record.click();
  await expect.poll(() => captured[3]?.absent).toEqual(["key-a"]);
});

test("equipment key set works in German without registering individual keys", async ({
  page,
}) => {
  let saved: unknown;
  await page.addInitScript(() => localStorage.setItem("secpal-language", "de"));
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { movement: unknown } }) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-stock" } };
      if (method === "recordOfflineGuardEntry") saved = input.record!.movement;
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Test",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "Europe/Berlin",
          revision: "site-rev",
          policy: { receipt: "none", checks: ["number"] },
          places: [],
          parties: [],
          items: [
            {
              id: "set",
              details: { kind: "keyset", name: "Tagesdienst" },
              members: [],
              seal: {
                id: "day-seal",
                last: "day-seal",
                number: "00003",
                status: "unchecked",
                starts: 1600000000000,
                latest: 1600000000000,
              },
              revision: "rev",
              rules: { mode: "any", allowed: [] },
              current: { status: "stored", condition: "good", usable: true },
            },
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  await page.getByLabel("Gegenstand oder Schlüsselsatz").selectOption("set");
  await expect(page.getByText(/Ohne Einzelregistrierung/)).toBeVisible();
  await page.getByRole("button", { name: "Ausgeben", exact: true }).click();
  await page.getByLabel("Einmaliger externer Empfänger").fill("Test");
  await expect(page.getByLabel("Sichtprüfung der Plombe")).toHaveValue(
    "unchecked",
  );
  await expect(page.getByLabel(/Ich bestätige die tatsächliche/)).toHaveCount(
    0,
  );
  await page.getByLabel("Vorgefundene Plombennummer").fill("00003");
  await page.getByLabel(/Ich bestätige die tatsächliche/).check();
  await page.getByRole("button", { name: "Buchen", exact: true }).click();
  await expect
    .poll(() => saved)
    .toMatchObject({
      kind: "issue",
      item: "set",
      members: [],
      seal: {
        action: "check",
        assignment: "day-seal",
        observed: "00003",
        status: "unchecked",
      },
      visitor: "Test",
      confirmed: true,
    });
});

test("equipment seal checks require physical observations even after WORK recognizes a seal label", async ({
  page,
}) => {
  const captured: Record<string, unknown>[] = [];
  const seal = {
    id: "assignment",
    number: "000016",
    status: "unchecked",
    last: "earlier-check",
    starts: 1600000000000,
    latest: 1700000000000,
    kind: "nfc",
    digest: "scoped-read",
    label: "assignment",
  };
  let tag = seal.digest;
  const item = {
    id: "set",
    details: { kind: "keyset", name: "North gate" },
    rules: { mode: "any", allowed: [] },
    members: [],
    revision: "set-rev",
    current: { status: "issued", loan: "loan", last: "loan" },
  };
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { record?: { movement: Record<string, unknown> } },
    ) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-seal" } };
      if (method === "readEquipmentTag") return { digest: tag };
      if (method === "recordOfflineGuardEntry")
        captured.push(input.record!.movement);
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Test",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "Europe/Berlin",
          revision: "site-rev",
          policy: {
            receipt: "none",
            checks: [
              "quantity",
              "identity",
              "condition",
              "integrity",
              "number",
            ],
          },
          places: [{ id: "gate", name: "Gate" }],
          parties: [],
          labelScope: "site",
          labels: captured.length
            ? []
            : [
                {
                  id: seal.label,
                  item: item.id,
                  kind: seal.kind,
                  digest: seal.digest,
                  starts: seal.starts,
                },
              ],
          items: [
            captured.length
              ? { ...item, sealUncertain: true, pending: true }
              : { ...item, seal },
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const confirm = page.getByLabel(
    "I confirm the actual action or observation.",
  );
  await button("Read NFC").click();
  await expect(page.getByText(/Seal · 000016 · Unchecked/)).toBeVisible();
  await button("Check seal").click();
  await page.getByLabel("Visual seal check").selectOption("intact");
  await page.getByLabel("Late documentation").check();
  await page.getByLabel("Actual observation time").fill("2019-01-02T10:00Z");
  await page.getByLabel(/Reason \/ finding/).fill("Earlier inspection");
  await expect(page.getByText(/This seal was not yet assigned/)).toBeVisible();
  await expect(confirm).toHaveCount(0);
  await button("Receive").click();
  await page.getByLabel("Actual storage").selectOption("gate");
  await page.getByLabel("Observed condition").selectOption("good");
  await page.getByLabel("Counted quantity").fill("1");
  await page.getByLabel("Individual identity verified in person").check();
  tag = "wrong";
  await button("Read NFC").click();
  await expect(
    page.getByText(/Read failed or seal does not match/),
  ).toBeVisible();
  tag = seal.digest;
  await button("Read NFC").click();
  await expect(page.getByText(/Label matches/)).toBeVisible();
  await expect(page.getByLabel("Visual seal check")).toHaveValue("");
  await expect(page.getByLabel("Observed seal number")).toHaveValue("");
  await expect(confirm).toHaveCount(0);
  await page.getByLabel("Visual seal check").selectOption("intact");
  await page.getByLabel("Observed seal number").fill("16");
  await expect(confirm).toHaveCount(0);
  await page.getByLabel("Observed seal number").fill("000016");
  await confirm.check();
  tag = "wrong";
  await button("Read NFC").click();
  await expect(button("Continue manually")).toBeVisible();
  await expect(confirm).toHaveCount(0);
  await button("Continue manually").click();
  await expect(confirm).not.toBeChecked();
  await page.getByLabel("Observed seal number").fill("000017");
  await page.getByLabel("Visual seal check").selectOption("mismatch");
  await expect(button("Record")).toBeDisabled();
  await page.getByLabel(/Reason \/ finding/).fill("Different number on ring");
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  await button("Record").click();
  await expect.poll(() => captured.length).toBe(1);
  expect(captured[0]).toMatchObject({
    item: item.id,
    kind: "return",
    previous: "loan",
    members: [],
    inspection: "unchecked",
    label: seal.id,
    quantity: 1,
    identity: true,
    checkedCondition: "good",
    seal: {
      action: "check",
      assignment: seal.id,
      previous: seal.last,
      expected: "000016",
      observed: "000017",
      status: "mismatch",
    },
  });
  await expect(page.getByText(/Seal assignment unclear/)).toBeVisible();
  for (const name of ["Check seal", "Record finding", "Issue", "Apply seal"])
    await expect(button(name)).toHaveCount(0);
});

test("equipment seals at a storage location bind exact numbers and static NFC independently of custody", async ({
  page,
}) => {
  const captured: Record<string, unknown>[] = [];
  const uid = "00010203";
  const digest = createHash("sha256")
    .update("site/nfc/" + uid)
    .digest("hex");
  let tag = digest;
  const replacement = createHash("sha256")
    .update("site/nfc/00010204")
    .digest("hex");
  await page.addInitScript(() => localStorage.setItem("secpal-language", "de"));
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { record?: { movement: Record<string, unknown> } },
    ) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "offline-place" } };
      if (method === "readEquipmentTag") return { digest: tag };
      if (method === "recordOfflineGuardEntry")
        captured.push(input.record!.movement);
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Test",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 44,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "Europe/Berlin",
          revision: "site-rev",
          policy: { receipt: "none", checks: [] },
          places: [{ id: "safe", name: "Tresor" }],
          parties: [],
          labelScope: "site",
          labels: [],
          items: [
            {
              id: "safe",
              details: { kind: "place", name: "Tresor" },
              rules: { mode: "closed", allowed: [] },
              current: { status: "unchecked" },
              revision: "rev",
              seal: captured.length
                ? {
                    id: captured[0]!.id,
                    number: "000061",
                    kind: "nfc",
                    digest,
                    status: captured.length === 1 ? "unchecked" : "opened",
                    starts: 1600000000000,
                    latest: 1600000000000,
                    last: captured.at(-1)!.id,
                  }
                : null,
            },
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const confirm = page.getByLabel(/Ich bestätige die tatsächliche/);
  await page
    .getByLabel("Gegenstand, Satz oder Verwahrungsort")
    .selectOption("safe");
  await expect(button("Anfangsbestand feststellen")).toHaveCount(0);
  await button("Verplomben").click();
  await page.getByLabel("Neue Plombennummer").fill("000061");
  await page.getByLabel("Kennzeichen der neuen Plombe").selectOption("nfc");
  await page.getByLabel("Exakter Kennzeichenwert").fill(uid);
  await button("NFC lesen").click();
  await expect(page.getByText(/Kennzeichen stimmt überein/)).toBeVisible();
  await page.getByLabel("Plombe auch zur Identifikation verwenden").check();
  await confirm.check();
  await button("Buchen").click();
  await button("Neu verplomben").click();
  expect(captured[0]).toMatchObject({
    kind: "seal",
    item: "safe",
    seal: {
      action: "apply",
      number: "000061",
      medium: { kind: "nfc", value: uid },
      identify: true,
    },
  });
  await page.getByLabel("Neue Plombennummer").fill("000061");
  await expect(button("Buchen")).toBeDisabled();
  await button("Autorisiert öffnen").click();
  await expect(confirm).toHaveCount(0);
  await page.getByLabel(/Grund \/ Feststellung/).fill("Schichtwechsel");
  await confirm.check();
  await button("Buchen").click();
  await expect.poll(() => captured.length).toBe(2);
  expect(captured[1]).toMatchObject({
    kind: "seal",
    item: "safe",
    reason: "Schichtwechsel",
    seal: {
      action: "open",
      assignment: captured[0]!.id,
      previous: captured[0]!.id,
      expected: "000061",
    },
  });
  await expect(
    page.getByText(/Plombe · 000061 · Autorisiert geöffnet/),
  ).toBeVisible();
  await expect(button("Autorisiert öffnen")).toHaveCount(0);
  await button("Neu verplomben").click();
  await page.getByLabel("Neue Plombennummer").fill("000062");
  await page
    .getByLabel("Kennzeichen der neuen Plombe")
    .selectOption("nfc-read");
  await expect(page.getByLabel("Exakter Kennzeichenwert")).toHaveCount(0);
  await button("NFC lesen").click();
  await expect(page.getByText(/Kennzeichen bereits vergeben/)).toBeVisible();
  tag = replacement;
  await button("NFC lesen").click();
  await expect(button("NFC erneut lesen")).toBeVisible();
  await expect(confirm).toHaveCount(0);
  tag = "1".repeat(64);
  await button("NFC erneut lesen").click();
  await expect(page.getByText(/Lesefehler/)).toBeVisible();
  await expect(confirm).toHaveCount(0);
  tag = replacement;
  await button("NFC lesen").click();
  await button("NFC erneut lesen").click();
  await expect(page.getByText(/Kennzeichen stimmt überein/)).toBeVisible();
  await page.getByLabel("Plombe auch zur Identifikation verwenden").check();
  await confirm.check();
  await button("Buchen").click();
  await expect.poll(() => captured.length).toBe(3);
  expect(captured[2]!.seal).toEqual({
    action: "reseal",
    assignment: captured[0]!.id,
    previous: captured[1]!.id,
    expected: "000061",
    number: "000062",
    nfcDigest: replacement,
    identify: true,
  });
  for (const move of captured)
    for (const key of ["place", "members", "person", "condition", "usable"])
      expect(move).not.toHaveProperty(key);
});

test("equipment batch shares one receipt, preserves each check and returns only selected loans", async ({
  page,
}) => {
  const captured: Movement[] = [];
  let tag = "member";
  let movementBytes = 62000;
  const items = [
    { id: "radio", name: "Radio" },
    { id: "set", name: "Gate set" },
    { id: "lamp", name: "Lamp" },
  ];
  const any = { mode: "any", allowed: [] };
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { movement: Movement } }) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "batch" } };
      if (method === "readEquipmentTag") return { digest: tag };
      if (method === "recordOfflineGuardEntry") {
        captured.push(input.record!.movement);
        return { state: "pending" };
      }
      if (method !== "offlineLogbook") return {};
      const lines = captured.flatMap((m) => [m, ...(m.additional ?? [])]);
      return {
        siteName: "Gate",
        timeZone: "UTC",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "UTC",
          revision: "site-rev",
          movementBytes,
          policy: { receipt: "none", checks: ["identity", "integrity"] },
          labelScope: "site",
          labels: ["member", "set", "second"].map((digest) => ({
            id: "tag-" + digest,
            item: digest === "second" ? "set" : digest,
            kind: "nfc",
            digest,
            starts: 1600000000000,
          })),
          parties: [
            { id: "employee", name: "Employee", kind: "employee" },
            { id: "external", name: "Courier", kind: "person" },
          ],
          places: [{ id: "storage", name: "Storage" }],
          items: [
            ...items.map(({ id, name }) => {
              const last = lines.findLast((m) => m.item === id);
              return {
                id,
                revision: id + "-rev",
                details: { kind: id === "set" ? "keyset" : "equipment", name },
                rules: any,
                current: {
                  status: last?.kind === "issue" ? "issued" : "stored",
                  usable: true,
                  last: last?.id,
                  loan: last?.kind === "issue" ? last.id : null,
                  personal: last?.kind === "issue",
                },
                ...(id === "set" && {
                  members: ["member"],
                  seal: {
                    id: "seal",
                    number: "007",
                    starts: 1600000000000,
                    status: "unchecked",
                    last: "seal",
                  },
                }),
              };
            }),
            {
              id: "member",
              containedIn: "set",
              revision: "key-rev",
              details: { kind: "key", name: "Gate key" },
              current: { status: "contained" },
              rules: {
                mode: "listed",
                allowed: [{ party: "employee" }],
                purpose: true,
                receipt: "required",
              },
            },
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const confirm = page.getByLabel(
    "I confirm the actual action or observation.",
  );
  const verify = page.getByLabel("Individual identity verified in person");
  const add = async (id: string) => {
    await page.getByLabel("Add item or set").selectOption(id);
    await button("Add").click();
  };
  await button("Issue multiple items").click();
  await button("Read NFC").click();
  await expect(page.getByText("Select the set as a unit.")).toBeVisible();
  await add("radio");
  tag = "set";
  await button("Read NFC").click();
  await expect(page.getByText(/Identified · nfc/)).toBeVisible();
  tag = "second";
  await button("Read NFC").click();
  await expect(page.getByText(/is already selected/)).toBeVisible();
  await add("lamp");
  await button("Finish selection").click();
  await expect(verify).toHaveCount(3);
  await expect(page.getByLabel("Visual seal check")).toHaveValue("");
  await page.getByLabel("Recipient", { exact: true }).selectOption("external");
  await expect(page.getByText(/No approval for this person/)).toBeVisible();
  await page.getByLabel("Personal assignment").check();
  await expect(page.getByLabel("Recipient", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("Company")).toHaveCount(0);
  await expect(page.getByLabel("One-time external recipient")).toHaveCount(0);
  await page.getByLabel("Recipient", { exact: true }).selectOption("employee");
  await page.getByLabel("Purpose").nth(1).fill("Patrol");
  await page.getByLabel("Visual seal check").selectOption("intact");
  for (const check of await verify.all()) {
    await expect(check).not.toBeChecked();
    await check.check();
  }
  await expect(page.locator("canvas")).toHaveCount(1);
  await signReceipt(page);
  await confirm.check();
  await page.getByLabel("Purpose").last().fill("Overnight");
  await page.getByLabel("Purpose").last().clear();
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await confirm.check();
  await button("Remove").last().click();
  await add("lamp");
  // The unsigned request and raster fit, the full declaration does not.
  movementBytes = 7800;
  await button("Read NFC").click();
  await expect(page.getByText(/is already selected/)).toBeVisible();
  await button("Finish selection").click();
  await expect(verify.last()).not.toBeChecked();
  await verify.last().check();
  await expect(confirm).toHaveCount(0);
  await expect(
    page.getByText(/required signature.*too large to save offline/),
  ).toBeVisible();
  await expect(page.locator("canvas")).toHaveCount(0);
  await expect(button("Record")).toBeDisabled();
  await expect(confirm).toHaveCount(0);
  movementBytes = 62000;
  await button("Add another item").click();
  await button("Read NFC").click();
  await expect(page.getByText(/is already selected/)).toBeVisible();
  await button("Finish selection").click();
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await confirm.check();
  await verify.first().uncheck();
  await verify.first().check();
  await expect(confirm).toHaveCount(0);
  await signReceipt(page);
  await confirm.check();
  await button("Record").click();
  await expect(
    page.getByRole("status").filter({ hasText: "Issue · 3" }),
  ).toBeFocused();
  await button("Next recipient").click();
  await expect(page.getByLabel("Personal assignment")).not.toBeChecked();
  await expect(page.getByLabel("Recipient", { exact: true })).toHaveValue("");
  await expect(page.locator("canvas")).toHaveCount(0);
  await button("Cancel").click();
  expect(captured).toHaveLength(1);
  const issue = captured[0]!,
    all = [issue, ...issue.additional!];
  expect(all.map((m) => m.item)).toEqual(["radio", "set", "lamp"]);
  expect(new Set(all.map((m) => m.id)).size).toBe(3);
  expect(issue.declaration?.split("\n")).toHaveLength(3);
  for (const [i, m] of all.entries()) {
    expect(m).toMatchObject({
      kind: "issue",
      personal: true,
      identity: true,
      person: "employee",
      confirmed: true,
      due: null,
    });
    expect(issue.declaration?.split("\n")[i]).toContain(
      "(" + m.item + ") als Employee",
    );
    expect(issue.declaration?.split("\n")[i]).toMatch(
      / Persönliche Überlassung\.$/,
    );
    if (i > 0)
      for (const k of ["ink", "declaration", "additional"])
        expect(m).not.toHaveProperty(k);
  }
  expect(all[1]).toMatchObject({
    label: "tag-set",
    members: ["member"],
    purpose: "Patrol",
    seal: { status: "intact" },
  });
  await button("Receive multiple items").click();
  await add("set");
  await add("radio");
  await button("Finish selection").click();
  await expect(page.getByLabel("Recipient")).toHaveCount(0);
  await expect(page.locator("canvas")).toHaveCount(0);
  await expect(page.getByLabel("Late documentation")).toHaveCount(0);
  await expect(page.getByLabel("Set completeness")).toHaveValue("unchecked");
  await page.getByLabel("Visual seal check").selectOption("broken");
  for (const place of await page.getByLabel("Actual storage").all())
    await place.selectOption("storage");
  for (const check of await verify.all()) await check.check();
  await expect(confirm).toHaveCount(0);
  await page.getByLabel(/Reason \/ finding/).fill("Broken seal");
  await confirm.check();
  await button("Record").click();
  await expect.poll(() => captured.length).toBe(2);
  await expect(
    page.getByRole("status").filter({ hasText: "Return · 2" }),
  ).toBeFocused();
  const intake = captured[1]!;
  expect(intake).toMatchObject({
    kind: "return",
    item: "set",
    previous: all[1]!.id,
    inspection: "unchecked",
    reason: "Broken seal",
    additional: [{ kind: "return", item: "radio", previous: issue.id }],
  });
  for (const m of [intake, ...intake.additional!])
    for (const field of [
      "visitor",
      "person",
      "company",
      "ink",
      "declaration",
      "personal",
    ])
      expect(m).not.toHaveProperty(field);
  await page.getByLabel("Item or key set").selectOption("lamp");
  await expect(button("Receive")).toBeVisible();
});

test("equipment material-only stock keeps exact amounts and retries the same late transfer", async ({
  page,
}, info) => {
  const de = info.project.name === "mobile";
  await page.setViewportSize({ width: de ? 360 : 320, height: 780 });
  await page.addInitScript(
    (lang) => localStorage.setItem("secpal-language", lang),
    de ? "de" : "en",
  );
  const calls: Movement[] = [];
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { movement: Movement } }) => {
      if (method === "localStatus")
        return { id: "qualified", offline: { sessionId: "materials" } };
      if (method === "recordOfflineGuardEntry") {
        calls.push(input.record!.movement);
        if (calls.length === 1) throw new Error("Synthetic lost reply");
        return { state: "pending" };
      }
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Gate",
        timeZone: "UTC",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "UTC",
          stockEnabled: true,
          revision: "site-rev",
          policy: { receipt: "none", checks: [] },
          parties: [],
          places: [
            { id: "A", name: "East" },
            { id: "B", name: "West" },
          ],
          items: [
            {
              id: "cable",
              revision: "v1",
              details: {
                kind: "material",
                name: "Cable",
                home: "A",
                unit: "m",
              },
              rules: { mode: "closed", allowed: [] },
              current: {
                status: "unchecked",
                levels: [{ place: "A", balance: "9007199254740993.000001" }],
              },
            },
            {
              id: "A",
              revision: "v1",
              details: { kind: "place", name: "East" },
              rules: { mode: "closed", allowed: [] },
              current: { status: "unchecked" },
            },
          ],
        },
      };
    },
  );
  await openWorkPage(page);
  await page
    .getByLabel(de ? "Verbrauchsmaterial" : "Consumable", { exact: true })
    .selectOption("cable");
  await expect(
    page.getByRole("button", {
      name: /Sammelausgabe|Sammelrücknahme|multiple items/,
    }),
  ).toHaveCount(0);
  await expect(page.getByText(/9007199254740993.000001 m/)).toHaveCount(2);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button(de ? "Umlagern" : "Move stock").click();
  await page.getByLabel(de ? "Zielort" : "Destination").selectOption("B");
  await page.getByLabel(/(Menge|Quantity) · m/).fill("0,000001");
  await page.getByLabel(de ? "Nacherfassung" : "Late documentation").check();
  await page.getByLabel(/UTC/).fill("2026-12-15T12:15+01:00");
  await page.getByLabel(de ? "Grund" : "Reason").fill("Offline");
  await button(de ? "Vorgang bestätigen" : "Confirm movement").click();
  await button(de ? "Erneut senden" : "Retry").click();
  expect(calls).toHaveLength(2);
  expect(calls[0]).toEqual(calls[1]);
  expect(calls[0]).toMatchObject({
    kind: "relocate",
    late: true,
    occurred: Date.parse("2026-12-15T11:15Z"),
    stock: {
      material: "cable",
      place: "A",
      destination: "B",
      amount: "0.000001",
    },
  });
  await expect(
    page.getByText(de ? "Lokal gespeichert" : "Saved locally", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(de ? "Serverbestätigt" : "Server confirmed", {
      exact: true,
    }),
  ).toHaveCount(0);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(de ? 360 : 320);
});

const tokyoTest = test.extend({ timezoneId: "Asia/Tokyo" });
tokyoTest("offline duty preserves private drafts", async ({ page }) => {
  const context = page.context();
  await page.addInitScript(() => {
    const previews = new Map<string, Blob>();
    Object.assign(window, { previews });
    const create = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (data) => {
      const url = create(data);
      if (data instanceof Blob) previews.set(url, data);
      return url;
    };
    let cameraNumber = 0;
    navigator.mediaDevices.getUserMedia = async () => {
      const color = ++cameraNumber % 2 ? "#55aadd" : "#cc4400";
      const frame = document.createElement("canvas");
      frame.width = 120;
      frame.height = 80;
      const ctx = frame.getContext("2d")!;
      const stream = frame.captureStream(10);
      const timer = setInterval(() => {
        ctx.fillStyle = color;
        ctx.fillRect(0, 0, 120, 80);
        if (!stream.active) clearInterval(timer);
      }, 50);
      return stream;
    };
  });
  let user = 0;
  let session: string | undefined;
  const attempts: unknown[] = [];
  const base = {
    company: "Synthetic company",
    site: "Approved site",
    zone: "Europe/Berlin",
    sources: [
      ...["+02:00", "+01:00"].map((offset, index) => ({
        entry: "clock-" + index,
        version: "version-" + index,
        title: "Gate " + index,
        open: true,
        occurred: "2026-10-25T02:25:00" + offset,
      })),
      {
        entry: "related",
        version: "related-version",
        parent: "clock-1",
        open: false,
        title: "Barrier moved",
        occurred: "2026-10-25T02:26:00+01:00",
      },
      ...["Alarm", "Patrol"].map((original, index) => ({
        entry: "standalone-" + index,
        version: "event-" + index,
        title: "Rounds completed",
        category: { original },
        standalone: true,
        open: false,
        occurred: "2026-10-25T02:24:00+01:00",
      })),
    ],
    notices: [],
  };
  const source = {
    ...base,
    book: "Gate",
    plan: {
      ordinal: 1,
      company: false,
      functionKinds: ["radio"],
      points: [
        {
          label: "Hinge",
          id: "hinge",
          report: { required: false, purpose: "Repair", urgent: true },
          journal: {
            kind: "matter",
            category: "entry",
            version: "first",
            label: "Observation",
          },
          required: true,
          collective: false,
          photo: true,
        },
        {
          label: "Office",
          id: "office",
          required: true,
          collective: true,
          photo: false,
        },
        {
          label: "Radio replacement",
          id: "replacement",
          required: false,
          collective: false,
          photo: false,
          journal: {
            kind: "entry",
            category: "entry",
            version: "first",
            label: "Observation",
          },
        },
        {
          label: "Consumables",
          id: "supplies",
          required: false,
          collective: false,
          photo: false,
          journal: {
            kind: "entry",
            category: "entry",
            version: "first",
            label: "Observation",
          },
        },
      ],
    },
    notices: [
      {
        id: "current",
        text: "Use east gate",
        published: "2026-12-01T04:05:06Z",
      },
    ],
  };
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId: string; record?: { duty?: unknown } },
    ) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "signInOffline") {
        session = "local-" + ++user;
        return { sessionId: session };
      }
      if (method === "prepareOffline" || method === "addListener") return {};
      if (!session || session !== input.sessionId)
        throw new Error("Old session");
      if (method === "signOutOffline") {
        session = undefined;
        return {};
      }
      if (method === "recordOfflineGuardEntry") {
        attempts.push(input.record?.duty);
        if (attempts.length === 1) throw new Error("Synthetic storage failure");
        if (user === 2)
          throw new Error("Synthetic lost bridge response after persistence");
        return { state: "pending" };
      }
      if (method === "offlineLogbook")
        return {
          siteName: "Approved site",
          timeZone: base.zone,
          books: [],
          templates: [],
          entries: [],
          pending: [],
          duty: {
            photos: true,
            stockRevision: user === 1 ? "inventory-revision" : undefined,
            share: user === 1,
            validForMillis: 60000,
            prepared: Date.parse(
              user === 1 ? "2026-10-25T00:25:00Z" : "2026-10-25T01:25:00Z",
            ),
            draft:
              user === 1 && !attempts.length
                ? {
                    book: "gate",
                    decision: "refused",
                    note: "Personal observations",
                    checks: {
                      hinge: {
                        point: {
                          ...source.plan.points[0],
                          report: {
                            required: false,
                            purpose: "Earlier purpose",
                            urgent: true,
                          },
                        },
                        answer: {
                          point: "hinge",
                          state: "exception",
                          collective: false,
                          observation: "Bolt loose",
                          report: true,
                          source: null,
                          photo: null,
                        },
                      },
                      replacement: {
                        point: source.plan.points[2],
                        answer: {
                          point: "replacement",
                          state: "exception",
                          collective: false,
                          observation: "Radio replaced",
                          source: null,
                          photo: null,
                        },
                      },
                      retired: {
                        point: { id: "retired", label: "Retired check" },
                        answer: {
                          point: "retired",
                          state: "skipped",
                          observation: "Access closed",
                        },
                      },
                    },
                  }
                : undefined,
            areas: [
              {
                book: "gate",
                brief: {
                  ...source,
                  stock:
                    user === 1
                      ? {
                          policy: "policy",
                          checks: [
                            "quantity",
                            "identity",
                            "integrity",
                            "number",
                          ],
                          places: [
                            { id: "A", name: "Cabinet A", control: "shared" },
                            { id: "B", name: "Cabinet B", control: "shared" },
                          ],
                          journalBook: "gate",
                          movements: [
                            {
                              id: "local",
                              item: "paper",
                              material: "paper",
                              kind: "consume",
                              from: "A",
                              amount: "2",
                            },
                          ],
                          bookings: [
                            {
                              movement: "movement",
                              item: "spare",
                              book: "gate",
                              entry: "stock-log",
                              version: "original",
                              occurred: "2026-10-25T02:25:00+02:00",
                            },
                          ],
                          units: [
                            {
                              item: "spare",
                              last: "movement",
                              kind: "radio",
                              status: "stored",
                              name: "Site radio",
                              place: "B",
                            },
                            {
                              item: "set",
                              kind: "keyset",
                              status: "stored",
                              name: "Gate set",
                              place: "A",
                              seal: "0017",
                            },
                            {
                              item: "key",
                              kind: "key",
                              status: "contained",
                              name: "Inner key",
                              parent: "set",
                            },
                            {
                              item: "second",
                              kind: "key",
                              status: "contained",
                              name: "Inner spare",
                              parent: "set",
                            },
                            {
                              item: "radio",
                              kind: "radio",
                              status: "personal",
                              name: "F07",
                            },
                            {
                              item: "issued",
                              kind: "key",
                              status: "issued",
                              name: "Outside key",
                            },
                            {
                              item: "paper",
                              name: "Paper",
                              unit: "kg",
                              kind: "material",
                              status: "material",
                              place: "A",
                              balance: "18",
                              last: "local",
                              pending: true,
                              uncertain: true,
                            },
                            {
                              item: "paper",
                              name: "Paper",
                              unit: "kg",
                              kind: "material",
                              status: "material",
                              place: "B",
                              balance: "9",
                            },
                          ],
                        }
                      : undefined,
                },
                revision: "gate-revision",
                provisional:
                  user === 2
                    ? [{ request: "observation", text: "Gate closed" }]
                    : [],
              },
              {
                book: "full",
                brief: { ...base, book: "Dispatch" },
                revision: null,
              },
            ],
            pending:
              (user === 1 && attempts.length === 2) ||
              (user >= 2 && attempts.length === 3)
                ? [
                    {
                      requestId: (
                        attempts.at(-1) as { statement: { requestId: string } }
                      ).statement.requestId,
                      decision: user === 1 ? "refused" : "accepted",
                      state:
                        user === 3
                          ? "withheld"
                          : user === 4
                            ? "rejected"
                            : "pending",
                      site: "Approved site",
                      book: "Gate",
                      reports:
                        user === 1 ? { count: 1, urgent: true } : undefined,
                      photos: user === 1 ? 1 : 0,
                      earliest: Date.parse(
                        user === 1
                          ? "2026-10-25T00:59:59Z"
                          : "2026-10-25T01:26:00Z",
                      ),
                      latest: Date.parse(
                        user === 1
                          ? "2026-10-25T01:00:01Z"
                          : "2026-10-25T01:26:02Z",
                      ),
                      zone: "Europe/Berlin",
                    },
                  ]
                : [],
          },
        };
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Sign in offline").click();
  const prepared = page.getByText(/^Offline data as of/).locator("time");
  await expect(prepared).toHaveAttribute(
    "datetime",
    "2026-10-25T00:25:00.000Z",
  );
  await expect(prepared).toContainText(/2:25.*UTC\+02:00 · Europe\/Berlin/);
  const observations = page.getByLabel("My observations and discrepancies");
  await expect(observations).toHaveValue("Personal observations");
  await expect(
    page.getByRole("group", { name: "Gate 1", exact: true }),
  ).toContainText("Barrier moved");
  await expect(
    page.getByRole("group", { name: "Gate 0", exact: true }),
  ).not.toContainText("Barrier moved");
  await expect(page.getByText(/Alarm · Rounds completed/)).toBeVisible();
  await expect(page.getByText(/Patrol · Rounds completed/)).toBeVisible();
  await expect(
    page.getByText(/Entry details are only available online/),
  ).toBeVisible();
  await expect(button("Show entry details")).toHaveCount(0);
  await expect(page.getByText("Use east gate", { exact: true })).toBeVisible();
  await expect(page.getByText("Uncertain expected stock")).toBeVisible();
  await expect(
    page.getByText(/Provisional expectation. Reconcile stock/),
  ).toBeVisible();
  await expect(page.getByText("Paper · 9 kg")).toBeVisible();
  const scope = page.getByRole("region", {
    name: "Required checks in storage",
  });
  await expect(scope).toContainText(
    "Individual identity · Open 2 / 2 · Site radio",
  );
  await expect(scope).toContainText("Quantity · Open 4 / 4");
  await expect(scope).toContainText("Seal integrity · Open 1 / 1 · Gate set");
  await expect(scope).toContainText("Seal number · Open 1 / 1 · Gate set");
  await expect(scope).not.toContainText(
    /Inner key|Inner spare|F07|Outside key/,
  );
  await page.getByLabel("Inspect stock", { exact: true }).selectOption("set/A");
  await expect(page.getByText("Expected quantity · 2")).toBeVisible();
  await page.getByLabel("Counted amount · pieces").fill("2");
  await expect(scope).toContainText("Quantity · Open 3 / 4");
  await expect(scope).toContainText("Individual identity · Open 2 / 2");
  await expect(scope).toContainText("Function · Open 1 / 1 · Site radio");
  await page.getByLabel("Counted amount · pieces").clear();
  await page
    .getByLabel("Inspect stock", { exact: true })
    .selectOption("spare/B");
  await expect(page.getByText("Function check required")).toBeVisible();
  await page.getByLabel("Function", { exact: true }).selectOption("failed");
  await expect(scope).toContainText("Function · Open 0 / 1");
  await expect(scope).toContainText("Individual identity · Open 2 / 2");
  await expect(
    page.getByText("Discrepancy observed", { exact: true }),
  ).toBeVisible();
  await page
    .getByLabel("Inspect stock", { exact: true })
    .selectOption("paper/A");
  const amount = page.getByLabel("Counted amount · kg");
  await amount.fill("17.5");
  await expect(page.getByLabel("Result for Radio replacement")).toHaveValue(
    "exception",
  );
  await expect(
    page.getByLabel("Observation or reason for Radio replacement"),
  ).toHaveValue("Radio replaced");
  await page
    .getByLabel("Movement already recorded for Radio replacement")
    .selectOption("movement");
  await expect(page.getByText(/Existing movement entry/)).toContainText(
    "Site radio",
  );
  await page.getByLabel("Result for Consumables").selectOption("exception");
  await page
    .getByLabel("Observation or reason for Consumables")
    .fill("Paper used");
  await page
    .getByLabel("Movement already recorded for Consumables")
    .selectOption("local");
  await expect(
    page.getByText(/Match the movement entry after synchronization/),
  ).toContainText(
    "Pending on this device · Paper · Consume · Cabinet A · 2 kg",
  );
  const hinge = page.getByLabel("Result for Hinge");
  await expect(page.getByText("Bolt loose", { exact: true })).toBeVisible();
  await expect(page.getByText("Access closed", { exact: true })).toBeVisible();
  await checkDutyAlerts(
    page,
    "system",
    "Check changed. Review your previous answer.",
    "Check removed. Review and discard your previous answer.",
  );
  await button("Continue editing observation for Hinge").click();
  await expect(hinge).toHaveValue("exception");
  await expect(page.getByLabel("Observation or reason for Hinge")).toHaveValue(
    "Bolt loose",
  );
  await expect(
    page.getByRole("checkbox", { name: "Create a report for Hinge" }),
  ).not.toBeChecked();
  await expect(button("Review declaration")).toBeDisabled();
  await button("Discard answer for Retired check").click();
  await expect(button("Review declaration")).toBeEnabled();
  await page.getByLabel("Observation or reason for Hinge").clear();
  await expect(button("Review declaration")).toBeDisabled();
  await page.getByLabel("Observation or reason for Hinge").fill("Bolt bent");
  await button("Confirm group").click();
  await expect(page.getByText(/Required photo missing/)).toBeVisible();
  await page
    .locator("summary")
    .filter({ hasText: /Photo evidence/ })
    .click();
  await button("Open camera").click();
  await button("Take photo").click();
  const preview = page.getByAltText("Captured photo original");
  await expect(preview).toBeVisible();
  await button("Open camera").click();
  await button("Take photo").click();
  await expect(preview).toHaveCount(2);
  const bytes = (index: number) =>
    preview.nth(index).evaluate(async (img: HTMLImageElement) => {
      const blob = (
        window as unknown as Window & { previews: Map<string, Blob> }
      ).previews.get(img.src)!;
      return new Promise<string>((resolve) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result).split(",")[1]!);
        reader.readAsDataURL(blob);
      });
    });
  const secondBytes = await bytes(1);
  expect(secondBytes).toMatch(/^\/9j/);
  expect(await bytes(0)).not.toBe(secondBytes);
  const assignment = page.getByLabel("Assign photo · Hinge", { exact: true });
  await expect(
    page.getByLabel("Assign photo · Radio replacement", { exact: true }),
  ).toHaveValue("");
  await assignment.selectOption("2");
  await button("Remove attachment 1").click();
  await expect(assignment).toHaveValue("1");
  await expect(preview).toHaveCount(1);
  expect(await bytes(0)).toBe(secondBytes);
  await expect(page.getByText(/Required photo missing/)).toHaveCount(0);
  const share = page.getByRole("checkbox", { name: /Share my entire/ });
  await expect(share).not.toBeChecked();
  await share.check();
  await observations.fill("Personal observations!");
  await expect(share).not.toBeChecked();
  await observations.fill("Personal observations");
  const proposal = page.getByRole("checkbox", {
    name: "Create a report for Hinge",
  });
  await expect(proposal).not.toBeChecked();
  await proposal.check();
  await button("Review declaration").click();
  const overview = page.getByRole("region", { name: "Declaration overview" });
  await expect(overview).toContainText("I refuse to take over duty.");
  await expect(overview).toContainText("Approved site · Gate");
  await expect(overview).toContainText(
    "Server confirmation requires synchronization",
  );
  await expect(overview).toContainText(
    "Checklist · Points 4 · Required points open 0 / 2 · Optional points unchecked 0 · Missing required photos 0 · Discrepancies 3",
  );
  await expect(overview).toContainText(
    "Required checks open 7 / 9 · My observations 2 · Rows needing review 2",
  );
  await expect(overview).toContainText(
    "New entries 0 · New matters 1 · Reports 1",
  );
  await expect(overview).toContainText("No second entry will be created");
  await expect(overview).toContainText("Time-critical");
  await expect(overview).toContainText("Personal observations");
  await expect(page.getByText(/Report pending offline/)).toBeVisible();
  const summary = page.getByRole("heading", { name: "Declaration summary" });
  await expect(summary).toBeFocused();
  await checkDutyAlerts(
    page,
    "system",
    "Discrepancies",
    "Uncertain expected stock",
    "Suggest a report",
    "Logbook entry with open matter",
  );
  for (const offset of ["+02:00", "+01:00"]) {
    const time = page.locator(
      'time[datetime="2026-10-25T02:25:00' + offset + '"]',
    );
    await expect(time).toContainText("UTC" + offset + " · Europe/Berlin");
    await expect(time).toContainText("2:25");
  }
  await button("Back to editing").click();
  await expect(button("Review declaration")).toBeFocused();
  await button("Review declaration").click();
  await expect(summary).toBeFocused();
  await expect(page.getByText(/Posting remains pending offline/)).toBeVisible();
  await expect(preview).toBeVisible();
  await button("Confirm declaration").click();
  await expect(page.getByText(/No local confirmation/)).toBeVisible();
  await expect(page.getByText(/Stored privately/)).toHaveCount(0);
  await button("Confirm declaration").click();
  await expect(page.getByText(/Stored privately/)).toBeVisible();
  expect(attempts).toHaveLength(2);
  expect(attempts[1]).toEqual(attempts[0]);
  const receipt = page
    .getByRole("status")
    .filter({ hasText: "Offline capture interval" });
  await expect(receipt).toBeFocused();
  await expect(receipt).toContainText("Duty takeover refused");
  await expect(receipt).toContainText("Photo evidence · 1");
  await expect(receipt).toContainText(
    "Reports requested in this declaration · 1",
  );
  await expect(receipt).toContainText(
    "Time-critical. Use the designated immediate channel now.",
  );
  await expect(receipt).not.toContainText(/Hinge|Repair|Recipient/);
  await expect(receipt).toContainText("Approved site · Gate");
  await expect(receipt.locator("time").first()).toContainText("UTC+02:00");
  await expect(receipt.locator("time").last()).toContainText("UTC+01:00");
  await expect(receipt).not.toContainText("Personal observations");
  await checkDutyAlerts(page, "system", "Receipt", "Inspection incomplete");
  expect(attempts[0]).not.toHaveProperty("statement.checks.2.journal", "entry");
  expect(attempts[0]).toMatchObject({
    statement: {
      book: "gate",
      note: "Personal observations",
      decision: "refused",
      revision: "gate-revision",
      readings: [
        { item: "spare", place: "B", function: "failed" },
        { item: "paper", place: "A", quantity: "17.5" },
      ],
      checks: [
        {
          point: "hinge",
          state: "exception",
          observation: "Bolt bent",
          report: true,
          journal: "matter",
          photo: "1",
        },
        { point: "office", state: "ok", collective: true },
        {
          point: "replacement",
          state: "exception",
          observation: "Radio replaced",
          movement: "movement",
        },
        {
          point: "supplies",
          state: "exception",
          observation: "Paper used",
          movement: "local",
          journal: "entry",
        },
      ],
    },
    active: ["current"],
    stockRevision: "inventory-revision",
    shared: false,
    observations: [],
    attachments: [
      {
        source: "captured",
        capturedAt: expect.any(String),
        bytes: secondBytes,
      },
    ],
  });
  await observations.fill("Discard this");
  await hinge.selectOption("exception");
  await page
    .locator("summary")
    .filter({ hasText: /Photo evidence/ })
    .click();
  await button("Open camera").click();
  await button("Take photo").click();
  await expect(preview).toBeVisible();
  await assignment.selectOption("1");
  await button("Remove attachment 1").click();
  await expect(page.getByText(/Required photo missing/)).toBeVisible();
  await button("Open camera").click();
  await button("Discard draft").click();
  await expect(page.locator("video")).toHaveCount(0);
  await expect(hinge).toHaveValue("pending");
  await expect(observations).toHaveValue("");
  await observations.fill("Private draft A");
  await button("Sign out").click();
  await button("Sign in offline").click();
  await button("Take over duty").click();
  await expect(
    page.getByText(
      /Personal observations|Private draft A|Stored privately|Cabinet A|Movement sequence unresolved/,
    ),
  ).toHaveCount(0);
  const area = page.getByLabel("Duty area");
  await area.selectOption("full");
  await expect(page.getByText(/exceeds the offline data limit/)).toBeVisible();
  await expect(button("Review declaration")).toHaveCount(0);
  await expect(page.getByText("Gate closed")).toHaveCount(0);
  await area.selectOption("gate");
  await expect(page.getByText("Gate closed")).toBeVisible();
  await expect(prepared).toHaveAttribute(
    "datetime",
    "2026-10-25T01:25:00.000Z",
  );
  await expect(prepared).toContainText(/2:25.*UTC\+01:00 · Europe\/Berlin/);
  await expect(share).toHaveCount(0);
  await expect(hinge).toHaveValue("pending");
  await expect(observations).toHaveValue("");
  await expect(preview).toHaveCount(0);
  await expect(button("Review declaration")).toBeDisabled();
  await observations.fill("Independent observation B");
  await page.getByRole("radio", { name: /I take operational/ }).check();
  await button("Review declaration").click();
  await button("Confirm declaration").click();
  await expect(receipt).toContainText("Duty taken over");
  await expect(receipt).toContainText("Awaiting server confirmation");
  await expect(receipt).not.toContainText(/refused|Photo evidence/);
  await expect(button("Confirm declaration")).toHaveCount(0);
  expect(attempts[2]).toMatchObject({
    statement: { decision: "accepted", note: "Independent observation B" },
    observations: ["observation"],
  });
  expect(attempts).toHaveLength(3);
  for (const [label, status] of [
    ["My duty records in server custody", /Received by the server for review/],
    ["My pending duty records", /Delivery blocked/],
  ] as const) {
    await button("Sign out").click();
    await button("Sign in offline").click();
    await expect(page.getByText(label + " · 1")).toBeVisible();
    await button("Take over duty").click();
    await expect(page.getByText(status)).toBeVisible();
    await expect(
      page.getByText(
        /Independent observation B|Private draft A|Personal observations/,
      ),
    ).toHaveCount(0);
  }
});

for (const language of ["de", "en"]) {
  test(`open duty requirements distinguish optional checks and unavailable evidence (${language})`, async ({
    page,
    context,
    isMobile,
  }) => {
    const de = language === "de";
    if (isMobile) await page.setViewportSize({ width: 320, height: 780 });
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    let signed = false;
    await page.exposeFunction("offlineFixture", (method: string) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: signed ? { sessionId: "own" } : { ready: true },
        };
      if (method === "signInOffline") {
        signed = true;
        return { sessionId: "own" };
      }
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Gate",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        duty: {
          validForMillis: 60000,
          prepared: Date.now(),
          photos: false,
          canDeclare: true,
          stockRevision: "baseline",
          pending: [],
          areas: [
            {
              revision: "area",
              brief: {
                company: "Test",
                site: "Gate",
                zone: "Europe/Berlin",
                sources: [],
                notices: [],
                plan: {
                  ordinal: 1,
                  company: false,
                  functionKinds: ["radio"],
                  points: ["Door", "Window", "Roof"].map((label, i) => ({
                    id: label,
                    label,
                    required: i === 0,
                    collective: false,
                    photo: i === 1,
                    report:
                      i === 0
                        ? { purpose: "Repair", required: true, urgent: false }
                        : undefined,
                  })),
                },
                stock: {
                  policy: "policy",
                  checks: [],
                  places: [{ id: "A", name: "Cabinet" }],
                  units: [
                    {
                      item: "radio",
                      name: "F07",
                      kind: "radio",
                      status: "stored",
                      place: "A",
                    },
                  ],
                },
              },
            },
          ],
        },
      };
    });
    await openWorkPage(page);
    await context.setOffline(true);
    const press = (name: string) =>
      page.getByRole("button", { name, exact: true }).click();
    await press(de ? "Offline anmelden" : "Sign in offline");
    await press(de ? "Dienst übernehmen" : "Take over duty");
    const result = (p: string) =>
      page.getByLabel((de ? "Ergebnis für " : "Result for ") + p);
    const record = async (p: string) => {
      await result(p).selectOption("exception");
      await page
        .getByLabel(
          (de ? "Beobachtung oder Grund bei " : "Observation or reason for ") +
            p,
        )
        .fill("Crack");
    };
    await record("Door");
    await page.getByRole("radio").first().check();
    const review = de ? "Erklärung prüfen" : "Review declaration";
    const edit = de ? "Zurück zur Bearbeitung" : "Back to editing";
    await press(review);
    const overview = page.getByRole("region", {
      name: de ? "Überblick zur Erklärung" : "Declaration overview",
    });
    const warning = de ? "Pflichten offen" : "Requirements remain open";
    await expect(overview).toContainText(warning);
    await expect(overview).toContainText(
      de
        ? "Checkliste · Punkte 3 · Pflichtpunkte offen 0 / 1 · Optionale Punkte ungeprüft 2 · Fehlende Pflichtfotos 0 · Abweichungen 1"
        : "Checklist · Points 3 · Required points open 0 / 1 · Optional points unchecked 2 · Missing required photos 0 · Discrepancies 1",
    );
    await expect(overview).toContainText(
      de
        ? "Bestand · Pflichtprüfungen offen 1 / 1"
        : "Stock · Required checks open 1 / 1",
    );
    await expect(
      page.getByText(
        de ? /Funktion · Offen 1 .*F07/ : /Function · Open 1 .*F07/,
      ),
    ).toBeVisible();
    await expect(
      page.getByText(
        de
          ? /Versandzuständigkeit und Empfangsberechtigung/
          : /Sender and recipient permissions/,
      ),
    ).toBeVisible();
    await checkDutyAlerts(
      page,
      "system",
      de ? "Verbindliche Meldung" : "Mandatory report",
    );
    await press(edit);
    await page
      .getByLabel(de ? "Bestand prüfen" : "Inspect stock", { exact: true })
      .selectOption("radio/A");
    await page
      .getByLabel(de ? "Funktion" : "Function", { exact: true })
      .selectOption("working");
    await press(review);
    await expect(overview).not.toContainText(warning);
    await expect(overview).toContainText(
      de ? "Optionale Punkte ungeprüft 2" : "Optional points unchecked 2",
    );
    await press(edit);
    await record("Window");
    await press(review);
    await expect(overview).toContainText(warning);
    await expect(overview).toContainText(
      de ? "Fehlende Pflichtfotos 1" : "Missing required photos 1",
    );
    await expect(
      page.getByText(
        de
          ? /Pflichtfoto fehlt. Die Aufnahme/
          : /Required photo missing. Capture/,
      ),
    ).toBeVisible();
    await expect(
      page.getByRole("button", {
        name: de ? "Verbindlich bestätigen" : "Confirm declaration",
      }),
    ).toBeEnabled();
  });

  test(`personal duty decision and server review are separate (${language})`, async ({
    page,
    context,
    isMobile,
  }) => {
    const de = language === "de";
    if (isMobile) await page.setViewportSize({ width: 320, height: 780 });
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    const pending = de
      ? "Meine ausstehenden Dienstvorgänge"
      : "My pending duty records";
    const custody = de
      ? "Meine verwahrten Dienstvorgänge"
      : "My duty records in server custody";
    const status = de
      ? "Beim Server zur Klärung eingegangen. Der aktuelle Klärungsstand ist hier nicht verfügbar."
      : "Received by the server for review. The current review status is unavailable here.";
    const local = de
      ? "Persönlich auf diesem Gerät gespeichert. Serverbestätigung steht aus."
      : "Stored privately on this device. Awaiting server confirmation.";
    const orders = de
      ? "Mit dieser Erklärung beauftragte Meldungen"
      : "Reports requested in this declaration";
    const limit = de
      ? "Dieser Beleg bestätigt weder Versand noch Empfang."
      : "This record confirms neither sending nor receipt.";
    const urgent = de
      ? "Zeitkritisch. Jetzt den betrieblichen Sofortweg nutzen."
      : "Time-critical. Use the designated immediate channel now.";
    const receipts = ["accepted", "refused"].map((decision, i) => ({
      decision,
      state: "withheld",
      requestId: "own-" + i,
      // Older custody receipts have no report summary.
      ...(i === 1 && { reports: { count: 1, urgent: true } }),
    }));
    let session: string | undefined;
    let preparations = 0;
    let records = [
      ...receipts,
      {
        decision: "accepted",
        state: "rejected",
        requestId: "own-blocked",
        reports: { count: 2, urgent: false },
      },
      { decision: "notice", state: "pending", requestId: "own-notice" },
    ];
    let prepared = records;
    await page.exposeFunction("offlineFixture", (method: string) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "prepareOffline") {
        prepared = records;
        preparations++;
        return { ready: true };
      }
      if (method === "signInOffline") {
        session = "own-" + preparations;
        return { sessionId: session };
      }
      if (method === "signOutOffline") {
        session = undefined;
        return {};
      }
      if (method === "offlineLogbook")
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          duty: {
            validForMillis: 60000,
            prepared: Date.now(),
            areas: [
              {
                revision: "original",
                brief: {
                  company: "Test",
                  site: "Gate",
                  zone: "Europe/Berlin",
                  sources: [],
                  notices: [],
                },
                provisional: [
                  {
                    request: "local",
                    text: de ? "Tor gesperrt" : "Gate closed",
                  },
                ],
              },
            ],
            canWriteNotice: true,
            pending: prepared,
          },
        };
      return {};
    });
    await openWorkPage(page);
    await context.setOffline(true);
    const button = (name: string) =>
      page.getByRole("button", { name, exact: true });
    const signIn = button(de ? "Offline anmelden" : "Sign in offline");
    const start = button(de ? "Dienst übernehmen" : "Take over duty");
    const connection = await webViewConnection(page);
    async function prepareAgain() {
      await button(de ? "Abmelden" : "Sign out").click();
      await expect(signIn).toBeVisible();
      await expect(page.getByText(orders, { exact: false })).toHaveCount(0);
      await expect(page.getByText(status)).toHaveCount(0);
      await expect(page.getByText(custody, { exact: false })).toHaveCount(0);
      const before = preparations;
      await context.setOffline(false);
      await connection(false);
      await expect.poll(() => preparations).toBeGreaterThan(before);
      await context.setOffline(true);
      await signIn.click();
      await expect(start).toBeVisible();
    }
    await signIn.click();
    await expect(page.getByText(pending + " · 2")).toBeVisible();
    await expect(page.getByText(custody + " · 2")).toBeVisible();
    await start.click();
    const blocked = page.getByRole("group").filter({ hasText: "own-blocked" });
    await expect(blocked).toContainText(orders + " · 2");
    await expect(blocked).toContainText(limit);
    await expect(blocked).not.toContainText(urgent);
    await expect(blocked).toContainText(
      de ? "Übertragung gesperrt" : "Delivery blocked",
    );
    await expect(page.getByText(local, { exact: true })).toHaveCount(1);
    await expect(page.getByText(status, { exact: true })).toHaveCount(2);
    await expect(
      page.getByText(
        de
          ? /kein Bestandsabgleich verfügbar/
          : /Stock comparison is unavailable/,
      ),
    ).toBeVisible();
    await expect(
      page.getByText(
        de ? /keine Fotos aufgenommen/ : /Photo capture is unavailable/,
      ),
    ).toBeVisible();
    await expect(
      page.getByText(de ? /Empfangsberechtigung/ : /recipient permissions/),
    ).toHaveCount(0);
    await checkDutyAlerts(
      page,
      "system",
      pending,
      custody,
      de
        ? "Vorläufig auf diesem Gerät · ohne Serverbestätigung"
        : "Provisional on this device · no server confirmation",
    );
    for (const decision of de
      ? ["Dienst übernommen", "Dienstübernahme verweigert"]
      : ["Duty taken over", "Duty takeover refused"]) {
      const result = page
        .getByRole("group")
        .filter({ hasText: custody })
        .getByText(decision, { exact: true });
      await expect(result).toBeVisible();
      const line = result.locator("..").getByText(status, { exact: true });
      await expect(line).toBeVisible();
      const first = (await result.boundingBox())!;
      expect((await line.boundingBox())!.y).toBeGreaterThanOrEqual(
        first.y + first.height,
      );
    }
    // A later refusal is still pending when its owner opens WORK again.
    records = [
      ...receipts,
      {
        decision: "refused",
        state: "pending",
        requestId: "own-new",
        reports: { count: 1, urgent: true },
      },
    ];
    await prepareAgain();
    await start.click();
    const waiting = page.getByRole("group").filter({ hasText: "own-new" });
    await expect(waiting).toContainText(local);
    await expect(waiting).toContainText(orders + " · 1");
    await expect(waiting).toContainText(limit);
    await expect(waiting).toContainText(urgent);
    // A transfer can complete while the two custody receipts remain.
    // Review decisions never enter the employee's preparation.
    records = receipts;
    for (let pass = 0; pass < 2; pass++) {
      await prepareAgain();
      await expect(page.getByText(custody + " · 2")).toBeVisible();
      await expect(page.getByText(pending, { exact: false })).toHaveCount(0);
      await start.click();
      await expect(page.getByText(status, { exact: true })).toHaveCount(2);
      await expect(
        page.getByText(
          /Serverbestätigung steht aus|server confirmation pending|awaiting server confirmation/i,
        ),
      ).toHaveCount(0);
      const held = page.getByRole("group").filter({ hasText: "own-1" });
      await expect(held).toContainText(orders + " · 1");
      await expect(held).toContainText(limit);
      await expect(held).toContainText(urgent);
      await expect(
        page.getByRole("group").filter({ hasText: "own-0" }),
      ).not.toContainText(orders);
      await expect(
        page.getByText(
          /Versand ausstehend|Pending transmission|Receipt acknowledged|Empfang bestätigt/,
        ),
      ).toHaveCount(0);
      await expect(page.getByText(/own-[01]/)).toHaveCount(2);
    }
    // Only the native closure check removes an exact receipt.
    records = [];
    await prepareAgain();
    await expect(page.getByText(custody, { exact: false })).toHaveCount(0);
    await start.click();
    await expect(page.getByText(status)).toHaveCount(0);
    await expect(page.getByText(/own-[01]/)).toHaveCount(0);
  });
}

test("offline notice writing and duty declaration have independent grants", async ({
  page,
  context,
}) => {
  let signed = false;
  let author = true;
  let elapsed = false;
  let both = false;
  let writingOnly = false;
  let outdated = false;
  let reading: Promise<void> | undefined;
  const submissions: {
    statement: {
      decision: string;
      requestId: string;
      reason?: string;
      target?: string;
      note?: string;
    };
  }[] = [];
  await page.exposeFunction(
    "offlineFixture",
    async (
      method: string,
      input: { record?: { duty: (typeof submissions)[number] } },
    ) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: signed
            ? { sessionId: author ? "writer" : "worker" }
            : { ready: true },
        };
      if (method === "signInOffline") {
        signed = true;
        return { sessionId: author ? "writer" : "worker" };
      }
      if (method === "signOutOffline") {
        signed = false;
        author = false;
        return {};
      }
      if (method === "recordOfflineGuardEntry") {
        submissions.push(input.record!.duty);
        return { state: "pending" };
      }
      if (method === "offlineLogbook") {
        await reading;
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          duty: {
            validForMillis: 60000,
            prepared: Date.now(),
            canDeclare: !author && !writingOnly,
            canWriteNotice: author || both || writingOnly,
            draft:
              author && !submissions.length
                ? {
                    book: null,
                    decision: "notice",
                    target: "current",
                    note: "Independent route",
                    reason: "Private cause",
                    minutes: "25",
                  }
                : undefined,
            areas: [
              {
                revision: "original",
                outdatedNotices: outdated,
                provisional: submissions
                  .slice(0, 3)
                  .flatMap(({ statement: s }, i) => {
                    if (elapsed && i === 0) return [];
                    const lapsed = elapsed && i === 1;
                    return [
                      {
                        request: s.requestId,
                        text: lapsed ? "" : (s.note ?? ""),
                        action: lapsed ? "lapsed" : s.decision,
                        target: s.target,
                        until: i === 2 ? undefined : "2026-10-25T01:25:00.000Z",
                      },
                    ];
                  }),
                brief: {
                  company: "Test",
                  site: "Gate",
                  zone: "Europe/Berlin",
                  sources: [],
                  notices: [{ id: "current", text: "West gate closed" }],
                },
              },
            ],
            pending: author
              ? submissions.map(({ statement: s }) => ({
                  requestId: s.requestId,
                  decision: s.decision,
                  state: "pending",
                }))
              : [],
          },
        };
      }
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  async function enter() {
    await button("Sign in offline").click();
    if (!author) await button("Take over duty").click();
    await expect(
      page.getByText("West gate closed", { exact: true }),
    ).toBeVisible();
  }
  await enter();
  await expect(page.getByLabel("Shared notice for this duty area")).toHaveValue(
    "Independent route",
  );
  await expect(page.getByLabel("Reason")).toHaveValue("Private cause");
  await expect(
    page.getByLabel("Minutes valid from capture", { exact: false }),
  ).toHaveValue("25");
  await expect(button("Confirm notice change")).toHaveCount(0);
  await expect(button("Review notice")).toBeEnabled();
  await checkDutyAlerts(page, "system", "Correct notice");
  await button("Discard draft").click();
  expect(submissions).toHaveLength(0);
  await expect(page.getByRole("radio")).toHaveCount(0);
  await expect(button("Review declaration")).toHaveCount(0);
  await button("Create notice").click();
  await page
    .getByLabel("Shared notice for this duty area")
    .fill("Independent message");
  await expect(page.getByLabel("Reason")).toHaveCount(0);
  const minutes = page.getByLabel("Minutes valid from capture", {
    exact: false,
  });
  await minutes.fill("0");
  await expect(button("Review notice")).toBeDisabled();
  await minutes.fill("1");
  await button("Review notice").click();
  await button("Confirm notice change").click();
  await expect(
    page.getByText("Notice recorded", { exact: true }),
  ).toBeVisible();
  expect(submissions[0]).toMatchObject({
    statement: {
      decision: "notice",
      note: "Independent message",
      minutes: "1",
    },
    shared: false,
    observations: [],
  });
  for (const action of ["Correct notice", "Withdraw notice"]) {
    await button(action).click();
    if (action === "Correct notice") await minutes.fill("1");
    if (action === "Correct notice")
      await page
        .getByLabel("Shared notice for this duty area")
        .fill("Use east gate");
    await expect(button("Review notice")).toBeDisabled();
    await page.getByLabel("Reason").fill("Private reason");
    await button("Review notice").click();
    await expect(page.getByText("Reason · Private reason")).toBeVisible();
    await button("Confirm notice change").click();
    await expect(button("Create notice")).toBeVisible();
  }
  expect(submissions).toHaveLength(3);
  const provisional = "Provisional on this device · no server confirmation";
  await checkDutyAlerts(
    page,
    "system",
    "Receipt",
    "My pending duty records",
    provisional,
  );
  expect(submissions[2]).toMatchObject({
    statement: {
      decision: "withdrawn",
      target: "current",
      reason: "Private reason",
    },
  });
  expect(submissions[1]).toMatchObject({
    statement: {
      decision: "notice",
      target: "current",
      note: "Use east gate",
      reason: "Private reason",
    },
  });
  await button("Sign out").click();
  await enter();
  await expect(button("Create notice")).toHaveCount(0);
  await expect(button("Correct notice")).toHaveCount(0);
  await expect(button("Withdraw notice")).toHaveCount(0);
  await expect(
    page.getByText(/Private reason|Private cause|Independent route/),
  ).toHaveCount(0);
  await expect(page.getByText("Independent message")).toBeVisible();
  await expect(page.getByText("Use east gate")).toBeVisible();
  await expect(page.getByText("Withdrawal", { exact: true })).toBeVisible();
  await expect(page.getByText(/Conflicting changes/)).toBeVisible();
  await expect(
    page.getByText(/validity of the notice above is uncertain/),
  ).toBeVisible();
  await expect(page.getByText(/no server confirmation/)).toHaveCount(2);
  await expect(page.getByRole("radio")).toHaveCount(2);
  const own = page.getByLabel("My observations and discrepancies");
  await checkDutyAlerts(page, "system", provisional);
  await own.fill("Separate B");
  await page.getByRole("radio", { name: /I take operational/ }).check();
  await button("Review declaration").click();
  await checkDutyAlerts(page, "system", provisional);
  const refresh = () =>
    page.evaluate(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
  let finishRead!: () => void;
  reading = new Promise((resolve) => {
    finishRead = resolve;
  });
  await refresh();
  await expect(
    page.getByText("Checking the latest information. Please wait."),
  ).toBeVisible();
  await expect(page.getByText("West gate closed")).toHaveCount(0);
  await expect(button("Confirm declaration")).toHaveCount(0);
  finishRead();
  await expect(page.getByText("West gate closed")).toBeVisible();
  await expect(button("Confirm declaration")).toBeEnabled();
  elapsed = true;
  await refresh();
  await expect(page.getByText(/Correction may have expired/)).toBeVisible();
  await expect(
    page.getByText(/Independent message|Use east gate|Private reason/),
  ).toHaveCount(0);
  await expect(button("Confirm declaration")).toBeDisabled();
  await expect(page.getByText(/Conflicting changes/)).toBeVisible();
  await button("Back to editing").click();
  await expect(own).toHaveValue("Separate B");
  await button("Review declaration").click();
  await button("Confirm declaration").click();
  expect(submissions[3]).toMatchObject({
    statement: { decision: "accepted", note: "Separate B" },
    observations: [
      submissions[1]!.statement.requestId + "/lapsed",
      submissions[2]!.statement.requestId + "/withdrawn",
    ],
  });
  both = true;
  await refresh();
  await own.fill("Still my draft");
  await page.getByRole("radio", { name: /I take operational/ }).check();
  await button("Review declaration").click();
  outdated = true;
  await refresh();
  await expect(page.getByText(/Notices may have changed/)).toBeVisible();
  await expect(button("Confirm declaration")).toBeDisabled();
  await button("Back to editing").click();
  await expect(own).toHaveValue("Still my draft");
  await button("Review declaration").click();
  await button("Confirm declaration").click();
  expect(submissions[4]).toMatchObject({
    outdatedNotices: true,
    statement: { note: "Still my draft" },
  });
  await expect(button("Correct notice")).toHaveCount(0);
  await expect(button("Withdraw notice")).toHaveCount(0);
  outdated = false;
  await refresh();
  await expect(page.getByText(/Notices may have changed/)).toHaveCount(0);
  await button("Create notice").click();
  await page.getByLabel("Shared notice for this duty area").fill("Draft by B");
  await button("Review notice").click();
  both = false;
  await refresh();
  await expect(
    page.getByText(/Permission for this draft has expired/),
  ).toBeVisible();
  await expect(page.getByText("Draft by B")).toHaveCount(0);
  await expect(button("Confirm notice change")).toHaveCount(0);
  await button("Discard draft").click();
  await page.getByRole("radio", { name: /I take operational/ }).check();
  await button("Review declaration").click();
  writingOnly = true;
  await refresh();
  await expect(
    page.getByText(/Permission for this draft has expired/),
  ).toBeVisible();
  await expect(button("Confirm declaration")).toHaveCount(0);
  await button("Discard draft").click();
  await expect(button("Create notice")).toBeEnabled();
  await expect(page.getByRole("radio")).toHaveCount(0);
  expect(submissions).toHaveLength(5);
});

test("offline F07 observations follow custody while material counts stay at their places", async ({
  page,
  context,
}) => {
  let signed = false;
  if (page.viewportSize()!.width < 600)
    await page.setViewportSize({ width: 320, height: 720 });
  const declarations: unknown[] = [];
  const movements: Movement[] = [];
  const attempts: Movement[] = [];
  const origins: (string | undefined)[] = [];
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: {
        record?: { duty?: unknown; movement?: Movement; dutyRevision?: string };
      },
    ) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: signed ? { sessionId: "worker" } : { ready: true },
        };
      if (method === "signInOffline") {
        signed = true;
        return { sessionId: "worker" };
      }
      if (method === "recordOfflineGuardEntry") {
        if (input.record?.movement) {
          attempts.push(input.record.movement);
          origins.push(input.record.dutyRevision);
          if (!movements.some((m) => m.id === input.record!.movement!.id))
            movements.push(input.record.movement);
          if (attempts.length === 1) throw new Error("Local response lost");
        } else declarations.push(input.record!.duty);
        return { state: "pending" };
      }
      const phase = movements.length;
      if (method !== "offlineLogbook") return {};
      return {
        siteName: "Gate",
        timeZone: "Europe/Berlin",
        books: [],
        templates: [],
        entries: [],
        pending: [],
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
          now: 1800000000000,
          validForMillis: 60000,
          zone: "Europe/Berlin",
          revision: "site-rev",
          movementBytes: 62000,
          policy: { receipt: "required", checks: ["identity"] },
          parties: [{ id: "employee", name: "Employee", kind: "employee" }],
          places: ["A", "B"].map((id) => ({ id, name: "Cabinet " + id })),
          items: [
            {
              id: "radio",
              revision: "radio-rev",
              details: { kind: "radio", name: "F07" },
              rules: { mode: "any", allowed: [] },
              current: {
                status: phase === 1 ? "issued" : "stored",
                usable: true,
                condition: "good",
                last: movements.at(-1)?.id ?? "original",
                ...(phase === 1
                  ? { personal: true, loan: movements[0]!.id }
                  : { place: phase ? "B" : "A" }),
              },
            },
          ],
        },
        duty: {
          validForMillis: 60000,
          prepared: Date.now(),
          stockRevision: "stock-" + phase,
          canDeclare: true,
          areas: [
            {
              revision: "area",
              brief: {
                company: "Test",
                site: "Gate",
                zone: "Europe/Berlin",
                sources: [],
                notices: [],
                stock: {
                  policy: "policy",
                  checks: ["identity", "quantity", "condition"],
                  places: ["A", "B"].map((id) => ({
                    id,
                    name: "Cabinet " + id,
                    control: "shared",
                  })),
                  units: [
                    {
                      item: "radio",
                      kind: "radio",
                      name: "F07",
                      last: movements.at(-1)?.id ?? "original",
                      status: phase === 1 ? "personal" : "stored",
                      place: ["A", null, "B"][phase],
                    },
                    ...["A", "B"].map((place) => ({
                      item: "paper",
                      kind: "material",
                      status: "material",
                      name: "Paper",
                      unit: "kg",
                      place,
                      basis: phase === 2 ? "new" : "old",
                      balance: place === "B" ? "5" : phase === 2 ? "11" : "12",
                      last:
                        place === "A" && phase === 2 ? "consume" : "initial",
                    })),
                  ],
                },
              },
            },
          ],
          pending: [],
        },
      };
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const field = (name: string) => page.getByLabel(name, { exact: true });
  const choose = (key: string) => field("Inspect stock").selectOption(key);
  const amount = field("Counted amount · kg");
  const scope = page.getByRole("region", {
    name: "Required checks in storage",
  });
  const changed = page.getByText(/Expectation changed. Recheck/);
  const review = button("Review declaration");
  const check = button("Confirm rechecked observation");
  const move = async (issue: boolean) => {
    await button("Open separate stock movement").click();
    const booking = page.getByRole("region", {
      name: "Separate stock movement",
    });
    const press = (name: string) =>
      booking.getByRole("button", { name, exact: true });
    await press(issue ? "Issue" : "Receive").click();
    if (issue) {
      await booking.getByLabel("Personal assignment").check();
      await booking
        .getByLabel("Recipient", { exact: true })
        .selectOption("employee");
    } else await booking.getByLabel("Actual storage").selectOption("B");
    await booking.getByLabel("Individual identity verified in person").check();
    if (issue) {
      const receipt = booking.getByRole("combobox", {
        name: "Receipt",
        exact: true,
      });
      await expect(receipt.locator("option:checked")).toHaveText(
        "Signature required",
      );
      await receipt.selectOption("unavailable");
      await expect(press("Record")).toBeDisabled();
      await expect(
        booking.getByRole("checkbox", {
          name: "I confirm the actual action or observation.",
          exact: true,
        }),
      ).toHaveCount(0);
      await receipt.selectOption("");
      await expect(press("Record")).toBeDisabled();
      await signReceipt(page);
    }
    await booking
      .getByLabel("I confirm the actual action or observation.")
      .check();
    await press("Record").click();
    if (issue) {
      await expect(booking.getByText(/Retry unchanged/)).toBeVisible();
      await expect(
        booking.getByText(/Saved locally, confirmation pending/),
      ).toHaveCount(0);
      await press("Record").evaluate((b: HTMLButtonElement) => {
        b.click();
        b.click();
      });
      await expect(changed).toBeVisible();
      expect(attempts).toHaveLength(2);
      expect(attempts[1]).toEqual(attempts[0]);
      expect(attempts[0]!.ink).toBeTruthy();
      expect(origins).toEqual(["area", "area"]);
      expect(movements).toHaveLength(1);
    }
    await expect(changed).toBeVisible();
    await expect(
      booking
        .getByRole("status")
        .filter({ hasText: issue ? "Issue · 1" : "Return · 1" }),
    ).toContainText("Saved locally, confirmation pending");
    await button("Back to inspection").click();
    await expect(review).toBeDisabled();
  };
  await button("Sign in offline").click();
  await button("Take over duty").click();
  await page.getByRole("radio", { name: /I take operational/ }).check();
  await field("My observations and discrepancies").fill("Keep this draft");
  await choose("paper/A");
  await amount.fill("12.5");
  await choose("paper/B");
  await amount.fill("5");
  await choose("radio/A");
  await field("Individual identity").selectOption("seen");
  await field("Condition").selectOption("good");
  await field("Function").selectOption("working");
  await field("Counted amount · pieces").fill("1");
  await expect(review).toBeEnabled();
  for (const key of ["radio/", "radio/B"]) {
    await move(key === "radio/");
    const phase = movements.length;
    await expect(field("Inspect stock")).toHaveValue(key);
    await expect(field("Individual identity")).toHaveValue("seen");
    await expect(field("Condition")).toHaveValue("good");
    await expect(field("Function")).toHaveValue("working");
    if (phase === 1) {
      await expect(scope).not.toContainText("F07");
      await expect(
        page.getByText("Count no longer applicable · 1"),
      ).toBeVisible();
    } else {
      await expect(scope).toContainText(
        "Individual identity · Open 1 / 1 · F07",
      );
      await expect(field("Counted amount · pieces")).toHaveValue("");
    }
    await field("Function").selectOption("failed");
    await field("Function").selectOption("working");
    await expect(review).toBeDisabled();
    await check.click();
    if (phase === 2) {
      await expect(changed).not.toContainText("F07");
      await expect(changed).toContainText("Paper · Cabinet A");
      await expect(scope).toContainText("Individual identity · Open 0 / 1");
      await expect(review).toBeDisabled();
      await choose("paper/B");
      await expect(amount).toHaveValue("5");
      await expect(check).toHaveCount(0);
      await choose("paper/A");
      await expect(amount).toHaveValue("12.5");
      await amount.fill("11");
      await check.click();
    }
    await expect(changed).toHaveCount(0);
    await expect(review).toBeEnabled();
  }
  expect(declarations).toHaveLength(0);
  await review.click();
  await button("Confirm declaration").click();
  await expect.poll(() => declarations.length).toBe(1);
  expect(declarations[0]).toMatchObject({
    stockRevision: "stock-2",
    statement: {
      note: "Keep this draft",
      readings: [
        {
          item: "radio",
          place: "B",
          identity: "seen",
          condition: "good",
          function: "working",
        },
        { item: "paper", place: "A", quantity: "11" },
        { item: "paper", place: "B", quantity: "5" },
      ],
    },
  });
  expect(movements).toMatchObject([
    {
      item: "radio",
      kind: "issue",
      personal: true,
      previous: "original",
      person: "employee",
      identity: true,
    },
    {
      item: "radio",
      kind: "return",
      place: "B",
      previous: movements[0]!.id,
      identity: true,
    },
  ]);
});

test("offline private history binds reason, original and amendment without declaration authority", async ({
  page,
  context,
}) => {
  let signed = false;
  let member = "A";
  let inCustody = false;
  const sent: {
    statement: {
      decision: string;
      requestId: string;
      note?: string;
      reason: string;
      target: string;
    };
    head: string;
  }[] = [];
  await page.exposeFunction(
    "offlineFixture",
    (method: string, input: { record?: { duty: (typeof sent)[number] } }) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: signed ? { sessionId: member } : { ready: true },
        };
      if (method === "signInOffline") {
        signed = true;
        return { sessionId: member };
      }
      if (method === "signOutOffline") {
        signed = false;
        member = "B";
        return {};
      }
      if (method === "recordOfflineGuardEntry") {
        sent.push(input.record!.duty);
        return { state: "pending" };
      }
      if (method === "offlineLogbook")
        return {
          siteName: "Gate",
          timeZone: "Europe/Berlin",
          books: [],
          templates: [],
          entries: [],
          pending: [],
          personalDuty:
            member === "A"
              ? {
                  prepared: Date.now(),
                  truncated: true,
                  validForMillis: 60000,
                  rows: ["A1", "A2", "A3"].map((id, i) => ({
                    document: {
                      id,
                      brief: {
                        company: "Test",
                        site: "Gate",
                        book: "Archive",
                        zone: "Europe/Berlin",
                        sources: [],
                        notices: [],
                      },
                      statement: {
                        requestId: id,
                        decision: i === 1 ? "refused" : "accepted",
                        note: "Only A " + id,
                        book: "archive",
                        revision: "original-" + id,
                      },
                      capture:
                        i === 0
                          ? {
                              prepared: "2026-10-25T00:10:00Z",
                              earliest: "2026-10-25T00:20:00Z",
                              latest: "2026-10-25T00:21:00Z",
                              evidence: "offline",
                              provisional: [
                                { request: "local", text: "Gate closed" },
                              ],
                            }
                          : undefined,
                      localTime: "2026-10-25T02:25:00+02:00",
                    },
                    head: "latest-" + id,
                    photos: 0,
                    pending: sent
                      .filter((s) => s.statement.target === id)
                      .map((s) => ({
                        decision: s.statement.decision,
                        requestId: s.statement.requestId,
                        state: inCustody ? "withheld" : "pending",
                      })),
                  })),
                }
              : undefined,
        };
      return {};
    },
  );
  await openWorkPage(page);
  await context.setOffline(true);
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Sign in offline").click();
  await page.getByText("My recent declarations", { exact: true }).click();
  await expect(page.getByText("Only A A1")).toBeVisible();
  await expect(page.getByText(/Only part of your history/)).toBeVisible();
  await expect(button("Take over duty")).toHaveCount(0);
  const receipt = page
    .locator("summary")
    .filter({ hasText: /^Receipt$/ })
    .first();
  await receipt.click();
  await checkDutyAlerts(
    page,
    "system",
    "Provisional observations on this device · awaiting server confirmation at declaration",
  );
  await receipt.click();
  for (const [index, name] of [
    "Supplement",
    "Correction",
    "Cancellation",
  ].entries()) {
    const target = "A" + (index + 1);
    await button(name).first().click();
    await expect(button("Review declaration")).toBeDisabled();
    await page.getByLabel("Reason").fill("Private cause " + target);
    if (index !== 2)
      await page
        .getByLabel("My observations and discrepancies")
        .fill("Private text " + target);
    await button("Review declaration").click();
    await expect(
      page.getByRole("heading", { name: "Review declaration · " + name }),
    ).toBeFocused();
    await button("Confirm amendment").click();
    await expect.poll(() => sent.length).toBe(index + 1);
    expect(sent[index]).toMatchObject({
      head: "latest-" + target,
      shared: false,
      statement: {
        book: "archive",
        revision: "original-" + target,
        target,
        decision: ["supplemented", "corrected", "cancelled"][index],
        reason: "Private cause " + target,
        note: index === 2 ? null : "Private text " + target,
      },
    });
    await expect(page.getByText(/Stored privately on this device/)).toHaveCount(
      index + 1,
    );
  }
  // The status changes without authorizing another edit, even if a stale
  // prepared row still carries its previous amendment head.
  inCustody = true;
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await expect(page.getByText("My duty records in server custody")).toHaveCount(
    3,
  );
  await expect(
    page.getByText(/Further offline changes to this receipt/),
  ).toHaveCount(3);
  await expect(
    page.getByText(/My pending duty records|Awaiting server confirmation/),
  ).toHaveCount(0);
  const history = page
    .locator("details")
    .filter({ has: page.getByText("My recent declarations", { exact: true }) });
  if (
    !(await history.evaluate((element) => (element as HTMLDetailsElement).open))
  ) {
    await page.getByText("My recent declarations", { exact: true }).click();
  }
  await expect(
    page.getByText(/Further offline changes to this receipt/).first(),
  ).toBeVisible();
  for (const action of ["Supplement", "Correction", "Cancellation"]) {
    await expect(button(action)).toHaveCount(0);
  }
  expect(sent).toHaveLength(3);
  await button("Sign out").click();
  await button("Sign in offline").click();
  await expect(
    page.getByText(
      /Only A|Private cause|Private text|My recent declarations|server custody|Further offline changes/,
    ),
  ).toHaveCount(0);
});
for (const language of ["de", "en"]) {
  test(`unresolved custody separates observations, obligations and dated personal assessments (${language})`, async ({
    page,
    context,
    isMobile,
  }) => {
    const l = (de: string, en: string) => (language === "de" ? de : en);
    await page.setViewportSize({ width: isMobile ? 320 : 1280, height: 800 });
    await page.addInitScript(
      (lang) => localStorage.setItem("secpal-language", lang),
      language,
    );
    let signed = false,
      reads = 0;
    let phase: "unknown" | "visible" | "refreshed" = "unknown";
    const prepared = Date.parse("2026-10-25T01:25:00Z");
    const zone = "Europe/Berlin";
    const brief = {
      company: "Test",
      site: "Gate",
      zone,
      sources: [],
      notices: [],
      plan: {
        ordinal: 1,
        company: false,
        functionKinds: ["radio"],
        points: [],
      },
    };
    const radio = {
      item: "radio",
      name: "F07",
      kind: "radio",
      condition: "good",
      status: "stored",
      place: "A",
      usable: true,
    };
    const places = [{ id: "A", name: "Cabinet", control: "shared" }];
    const stock = { policy: "policy", checks: [], places, units: [radio] };
    const bookings: { movement: Movement; dutyRevision: string }[] = [];
    function offlineFixture(
      method: string,
      input: { record: (typeof bookings)[number] },
    ) {
      if (method === "recordOfflineGuardEntry") {
        bookings.push(input.record);
        return { requestId: input.record.movement.id, state: "pending" };
      }
      if (method === "localStatus")
        return {
          id: "endpoint",
          offline: signed ? { sessionId: "own" } : { ready: true },
        };
      if (method === "signInOffline") {
        signed = true;
        return { sessionId: "own" };
      }
      if (method === "signOutOffline") signed = false;
      if (method !== "offlineLogbook") return {};
      reads++;
      const unknown = phase === "unknown";
      const flags =
        phase === "refreshed" ? {} : { pending: true, uncertain: true };
      return {
        siteName: "Gate",
        timeZone: zone,
        books: [],
        templates: [],
        entries: [],
        pending: [],
        personalDuty: {
          prepared,
          validForMillis: 60000,
          rows: [
            { reassess: false, linked: true },
            { reassess: true },
            undefined,
          ].map((assessment, i) => ({
            assessment,
            photos: 0,
            pending: [],
            document: {
              id: "own-" + i,
              brief: {
                ...brief,
                stock: {
                  ...stock,
                  units: [{ ...radio, pending: true, uncertain: true }],
                },
              },
              localTime: "2026-10-25T02:25:00+02:00",
              statement: {
                requestId: "own-" + i,
                decision: "accepted",
                note: "Original " + i,
              },
            },
          })),
        },
        equipment: {
          permissions: 2 ** 41 + 2 ** 42 + 2 ** 43 + 2 ** 44,
          validForMillis: 60000,
          now: prepared + 10000,
          prepared,
          zone,
          revision: "site-rev",
          policy: { receipt: "optional", checks: ["identity"] },
          parties: [{ id: "employee", name: "Employee", kind: "employee" }],
          places,
          items: [
            ...["K1", "K2", "K3"].map((id) => ({
              id,
              revision: "key-rev",
              details: { kind: "key", name: id, home: "A" },
              rules: {
                mode: "any",
                allowed: [],
                ...(id === "K1" && { receipt: "required" }),
              },
              current: {
                status: "stored",
                condition: "good",
                usable: true,
                place: "A",
              },
            })),
            {
              id: "radio",
              revision: "r",
              details: { kind: "radio", name: "F07", home: "A" },
              rules: { mode: "any", allowed: [] },
              pending: phase !== "refreshed",
              current: unknown
                ? { status: "uncertain", condition: "good", usable: false }
                : {
                    status: "issued",
                    personal: true,
                    condition: "good",
                    usable: true,
                  },
            },
          ],
        },
        duty: {
          canDeclare: true,
          prepared,
          validForMillis: 60000,
          stockRevision: phase,
          pending: [],
          areas: [
            {
              revision: "area",
              brief: {
                ...brief,
                stock: {
                  ...stock,
                  units: [
                    {
                      ...radio,
                      ...flags,
                      ...(unknown
                        ? { unresolved: true }
                        : { status: "personal", place: null }),
                    },
                    ...["K1", "K2", "K3"].map((name) => ({
                      ...radio,
                      kind: "key",
                      item: name,
                      name,
                    })),
                  ],
                },
              },
            },
          ],
        },
      };
    }
    await page.exposeFunction("offlineFixture", offlineFixture);
    await openWorkPage(page);
    await context.setOffline(true);
    const button = (name: string) =>
      page.getByRole("button", { name, exact: true });
    const resume = async () => {
      const before = reads;
      await page.evaluate(() =>
        document.dispatchEvent(new Event("visibilitychange")),
      );
      await expect.poll(() => reads).toBeGreaterThan(before);
    };
    await button(l("Offline anmelden", "Sign in offline")).click();
    const history = page.getByText(
      l("Meine letzten Erklärungen", "My recent declarations"),
      { exact: true },
    );
    await history.click();
    const changed = l("Bestand neu bewerten.", "Reassess stock.");
    await expect(page.getByText(changed, { exact: false })).toHaveCount(1);
    await expect(
      page.getByText(l("Zum Datenstand", "No new stock review alert"), {
        exact: false,
      }),
    ).toBeVisible();
    await expect(
      page.getByText(
        l(
          "Nachbewertung des Bestands offline nicht verfügbar.",
          "Stock reassessment unavailable offline.",
        ),
        { exact: false },
      ),
    ).toBeVisible();
    await expect(
      page.getByText(
        l("Bewegungsbezüge geprüft.", "Movement references verified."),
        { exact: false },
      ),
    ).toHaveCount(1);
    await expect(
      page.getByText(/Movement sequence unresolved|Bewegungsfolge ungeklärt/),
    ).toHaveCount(0);
    await history.click();
    await button(l("Dienst übernehmen", "Take over duty")).click();
    const scope = page.getByRole("region", {
      name: l("Pflichtumfang am Verwahrungsort", "Required checks in storage"),
    });
    const expectation = page.getByRole("region", {
      name: l("Dokumentierter Sollbestand", "Recorded stock expectation"),
    });
    const select = page.getByRole("combobox", {
      name: l("Bestand prüfen", "Inspect stock"),
      exact: true,
    });
    const action = button(
      l("Gesonderte Bestandsbuchung öffnen", "Open separate stock movement"),
    );
    const booking = page.getByRole("region", {
      name: l("Gesonderte Bestandsbuchung", "Separate stock movement"),
    });
    const back = button(l("Zurück zur Prüfung", "Back to inspection"));
    // Same employee, storage and checks. Only the item override changes.
    for (const required of [false, true]) {
      await select.selectOption(required ? "K1/A" : "K2/A");
      await action.click();
      const press = (name: string) =>
        booking.getByRole("button", { name, exact: true });
      await press(l("Ausgeben", "Issue")).click();
      const checkbox = (name: string) =>
        booking.getByRole("checkbox", { name, exact: true });
      await checkbox(
        l("Persönliche Überlassung", "Personal assignment"),
      ).check();
      await booking
        .getByRole("combobox", {
          name: l("Empfänger", "Recipient"),
          exact: true,
        })
        .selectOption("employee");
      await checkbox(
        l(
          "Einzelidentität vor Ort geprüft",
          "Individual identity verified in person",
        ),
      ).check();
      const receipt = booking.getByRole("combobox", {
        name: l("Empfangsbestätigung", "Receipt"),
        exact: true,
      });
      const confirmAction = checkbox(
        l(
          "Ich bestätige die tatsächliche Handlung oder Feststellung.",
          "I confirm the actual action or observation.",
        ),
      );
      const record = press(l("Buchen", "Record"));
      if (required) {
        await expect(receipt.locator("option:checked")).toHaveText(
          l("Unterschrift erforderlich", "Signature required"),
        );
        for (const value of ["unavailable", "refused", ""]) {
          await receipt.selectOption(value);
          await expect(confirmAction).toHaveCount(0);
          await expect(record).toBeDisabled();
        }
        await signReceipt(page);
      } else {
        await expect(receipt.locator("option:checked")).toHaveText(
          l("Unterschrift optional", "Optional signature"),
        );
      }
      await confirmAction.check();
      await expect(record).toBeEnabled();
      await press(l("Abbrechen", "Cancel")).click();
      await back.click();
    }
    await select.selectOption("radio/A");
    await expect(select.locator("option:checked")).toHaveText(
      l("F07 · Ungeklärter Verbleib", "F07 · Custody uncertain"),
    );
    await expect(expectation).toContainText(
      l("Soll unsicher 3", "Expected · uncertain 3"),
    );
    await expect(expectation).toContainText(
      l("Letzter Sollort · Cabinet", "Last expected location · Cabinet"),
    );
    await expect(scope).toContainText(l("Funktion (F07)", "Function (F07)"));
    await expect(scope).not.toContainText(
      /Offen 1|Open 1|Keine anwendbare|No applicable/,
    );
    await action.click();
    await expect(booking).toContainText(l("Ausgabe gesperrt", "Issue blocked"));
    await expect(booking).toContainText(
      l(
        "Zuletzt dokumentierter Zustand · Intakt",
        "Last recorded condition · Good",
      ),
    );
    await expect(booking).toContainText("UTC+01:00");
    await expect(booking).not.toContainText(
      /Lokal gespeichert|Serverbestätigt|Saved locally|Server confirmed/,
    );
    await expect(
      booking.getByRole("button", {
        name: l("Ausgeben", "Issue"),
        exact: true,
      }),
    ).toHaveCount(0);
    // A documented finding is a separate action. A competing claim keeps
    // the stock projection uncertain even after a successful local append.
    const beforeFinding = reads;
    const finding = l("Fund", "Finding") + " · 1";
    const localStatus = l(
      "Lokal gespeichert, Bestätigung ausstehend",
      "Saved locally, confirmation pending",
    );
    await booking
      .getByRole("button", {
        name: l("Fund feststellen", "Record finding"),
        exact: true,
      })
      .click();
    await booking
      .getByLabel(l("Tatsächliche Verwahrung", "Actual storage"))
      .selectOption("A");
    await booking
      .getByLabel(
        l(
          "Einzelidentität vor Ort geprüft",
          "Individual identity verified in person",
        ),
      )
      .check();
    await booking
      .getByLabel(
        l(
          "Ich bestätige die tatsächliche Handlung oder Feststellung.",
          "I confirm the actual action or observation.",
        ),
      )
      .check();
    await booking
      .getByRole("button", { name: l("Buchen", "Record"), exact: true })
      .click();
    await expect.poll(() => bookings.length).toBe(1);
    expect(bookings[0]).toMatchObject({
      dutyRevision: "area",
      movement: {
        item: "radio",
        kind: "found",
        place: "A",
        identity: true,
        confirmed: true,
      },
    });
    const findingReceipt = booking
      .getByRole("status")
      .filter({ hasText: finding });
    await expect(findingReceipt).toBeVisible();
    await expect(findingReceipt).toBeFocused();
    expect(reads).toBeGreaterThan(beforeFinding);
    await expect(findingReceipt).toContainText("F07 · radio · " + localStatus);
    await expect(booking).not.toContainText(
      /Rücknahme ·|Receive ·|Return ·|Serverbestätigt|Server confirmed/,
    );
    await expect(booking).toContainText(
      l(
        "Ungeklärter Verbleib · Ausgabe gesperrt",
        "Custody uncertain · Issue blocked",
      ),
    );
    await expect(
      booking.getByRole("button", {
        name: l("Ausgeben", "Issue"),
        exact: true,
      }),
    ).toHaveCount(0);
    await checkDutyAlerts(page, "system");
    await back.click();
    await expect(findingReceipt).toHaveCount(0);
    expect(bookings).toHaveLength(1);
    await page
      .getByRole("combobox", { name: l("Funktion", "Function"), exact: true })
      .selectOption("working");
    await page
      .getByRole("radio", {
        name: l(
          "Ich übernehme die operative Verantwortung mit den dokumentierten Abweichungen.",
          "I take operational responsibility with the documented discrepancies.",
        ),
        exact: true,
      })
      .check();
    await button(l("Erklärung prüfen", "Review declaration")).click();
    const overview = page.getByRole("region", {
      name: l("Überblick zur Erklärung", "Declaration overview"),
    });
    await expect(overview).toContainText(
      l("Pflichten offen", "Requirements remain open"),
    );
    await expect(overview).toContainText(
      l(
        "Pflichtumfang bis zum Bestandsabgleich ungeklärt",
        "Required checks undetermined until reconciliation",
      ),
    );
    await expect(overview).not.toContainText("0 / 0");
    await expect(scope).toContainText("F07");
    await checkDutyAlerts(page, "system");
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
    const confirm = button(l("Verbindlich bestätigen", "Confirm declaration"));
    await resume();
    await expect(confirm).toBeEnabled();
    phase = "visible";
    await resume();
    await expect(
      page.getByText(l("Geänderter Sollbestand", "Changed expected stock"), {
        exact: true,
      }),
    ).toBeVisible();
    await expect(confirm).toBeDisabled();
    await button(l("Zurück zur Bearbeitung", "Back to editing")).click();
    await expect(expectation).toContainText(
      l("Persönlich überlassen · F07", "On personal loan · F07"),
    );
    await expect(scope).not.toContainText("F07");
    phase = "refreshed";
    await resume();
    await expect(expectation).toContainText(l("Soll 3", "Expected 3"));
    await expect(expectation).toContainText(
      l("Persönlich überlassen · F07", "On personal loan · F07"),
    );
    await button(l("Abmelden", "Sign out")).click();
    await expect(page.getByText(/F07|Original 1/)).toHaveCount(0);
    await expect(page.getByText(finding, { exact: true })).toHaveCount(0);
    expect(bookings).toHaveLength(1);
  });
}
