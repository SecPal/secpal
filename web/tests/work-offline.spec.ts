// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";

test("offline guard submits a required original and isolates a late import at handover", async ({
  context,
  page,
}) => {
  let session: string | undefined;
  let signIns = 0;
  const original = {
    type: "application/pdf",
    bytes: Buffer.from("%PDF-1.4 Synthetic offline original\n%%EOF").toString(
      "base64",
    ),
  };
  let releaseImport = () => {};
  const lateImport = new Promise<typeof original>((resolve) => {
    releaseImport = () => resolve(original);
  });
  let imports = 0;
  let submitted:
    | { title: string; attachments?: { source: string; bytes: string }[] }
    | undefined;
  await page.exposeFunction(
    "offlineFixture",
    (
      method: string,
      input: { sessionId?: string; record?: typeof submitted },
    ) => {
      if (method === "localStatus")
        return {
          id: "qualified",
          offline: session ? { sessionId: session } : { ready: true },
        };
      if (method === "prepareOffline") return {};
      if (method === "signInOffline") {
        session = `offline-${++signIns}`;
        return { sessionId: session };
      }
      if (method === "addListener") return {};
      if (!session || input.sessionId !== session)
        throw new Error("Old session");
      if (method === "signOutOffline") session = undefined;
      if (method === "importOfflineGuardOriginal")
        return ++imports === 1 ? original : lateImport;
      if (method === "recordOfflineGuardEntry") submitted = input.record;
      if (method === "offlineLogbook")
        return {
          siteName: "Synthetic approved site",
          timeZone: "Europe/Berlin",
          attachments: true,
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
              ? [{ requestId: "pending", state: "pending" }]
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
  await openWorkPage(page);
  await context.setOffline(true);
  const signIn = page.getByRole("button", { name: "Sign in offline" });
  const event = page.getByRole("textbox", { name: "Event", exact: true });
  await signIn.click();
  await expect(page.getByText("Synthetic approved site")).toBeVisible();
  await event.fill("Submitted ordinary entry");
  const save = page.getByRole("button", { name: "Save on this device" });
  const choose = page.getByRole("button", { name: "Choose files" });
  const draftOriginal = page.getByText("Imported PDF original");
  await expect(save).toBeDisabled();
  await choose.click();
  await expect(draftOriginal).toBeVisible();
  await save.click();
  await expect(
    page.getByText("Saved on this device. Waiting for server confirmation."),
  ).toBeVisible();
  await event.fill("Private unsubmitted draft");
  await choose.click();
  await expect.poll(() => imports).toBe(2);
  await page.getByRole("button", { name: "Sign out" }).click();
  await signIn.click();
  await expect(event).toHaveValue("");
  releaseImport();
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
              "signInOffline",
              "offlineLogbook",
              "importOfflineGuardOriginal",
              "recordOfflineGuardEntry",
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
      nativePromise(_plugin: string, method: string, input: unknown) {
        const fixture = (
          window as unknown as {
            offlineFixture: (
              method: string,
              input: unknown,
            ) => Promise<unknown>;
          }
        ).offlineFixture;
        return fixture(method, input);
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
