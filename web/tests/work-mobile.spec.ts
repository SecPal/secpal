// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { resolve } from "node:path";
import { expect, test } from "@playwright/test";

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, resolve: release };
}

test("native WORK discards tenant and site state when the session changes", async ({
  page,
}) => {
  const tenant = {
    membershipId: "member-a",
    legalName: "First company",
    approval: "approved",
  };
  const other = {
    membershipId: "member-b",
    legalName: "Second company",
    approval: "approved",
  };
  let sessionId: string | null = "original";
  let nextSession = "renewed";
  let selected = "";
  let failure: "401" | "work_unavailable" | undefined;
  let delaySelection = false;
  let delaySite = false;
  const delayed = deferred();
  const handled = deferred();
  const delayedSite = deferred();
  const siteStarted = deferred();
  const guardPermissions = 2 ** 24 + 2 ** 25;
  const calls: {
    method: string;
    session?: string;
    membership?: string;
    offset?: number;
  }[] = [];

  // Only the native bridge boundary is substituted. Playwright loads the
  // packaged UI and exercises its real React and TanStack Query state.
  await page.exposeFunction(
    "workFixture",
    async (
      method: string,
      input?: {
        sessionId: string;
        membershipId?: string;
        offset?: number;
        operation?: string;
      },
    ) => {
      calls.push({
        method,
        session: input?.sessionId,
        membership: input?.membershipId,
        offset: input?.offset,
      });
      if (method === "localStatus")
        return {
          id: "endpoint",
          fingerprint: "fingerprint",
          signedIn: sessionId !== null,
          sessionId,
        };
      if (method === "signIn") {
        sessionId = nextSession;
        selected = "";
        return;
      }
      if (sessionId === null || input?.sessionId !== sessionId)
        return { error: "401" };
      if (method === "status") {
        if (failure === "401") sessionId = null;
        if (failure) return { error: failure };
        return {
          tenants:
            sessionId === "different-employee" ? [other] : [tenant, other],
        };
      }
      if (method === "signOut") {
        sessionId = null;
        selected = "";
        return;
      }
      if (method === "selectTenant") {
        if (delaySelection) {
          handled.resolve();
          await delayed.promise;
        } else {
          selected = input?.membershipId ?? "";
        }
        return;
      }
      if (input?.membershipId !== selected) return { error: "403" };
      const name =
        selected === tenant.membershipId ? "First site" : "Second site";
      if (method === "sites")
        return {
          sites: [{ id: `${selected}-site`, name, city: "Berlin" }],
          hasMore: !input?.offset,
        };
      if (method === "site") {
        if (delaySite) {
          siteStarted.resolve();
          await delayedSite.promise;
        }
        return {
          site: {
            name,
            address: {
              street: "Fixture street",
              postalCode: "12345",
              city: "Berlin",
            },
          },
          summary: { customerName: "Synthetic customer" },
          permissions: guardPermissions,
        };
      }
      if (method === "guard" && input?.operation === "setup")
        return {
          permissions: guardPermissions,
          companyPermissions: 0,
          membershipId: selected,
          books: [{ id: "general", general: true, archived: false }],
          templates: [
            {
              categoryId: "fixture-category",
              version: "fixture-template",
              enabled: true,
              confidentialDefault: false,
              form: { label: { original: "Synthetic category" }, fields: [] },
            },
          ],
        };
      if (method === "guard" && input?.operation === "query")
        return { entries: [], next: null };
      throw new Error(`Unexpected operation ${method}`);
    },
  );
  await page.addInitScript(() => {
    Object.assign(window, {
      androidBridge: {},
      Capacitor: {
        PluginHeaders: [
          {
            name: "WorkEndpoint",
            methods: [
              "localStatus",
              "signIn",
              "signOut",
              "status",
              "selectTenant",
              "sites",
              "site",
              "guard",
            ].map((name) => ({ name, rtype: "promise" })),
          },
        ],
        async nativePromise(_plugin: string, method: string, input: unknown) {
          const workFixture = (
            window as unknown as {
              workFixture: (
                method: string,
                input: unknown,
              ) => Promise<{ error?: string } | undefined>;
            }
          ).workFixture;
          const result = await workFixture(method, input);
          if (result?.error)
            throw Object.assign(new Error("Native request denied"), {
              code: result.error,
            });
          return result;
        },
      },
    });
  });
  await page.route("https://work-mobile.test/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({
      path: resolve("dist-work", path === "/" ? "index.html" : `.${path}`),
    });
  });
  await page.clock.install();
  await page.goto("https://work-mobile.test/");
  const company = page.getByLabel("Organization");
  const firstSite = page.getByRole("button", { name: "First site · Berlin" });
  await company.selectOption("member-a");
  await page.getByRole("button", { name: "More sites" }).click();
  await firstSite.click();
  await expect(page.getByRole("heading", { name: "First site" })).toBeVisible();
  const record = page.getByRole("tab", { name: "Record an event" });
  const draft = page.getByLabel("Short description");
  await record.click();
  await draft.fill("Unsent original draft");
  const category = page.getByLabel("Event category");
  const original = page.getByText("prior-session-original.pdf", {
    exact: true,
  });
  await category.selectOption("fixture-category");
  await page.locator('input[type="file"]').setInputFiles({
    name: "prior-session-original.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.4 Synthetic unsent file"),
  });
  await expect(original).toBeVisible();

  failure = "work_unavailable";
  await page.getByRole("button", { name: "Refresh approval status" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(draft).toHaveCount(0);
  await expect(original).toHaveCount(0);
  failure = undefined;
  await page.getByRole("button", { name: "Refresh approval status" }).click();
  await expect(company).toHaveValue("member-a");
  await expect(page.getByRole("heading", { name: "First site" })).toBeVisible();
  await expect(draft).toHaveValue("Unsent original draft");
  await expect(original).toBeVisible();

  failure = "401";
  await page.clock.fastForward(16_000);
  const signIn = page.getByRole("button", { name: "Sign in with a passkey" });
  await expect(signIn).toBeVisible();
  await expect(original).toHaveCount(0);
  await expect(page.getByText("Fixture street", { exact: false })).toHaveCount(
    0,
  );
  failure = undefined;
  await signIn.click();
  await expect(company).toHaveValue("");
  expect(
    calls.some(
      ({ session, method }) => session === "renewed" && method === "sites",
    ),
  ).toBe(false);
  await company.selectOption("member-a");
  await expect(firstSite).toBeVisible();
  expect(calls).toContainEqual({
    method: "sites",
    session: "renewed",
    membership: "member-a",
    offset: 0,
  });
  await firstSite.click();
  await record.click();
  await expect(draft).toHaveValue("");
  await category.selectOption("fixture-category");
  await expect(original).toHaveCount(0);
  await company.selectOption("member-b");
  await expect(
    page.getByRole("button", { name: "Second site · Berlin" }),
  ).toBeVisible();
  await company.selectOption("member-a");
  await expect(firstSite).toBeVisible();

  delaySite = true;
  await firstSite.click();
  await siteStarted.promise;
  delaySelection = true;
  await company.selectOption("member-b");
  await handled.promise;
  await page.getByRole("button", { name: "Sign out" }).click();
  nextSession = "different-employee";
  await signIn.click();
  await expect(company).toHaveValue("");
  await expect(company.locator("option")).toHaveCount(2);
  delayed.resolve();
  delayedSite.resolve();
  await expect(company).toHaveValue("");
  await expect(page.getByRole("heading", { name: "First site" })).toHaveCount(
    0,
  );
  await expect(firstSite).toHaveCount(0);
  expect(
    calls.some(
      ({ session, method }) =>
        session === "different-employee" && method === "sites",
    ),
  ).toBe(false);
  delaySelection = false;
  delaySite = false;
  await company.selectOption("member-b");
  await expect(
    page.getByRole("button", { name: "Second site · Berlin" }),
  ).toBeVisible();
});
