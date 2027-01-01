// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { resolve } from "node:path";
import { deflateSync } from "node:zlib";
import { expect, test } from "@playwright/test";
import { webViewConnection } from "./work-connection";

test.use({
  launchOptions: {
    args: [
      "--use-fake-device-for-media-stream",
      "--use-fake-ui-for-media-stream",
    ],
  },
});

declare global {
  interface Window {
    receiptStopped: (event: { attempt: string }) => void;
    attachmentFixture: {
      holdPhoto: boolean;
      holdUpload: boolean;
      photoEncoded?: () => void;
      uploadEncoded?: () => void;
      revoked: string[];
      foreground: (visible: boolean) => void;
    };
  }
}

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
  const currentRequest = "b97a1d27-3e80-4b2b-a60a-ec12b8678676";
  let personnelOnly = true;
  let issued = false;
  let released = false;
  let stale = false;
  const changes: unknown[] = [];
  let activeView: string | undefined;
  let uploads = 0;
  let failure: "401" | "work_unavailable" | undefined;
  let delaySelection = false;
  let delaySite = false;
  const delayed = deferred();
  const handled = deferred();
  const delayedSite = deferred();
  const siteStarted = deferred();
  const guardPermissions = 2 ** 24 + 2 ** 25 + 2 ** 35 + 2 ** 41 + 2 ** 42;
  type Receipt = { action: string; attempt: string; assertion?: unknown };
  const receipts: Receipt[] = [];
  const declarations: unknown[] = [];
  const brief = {
    company: tenant.legalName,
    site: "First site",
    book: "General",
    zone: "Europe/Berlin",
    sources: [],
  };
  let initialNotice = true;
  let disconnected = false;
  const transitions: unknown[] = [];
  const expireResponse = deferred();
  const resumeResponse = deferred();
  let resumed = false;
  let rejectKey = true;
  let loseAnswer = true;
  const previewStarted = deferred();
  const previewResponse = deferred();
  const pageRequests: unknown[] = [];
  const exports: unknown[] = [];
  let unavailable = false;
  let revoked = false;
  const content = { title: "Synthetic evidence", answers: {} };
  const time = "2026-12-01T04:05:06Z";
  const entry = {
    id: "fixture-entry",
    bookId: "general",
    version: "fixture-event",
    edition: "recorded",
    change: "recorded",
    occurredAt: time,
    receivedAt: time,
    creatorMembership: tenant.membershipId,
    own: true,
    content,
    form: { label: { original: "Synthetic category" }, fields: [] },
  };
  const calls: {
    method: string;
    session?: string;
    membership?: string;
    offset?: number;
  }[] = [];

  let binding = "endpoint";
  let retry = false;
  const replacements: string[] = [];
  // Only the native bridge boundary is substituted. Playwright loads the
  // packaged UI and exercises its real React and TanStack Query state.
  await page.exposeFunction(
    "workFixture",
    async (
      method: string,
      input?: {
        sessionId: string;
        endpoint?: string;
        membershipId?: string;
        offset?: number;
        cursor?: string;
        reference?: string;
        requestId?: string;
        action?: string;
        operation?: string;
        body?: Receipt;
        viewId?: string;
        dutyDraft?: unknown;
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
          id: binding,
          enrollmentPending: retry,
          fingerprint: "fingerprint",
          noDefaultNetwork: disconnected,
          offline: disconnected ? { ready: true } : undefined,
          signedIn: sessionId !== null,
          sessionId,
        };
      if (method === "signInOffline") {
        transitions.push(input?.dutyDraft);
        return { error: "offline_authorization" };
      }
      if (method === "replaceEndpoint") {
        replacements.push(input?.endpoint ?? "");
        if (!retry) {
          retry = true;
          return { error: "work_unavailable" };
        }
        retry = false;
        binding = "replacement";
        return { id: binding, fingerprint: "new" };
      }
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
          qualificationRequests: personnelOnly,
          qualificationUse: personnelOnly,
          tenants:
            sessionId === "different-employee" ? [other] : [tenant, other],
        };
      }
      if (method === "signOut") {
        sessionId = null;
        selected = "";
        return;
      }
      if (method === "closeGuardView") {
        if (input?.viewId === activeView) activeView = undefined;
        return;
      }
      if (method === "selectTenant") {
        activeView = undefined;
        if (delaySelection) {
          handled.resolve();
          await delayed.promise;
        } else {
          selected = input?.membershipId ?? "";
        }
        return;
      }
      if (input?.membershipId !== selected) return { error: "403" };
      if (method === "openGuardView") {
        activeView = input?.viewId;
        return;
      }
      if (method === "guard" && (!activeView || input?.viewId !== activeView))
        return { error: "403" };
      if (
        method === "guard" &&
        input?.operation === "entries-with-attachments"
      ) {
        ++uploads;
        return { error: "work_unavailable" };
      }
      const name =
        selected === tenant.membershipId ? "First site" : "Second site";
      if (method === "qualificationRequests") {
        const revision = released ? "released" : "accepted";
        if (input?.action === "inspect") {
          if (input.requestId === "previous-request")
            return {
              requestId: input.requestId,
              revision: "previous",
              viewId: "previous-view",
              pageCount: 3,
              deleteAt: "2030-01-01T22:30:00Z",
              released: true,
              pdf: false,
            };
          if (input.requestId !== currentRequest) return { error: "404" };
          return {
            requestId: input.requestId,
            revision,
            viewId: "accepted-view",
            pageCount: 2,
            deleteAt: "2030-01-01T22:30:00Z",
            released,
            pdf: released,
          };
        }
        const use = input?.action === "uses";
        if (!use && input?.action !== "list") {
          if (input?.action === "release" || input?.action === "revoke") {
            if (stale) return { error: "409" };
            released = input.action === "release";
            changes.push(input);
            return {};
          }
          changes.push(input);
          issued = input?.action === "issue";
          return {};
        }
        if (
          (input?.reference && input.reference !== "A-10") ||
          (input?.requestId &&
            (input.requestId !== currentRequest || input.cursor))
        )
          return { choices: [], next: null };
        if (use && input?.cursor === "empty")
          return { choices: [], next: "current" };
        const previous = use && !input?.cursor && !input?.requestId;
        return {
          choices: [
            {
              employeeId: "employee",
              reference: "A-10",
              givenName: "Ada",
              familyName: "Test",
              startsOn: previous ? "2025-01-01" : "2026-01-01",
              endsBefore: previous ? "2026-01-01" : null,
              qualificationId: "qualification",
              title: "First aid",
              issuer: "School",
              revision: previous
                ? "previous"
                : use
                  ? revision
                  : issued
                    ? "active"
                    : "fresh",
              requestId: previous
                ? "previous-request"
                : use
                  ? currentRequest
                  : issued
                    ? "request"
                    : null,
              deleteAt: issued ? "2030-01-01T22:30:00Z" : null,
            },
          ],
          next: previous ? "empty" : null,
        };
      }
      if (method === "sites" && personnelOnly) return { error: "403" };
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
          dutyPermissions: 7,
        };
      }
      if (method === "guard" && input?.operation === "equipment")
        return {
          now: Date.now(),
          zone: "Europe/Berlin",
          permissions: guardPermissions,
          revision: "site-rev",
          policy: { receipt: "passkey", checks: [] },
          parties: [{ id: "employee", kind: "employee", name: "Recipient" }],
          places: [{ id: "place", name: "Office" }],
          items: [
            {
              id: "key",
              details: { kind: "key", name: "Blue" },
              rules: { mode: "any", allowed: [] },
              revision: "rev",
              current: {
                status: "stored",
                condition: "good",
                usable: true,
                place: "place",
              },
            },
          ],
        };
      if (method === "guard" && input?.operation === "equipment-receipt") {
        const body = input.body!;
        receipts.push(body);
        if (body.action === "begin")
          return { declaration: "Personal declaration for Blue" };
        if (body.action === "assert" && rejectKey) {
          rejectKey = false;
          return { error: "receipt_key" };
        }
        if (body.action === "finish") {
          if (loseAnswer) {
            loseAnswer = false;
            return { error: "work_unavailable" };
          }
          return { state: "accepted" };
        }
        return {};
      }
      if (method === "guard" && input?.operation === "setup")
        return {
          permissions: guardPermissions,
          companyPermissions: 0,
          attachmentFormats: ["image/jpeg", "image/png"],
          dutyPermissions: 7,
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
      if (method === "guard" && input?.operation === "duty-view") {
        if (initialNotice) {
          initialNotice = false;
          return {
            brief: {
              ...brief,
              notices: [
                {
                  id: "notice",
                  text: "Change gates",
                  published: time,
                  until: "2026-12-01T04:05:08Z",
                },
              ],
            },
            asOf: time,
            history: [],
            revision: "notice",
          };
        }
        await expireResponse.promise;
        if (resumed) await resumeResponse.promise;
        return {
          brief: {
            ...brief,
            notices: [{ id: "stable", text: "South gate", published: time }],
          },
          asOf: "2026-12-01T04:05:08Z",
          history: [
            {
              brief: {
                ...brief,
                notices: [
                  {
                    id: "notice",
                    text: "Change gates",
                    published: time,
                    until: "2026-12-01T04:05:08Z",
                  },
                ],
              },
              localTime: time,
              id: "prior",
              statement: { decision: "accepted" },
            },
          ],
          revision: "current",
        };
      }
      if (method === "guard" && input?.operation === "duty") {
        declarations.push(input.body);
        if (declarations.length === 1) return { error: "work_unavailable" };
        return {
          brief,
          id: "synthetic-receipt",
          localTime: time,
          statement: input.body,
        };
      }
      if (method === "guard" && input?.operation === "query")
        return { entries: [entry], next: null };
      if (method === "guard" && input?.operation === "history")
        return {
          changes: [
            {
              version: entry.version,
              kind: "recorded",
              actor: "Synthetic guard",
              occurredAt: time,
              receivedAt: time,
              content,
              attachments: [
                {
                  id: "fixture-original",
                  type: "image/jpeg",
                  source: "imported",
                },
                { id: "pages", type: "application/pdf", source: "imported" },
                { id: "still", type: "image/png", source: "imported" },
              ],
            },
          ],
          next: null,
        };
      if (method === "guard" && input?.operation === "attachment-page") {
        pageRequests.push(input.body);
        previewStarted.resolve();
        await previewResponse.promise;
        const { page, attachmentId } = input.body as unknown as {
          page: number;
          attachmentId: string;
        };
        return {
          page,
          pageCount: attachmentId === "pages" ? 2 : 1,
          width: 2,
          height: 1,
          bytes: deflateSync(
            Buffer.from(unavailable ? [1] : [page, 20, 30, 40, 50, 60]),
          ).toString("base64"),
        };
      }
      if (method === "guard" && input?.operation === "attachment-access")
        return revoked ? { error: "403" } : {};
      if (method === "exportGuardAttachment") {
        exports.push(input);
        return;
      }
      throw new Error(`Unexpected operation ${method}`);
    },
  );
  await page.addInitScript(() => {
    const toBlob = HTMLCanvasElement.prototype.toBlob;
    const encode = FileReader.prototype.readAsDataURL;
    const revoke = URL.revokeObjectURL;
    const attachmentFixture = {
      holdPhoto: false,
      holdUpload: false,
      photoEncoded: undefined as (() => void) | undefined,
      uploadEncoded: undefined as (() => void) | undefined,
      revoked: [] as string[],
      foreground(visible: boolean) {
        Object.defineProperty(document, "hidden", {
          configurable: true,
          value: !visible,
        });
        document.dispatchEvent(new Event("visibilitychange"));
      },
    };
    window.attachmentFixture = attachmentFixture;
    HTMLCanvasElement.prototype.toBlob = function (callback, type, quality) {
      toBlob.call(
        this,
        (blob) => {
          if (attachmentFixture.holdPhoto)
            attachmentFixture.photoEncoded = () => callback(blob);
          else callback(blob);
        },
        type,
        quality,
      );
    };
    FileReader.prototype.readAsDataURL = function (blob) {
      if (attachmentFixture.holdUpload)
        attachmentFixture.uploadEncoded = () => encode.call(this, blob);
      else encode.call(this, blob);
    };
    URL.revokeObjectURL = (url) => {
      attachmentFixture.revoked.push(url);
      revoke(url);
    };
    Object.assign(window, {
      androidBridge: {},
      Capacitor: {
        PluginHeaders: [
          {
            name: "WorkEndpoint",
            methods: [
              { name: "addListener", rtype: "callback" },
              ...[
                "localStatus",
                "replaceEndpoint",
                "signIn",
                "signInOffline",
                "signOut",
                "status",
                "selectTenant",
                "qualificationRequests",
                "sites",
                "site",
                "guard",
                "openGuardView",
                "closeGuardView",
                "exportGuardAttachment",
                "removeListener",
              ].map((name) => ({ name, rtype: "promise" })),
            ],
          },
        ],
        nativeCallback(
          _plugin: string,
          _method: string,
          input: { eventName: string },
          callback: Window["receiptStopped"],
        ) {
          if (input.eventName === "receiptStopped")
            window.receiptStopped = callback;
          return input.eventName;
        },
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
  const connection = await webViewConnection(page);
  await connection(false);
  await page.clock.install();
  await page.goto("https://work-mobile.test/");
  const company = page.getByLabel("Organization");
  const firstSite = page.getByRole("button", { name: "First site · Berlin" });
  const replace = page.getByRole("button", {
    name: "Replace device registration",
  });
  await expect(company).toBeVisible();
  await expect(replace).toHaveCount(0);
  await page.evaluate(() => localStorage.setItem("secpal-language", "de"));
  await page.reload();
  await page.getByLabel("Unternehmen").selectOption("member-a");
  await page
    .getByRole("button", { name: "Qualifikationsnachweise anfordern" })
    .click();
  await page.getByLabel("Genaue Personalreferenz").fill("A-1");
  await page.getByRole("button", { name: "Filter anwenden" }).click();
  await expect(page.getByText(/Keine passenden Einträge/)).toBeVisible();
  await page.getByRole("button", { name: "Alle anzeigen" }).click();
  await expect(
    page.getByLabel("Beschäftigung und Qualifikation"),
  ).toBeVisible();
  await page.evaluate(() => localStorage.setItem("secpal-language", "en"));
  await page.reload();
  await company.selectOption("member-a");
  await page
    .getByRole("button", { name: "Manage qualification requests" })
    .click();
  const choice = page.getByLabel("Employment and qualification");
  const reference = page.getByLabel("Exact personnel reference");
  const request = page.getByLabel("Request ID (optional)");
  const apply = page.getByRole("button", { name: "Apply filter" });
  await choice.selectOption("fresh");
  await reference.fill("A-10");
  await expect(choice).toHaveCount(0);
  await apply.click();
  await choice.selectOption("fresh");
  await expect(page.getByText("A-10 · Ada Test")).toBeVisible();
  await expect(page.getByText("First aid School")).toBeVisible();
  const issue = page.getByRole("button", { name: "Request document" });
  await expect(issue).toBeDisabled();
  await page
    .getByLabel("Submission and deletion deadline (UTC)")
    .fill("2030-01-01T22:30");
  await issue.click();
  await expect(page.getByText("Document requested.")).toBeVisible();
  await choice.selectOption("active");
  await page.getByRole("button", { name: "Withdraw request" }).click();
  await expect(page.getByText(/Request withdrawn\./)).toBeVisible();
  const target = {
    sessionId: "original",
    membershipId: "member-a",
    employeeId: "employee",
    qualificationId: "qualification",
  };
  expect(changes).toEqual([
    {
      ...target,
      action: "issue",
      revision: "fresh",
      deleteAt: "2030-01-01T22:30:00Z",
    },
    { ...target, action: "withdraw", revision: "active", requestId: "request" },
  ]);
  await page.getByRole("button", { name: "Close requests" }).click();
  await page.getByRole("button", { name: "Manage document use" }).click();
  const accepted = page.getByLabel("Accepted qualification document");
  await expect(reference).toHaveValue("");
  await accepted.selectOption("previous");
  await expect(page.getByText("Accepted version: previous-view")).toBeVisible();
  const next = page.getByRole("button", { name: "Next", exact: true });
  const empty = page.getByText("No eligible accepted documents on this page.");
  await next.click();
  await expect(empty).toBeVisible();
  await expect(page.getByText(/previous-view/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke use" })).toHaveCount(0);
  await page.getByRole("button", { name: "Previous", exact: true }).click();
  await expect(accepted).toHaveValue("");
  await next.click();
  await expect(empty).toBeVisible();
  await next.click();
  await accepted.selectOption("accepted");
  await expect(page.getByText("Accepted version: accepted-view")).toBeVisible();
  await expect(page.getByText(/Pages: 2/)).toBeVisible();
  await request.fill(currentRequest);
  await expect(page.getByText(/accepted-view/)).toHaveCount(0);
  await apply.click();
  await expect(page.getByText(/Enter the personnel reference/)).toBeVisible();
  await reference.fill("A-10");
  await apply.click();
  await accepted.selectOption("accepted");
  await expect(page.getByRole("button", { name: "Previous" })).toHaveCount(0);
  await expect(page.getByText("Accepted version: accepted-view")).toBeVisible();
  const release = page.getByRole("button", {
    name: "Grant use to the submitter",
  });
  const source = page.getByLabel(/I checked separately/);
  const words = page.getByLabel("Allow text, search and copying");
  const pdfUse = page.getByLabel("Also allow PDF export");
  await expect(release).toBeDisabled();
  await expect(pdfUse).toBeDisabled();
  await words.check();
  await source.check();
  await pdfUse.check();
  await expect(source).not.toBeChecked();
  await expect(release).toBeDisabled();
  await source.check();
  await release.click();
  await expect(page.getByText("Use granted.")).toBeVisible();
  await accepted.selectOption("released");
  await expect(source).toHaveCount(0);
  await page.getByRole("button", { name: "Revoke use" }).click();
  await expect(page.getByText("Use revoked.")).toBeVisible();
  expect(changes.slice(2)).toEqual([
    {
      ...target,
      action: "release",
      requestId: currentRequest,
      revision: "accepted",
      viewId: "accepted-view",
      sourceChecked: true,
      words: true,
      pdf: true,
    },
    {
      ...target,
      action: "revoke",
      requestId: currentRequest,
      revision: "released",
      viewId: "accepted-view",
      sourceChecked: false,
      words: false,
      pdf: false,
    },
  ]);
  await page.getByRole("button", { name: "Show all" }).click();
  await expect(reference).toHaveValue("");
  await expect(request).toHaveValue("");
  await next.click();
  await expect(empty).toBeVisible();
  await next.click();
  stale = true;
  await accepted.selectOption("accepted");
  await words.check();
  await source.check();
  await release.click();
  await expect(page.getByText(/permission has changed/)).toBeVisible();
  await expect(release).toHaveCount(0);
  await page.getByRole("button", { name: "Reload documents" }).click();
  await next.click();
  await expect(empty).toBeVisible();
  await next.click();
  await accepted.selectOption("accepted");
  await expect(words).not.toBeChecked();
  await company.selectOption("");
  await expect(source).toHaveCount(0);
  await expect(page.getByText("A-10 · Ada Test")).toHaveCount(0);
  personnelOnly = false;
  await company.selectOption("member-a");
  await page.getByRole("button", { name: "More sites" }).click();
  await firstSite.click();
  await expect(page.getByRole("heading", { name: "First site" })).toBeVisible();
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await page.getByRole("button", { name: "Take over duty" }).click();
  await expect(button("Review declaration")).toBeDisabled();
  await expect(page.getByText(/Change gates/)).toBeVisible();
  await page
    .getByLabel("My observations and discrepancies")
    .fill("Keep my draft");
  await page.getByLabel("I refuse to take over duty.").check();
  await button("Review declaration").click();
  await expect(button("Confirm declaration")).toBeEnabled();
  await expect(page.getByText(/Change gates/)).toHaveCount(0);
  await expect(button("Confirm declaration")).toBeDisabled();
  expireResponse.resolve();
  await expect(page.getByText(/information has changed/)).toBeVisible();
  await expect(
    page
      .getByRole("alert")
      .filter({ hasText: "information has changed" })
      .getByText("Current handover notices", { exact: true }),
  ).toBeVisible();
  await expect(button("Confirm declaration")).toBeDisabled();
  await button("Back to editing").click();
  await expect(
    page.getByLabel("My observations and discrepancies"),
  ).toHaveValue("Keep my draft");
  await button("Review declaration").click();
  await expect(button("Confirm declaration")).toBeEnabled();
  await expect(page.getByText("South gate", { exact: true })).toBeVisible();
  resumed = true;
  await page.evaluate(() => {
    window.attachmentFixture.foreground(false);
    window.attachmentFixture.foreground(true);
  });
  await expect(button("Confirm declaration")).toBeDisabled();
  await expect(
    page.getByText("Checking the latest information. Please wait."),
  ).toBeVisible();
  await expect(page.getByText("South gate", { exact: true })).toHaveCount(0);
  resumeResponse.resolve();
  await expect(page.getByText("South gate", { exact: true })).toBeVisible();
  await expect(button("Confirm declaration")).toBeEnabled();
  await button("Discard draft").click();
  const prior = page.locator("summary").filter({ hasText: "Receipt" }).first();
  await prior.click();
  await expect(page.getByText(/Change gates/)).toBeVisible();
  await prior.click();
  expect(declarations).toHaveLength(0);
  async function network(lost: boolean) {
    disconnected = lost;
    await connection(lost);
    await page.evaluate(() => window.attachmentFixture.foreground(true));
  }
  await button("Correct notice").click();
  const notice = page.getByLabel("Shared notice for this duty area");
  await notice.fill("Independent route");
  await page.getByLabel("Minutes valid after confirmation").fill("25");
  await page
    .getByLabel("Reason", { exact: false })
    .first()
    .fill("Private cause");
  await button("Review notice").click();
  await expect(button("Confirm notice change")).toBeEnabled();
  await network(true);
  const resumeDraft = button("Sign in offline to continue this draft");
  await resumeDraft.click();
  await expect(
    page.getByText("Personal offline sign-in was not completed."),
  ).toBeVisible();
  expect(transitions).toEqual([
    {
      book: "general",
      decision: "notice",
      note: "Independent route",
      reason: "Private cause",
      target: "stable",
      minutes: "25",
    },
  ]);
  await expect(page.getByText(/Private cause|Independent route/)).toHaveCount(
    0,
  );
  await network(false);
  await button("Back to editing").click();
  await expect(notice).toHaveValue("Independent route");
  await button("Discard draft").click();
  const interrupt = async () => {
    failure = "work_unavailable";
    await button("Refresh approval status").click();
    await expect(company).toBeHidden();
    await expect(
      page.getByText("Gate observations", { exact: true }),
    ).toBeHidden();
    failure = undefined;
    await button("Refresh approval status").click();
    await expect(company).toHaveValue("member-a");
  };
  const observations = page.getByLabel("My observations and discrepancies");
  await observations.fill("Gate observations");
  await interrupt();
  await expect(observations).toHaveValue("Gate observations");
  await page.getByLabel(/I take operational responsibility/).check();
  await button("Review declaration").click();
  await button("Confirm declaration").click();
  await expect(page.getByText(/Confirmation unavailable/)).toBeVisible();
  await interrupt();
  await expect(page.getByText(/Confirmation unavailable/)).toBeVisible();
  await expect(button("Discard draft")).toBeDisabled();
  await network(true);
  await expect(page.getByText(/Delivery is uncertain/)).toBeVisible();
  await expect(resumeDraft).toHaveCount(0);
  expect(transitions).toHaveLength(1);
  await network(false);
  await expect(page.getByText("Gate observations")).toBeVisible();
  await button("Confirm declaration").click();
  await expect(
    page.getByText("Confirmed by server", { exact: true }),
  ).toBeVisible();
  expect(declarations).toHaveLength(2);
  expect(declarations[0]).toEqual(declarations[1]);
  expect(declarations[0]).toMatchObject({
    book: "general",
    confirmed: true,
    decision: "accepted",
  });
  const statement = page.getByText("Personal declaration for Blue");
  const consent = page.getByLabel(
    "I confirm the actual issue of the listed items.",
  );
  const openReceipt = async () => {
    await page.getByLabel("Individual item").selectOption("key");
    await button("Issue").click();
    await page
      .getByLabel("Recipient", { exact: true })
      .selectOption("employee");
  };
  const present = async () => {
    await expect(consent).not.toBeChecked();
    await consent.check();
    await button("Show statement to recipient").click();
    await expect(statement).toBeVisible();
  };
  await openReceipt();
  await present();
  const stopped = receipts[0]!.attempt;
  await page.evaluate((attempt) => window.receiptStopped({ attempt }), stopped);
  await expect(statement).toHaveCount(0);
  await expect(page.getByText(/Confirmation interrupted/)).toBeVisible();
  await present();
  await page.evaluate((attempt) => window.receiptStopped({ attempt }), stopped);
  const confirm = button("Confirm receipt with passkey and record");
  await confirm.click();
  await expect(page.getByText(/No unique matching passkey/)).toBeVisible();
  await present();
  await confirm.click();
  await button("Retry unchanged").click();
  await expect(
    page.getByText("Blue · key · Server confirmed", { exact: true }),
  ).toBeVisible();
  const finishes = receipts.filter((r) => r.action === "finish");
  expect(finishes).toHaveLength(2);
  expect(finishes[1]).toEqual(finishes[0]);
  expect(receipts.filter((r) => r.action === "assert")).toHaveLength(2);
  expect(receipts.every((r) => r.assertion === undefined)).toBe(true);
  expect(
    new Set(receipts.filter((r) => r.action === "begin").map((r) => r.attempt))
      .size,
  ).toBe(3);
  const record = page.getByRole("tab", { name: "Record an event" });
  const draft = page.getByLabel("Short description");
  await record.click();
  await draft.fill("Unsent original draft");
  const category = page.getByLabel("Event category");
  const original = page.getByText("prior-session-original.png", {
    exact: true,
  });
  await category.selectOption("fixture-category");

  const openCamera = page.getByRole("button", { name: "Open camera" });
  const takePhoto = page.getByRole("button", { name: "Take photo" });
  const captured = page.getByRole("img", { name: "Captured photo original" });
  await openCamera.click();
  await takePhoto.click();
  await expect(captured).toBeVisible();
  await expect
    .poll(() =>
      captured.evaluate((image) => (image as HTMLImageElement).naturalWidth),
    )
    .toBeGreaterThan(0);
  const objectUrl = await captured.getAttribute("src");
  await page.getByRole("button", { name: "Remove attachment 1" }).click();
  await expect(captured).toHaveCount(0);
  expect(
    await page.evaluate(
      (url) => window.attachmentFixture.revoked.includes(url ?? ""),
      objectUrl,
    ),
  ).toBe(true);

  await page.evaluate(() => {
    window.attachmentFixture.holdPhoto = true;
  });
  await openCamera.click();
  await takePhoto.click();
  await expect
    .poll(() =>
      page.evaluate(() => Boolean(window.attachmentFixture.photoEncoded)),
    )
    .toBe(true);
  await page.evaluate(() => {
    const fixture = window.attachmentFixture;
    fixture.foreground(false);
    fixture.foreground(true);
    fixture.photoEncoded?.();
    fixture.holdPhoto = false;
  });
  await expect(openCamera).toBeEnabled();
  await expect(captured).toHaveCount(0);

  const [originalChooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.getByRole("button", { name: "Choose files" }).click(),
  ]);
  expect(await originalChooser.element().getAttribute("accept")).toContain(
    "image/png",
  );
  expect(await originalChooser.element().getAttribute("accept")).not.toContain(
    "pdf",
  );
  await originalChooser.setFiles({
    name: "blocked.jpg",
    mimeType: "image/jpeg",
    buffer: Buffer.from("%PDF-1.4 Synthetic unsent file"),
  });
  await expect(page.getByText(/Choose up to three nonempty/)).toBeVisible();
  await expect(page.getByText("blocked.jpg")).toHaveCount(0);
  const [photoChooser] = await Promise.all([
    page.waitForEvent("filechooser"),
    page.getByRole("button", { name: "Choose files" }).click(),
  ]);
  await photoChooser.setFiles({
    name: "prior-session-original.png",
    mimeType: "application/octet-stream",
    buffer: Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC",
      "base64",
    ),
  });
  await expect(original).toBeVisible();

  await page.getByRole("button", { name: "Use current time" }).click();
  await page
    .getByRole("radio", { name: "Colleagues authorized for the site logbook" })
    .check();
  await page.evaluate(() => {
    window.attachmentFixture.holdUpload = true;
  });
  const save = page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await expect
    .poll(() =>
      page.evaluate(() => Boolean(window.attachmentFixture.uploadEncoded)),
    )
    .toBe(true);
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
  await page.evaluate(() => {
    window.attachmentFixture.uploadEncoded?.();
    window.attachmentFixture.holdUpload = false;
  });
  await expect(page.getByText(/Upload interrupted/)).toBeVisible();
  await expect(save).toBeDisabled();
  expect(uploads).toBe(0);
  await button("Retry the same submission").click();
  await expect.poll(() => uploads).toBe(1);

  await page.getByRole("tab", { name: "Chronology" }).click();
  await page.getByRole("button", { name: "History" }).click();
  const open = page.getByRole("button", { name: "Open preview" });
  const review = open.first();
  const dialog = page.getByRole("dialog", { name: "Processed preview" });
  const preview = dialog.getByRole("img");
  await review.click();
  await previewStarted.promise;
  await page.evaluate(() => {
    window.attachmentFixture.foreground(false);
    window.attachmentFixture.foreground(true);
  });
  await expect(review).toBeEnabled();
  previewResponse.resolve();
  await expect(dialog).toHaveCount(0);
  await review.click();
  await expect(preview).toBeVisible();
  expect(pageRequests[0]).toEqual({
    entryId: entry.id,
    version: entry.version,
    attachmentId: "fixture-original",
    offlineReview: false,
    page: 1,
  });
  await expect(dialog.locator("img,iframe,object,embed")).toHaveCount(0);
  const surface = await preview.elementHandle();
  await page.evaluate(() => window.attachmentFixture.foreground(false));
  await expect(dialog).toHaveCount(0);
  expect(
    await surface!.evaluate((node) => (node as HTMLCanvasElement).width),
  ).toBe(0);
  await page.evaluate(() => window.attachmentFixture.foreground(true));

  await open.nth(1).click();
  await expect(dialog.getByText("Page 1 of 2")).toBeVisible();
  await dialog.getByRole("button", { name: "Zoom in" }).click();
  await expect(dialog.getByText("150%")).toBeVisible();
  await dialog.getByRole("button", { name: "Rotate 90°" }).click();
  await expect(preview).toHaveAttribute("height", "2");
  expect(
    await dialog.evaluate((node) => node.scrollWidth <= node.clientWidth),
  ).toBe(true);
  unavailable = true;
  await dialog.getByRole("button", { name: "Next page" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(preview).toHaveCount(0);
  unavailable = false;
  await dialog.getByRole("button", { name: "Retry page" }).click();
  await expect(dialog.getByText("Page 2 of 2")).toBeVisible();
  await expect(
    dialog.getByRole("button", { name: "Next page" }),
  ).toBeDisabled();
  expect(
    await preview.evaluate(
      (node) =>
        (node as HTMLCanvasElement).getContext("2d")!.getImageData(0, 0, 1, 1)
          .data[0],
    ),
  ).toBe(2);
  await dialog.getByRole("button", { name: "Previous page" }).click();
  await expect(dialog.getByText("Page 1 of 2")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  await open.nth(2).click();
  await expect(preview).toBeVisible();
  revoked = true;
  await page.clock.fastForward(16_000);
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(preview).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close preview" }).click();
  expect(exports).toEqual([]);
  revoked = false;
  await page.getByRole("button", { name: "Download original" }).nth(2).click();
  await expect
    .poll(() => exports)
    .toMatchObject([
      { attachmentId: "still", type: "image/png", version: entry.version },
    ]);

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
  await openReceipt();
  await present();
  await company.selectOption("member-b");
  await expect(statement).toHaveCount(0);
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
  await expect(statement).toHaveCount(0);
  expect(receipts.filter((r) => r.action === "finish")).toHaveLength(2);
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

  await expect(replace).toHaveCount(0);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(replace).toBeVisible();
  expect(replacements).toEqual([]);
  await replace.click();
  const resume = page.getByRole("button", {
    name: "Resume device registration",
  });
  await expect(resume).toBeVisible();
  expect(replacements).toEqual(["endpoint"]);
  await resume.click();
  await expect(replace).toBeVisible();
  expect(replacements).toEqual(["endpoint", "endpoint"]);
  await expect(signIn).toBeVisible();
  await expect(company).toHaveCount(0);
});
