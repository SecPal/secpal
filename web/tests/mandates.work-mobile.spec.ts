// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { expect, test, type Page } from "@playwright/test";
import { resolve } from "node:path";

const draft = {
  requestId: "11000000-0000-4000-8000-000000000001",
  fingerprint: "af01".repeat(16),
  tenantId: "11000000-0000-4000-8000-000000000002",
  tenantName: "Example GmbH",
  requesterId: "11000000-0000-4000-8000-000000000003",
  requesterName: "Alex Admin",
  memberId: "11000000-0000-4000-8000-000000000004",
  memberName: "Sam Smith",
  establishmentId: "11000000-0000-4000-8000-000000000005",
  establishmentName: "Berlin West",
  validUntil: "2099-12-01T10:15:00Z",
  state: "draft",
  approveUntil: null,
};
const pending = {
  ...draft,
  state: "pending",
  approveUntil: "2099-11-30T12:15:00Z",
};
const exact = { requestId: draft.requestId, fingerprint: draft.fingerprint };
const ticket = "a_B-".repeat(10);
const host = "android.product.preview.secpal.dev";
const approval = "tenant-establishment/qualification-mandates";
const proof = "work-mandate";
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });

// Only the packaged app's native transport boundary is substituted.
async function mobile(page: Page, language = "en") {
  const calls: Record<string, unknown>[] = [];
  const state = {
    verified: true,
    self: false,
    active: false,
    offline: false,
    sessionId: "work",
    statusError: "",
    approval: "approved",
    statusCalls: 0,
    statusDelay: Promise.resolve(),
    siteError: "403",
    reply: "ok" as "ok" | "409" | "lost" | "id" | "fingerprint" | "empty",
    release: Promise.resolve(),
  };
  const actor = draft.requesterId;
  const next = draft.tenantId;
  const tenant = {
    membershipId: actor,
    legalName: draft.tenantName,
    approval: "approved",
  };
  let selected = "";
  await page.exposeFunction(
    "endpoint",
    async (method: string, input: Record<string, unknown>) => {
      if (method === "localStatus")
        return {
          id: "endpoint",
          noDefaultNetwork: state.offline,
          signedIn: true,
          sessionId: state.sessionId,
        };
      if (method === "status") {
        state.statusCalls++;
        const approval = state.approval;
        await state.statusDelay;
        if (state.statusError) return { error: state.statusError };
        return {
          tenants: [
            { ...tenant, approval },
            { ...tenant, membershipId: next, legalName: "Other" },
          ],
          qualificationRequests: state.verified,
          qualificationUse: state.verified,
        };
      }
      if (method === "selectTenant") {
        selected = String(input.membershipId);
        return;
      }
      if (method === "sites") return { error: state.siteError };
      if (method !== "qualificationMandates") return { error: "403" };
      expect(input.sessionId).toBe(state.sessionId);
      expect(input.membershipId).toBe(selected);
      calls.push(input);
      switch (input.operation) {
        case "members":
          return input.after === next
            ? {
                items: [{ id: draft.memberId, name: draft.memberName }],
                next: null,
              }
            : { items: [{ id: next, name: "Other member" }], next };
        case "units":
          return {
            items: [
              { id: draft.establishmentId, name: draft.establishmentName },
            ],
            next: null,
          };
        case "preview":
          return state.self ? { ...draft, memberId: actor } : draft;
        case "list":
          return {
            items: [state.active ? { ...draft, state: "active" } : pending],
            next: null,
          };
        case "cancel":
          return;
        case "options":
          return { handle: "opaque-native-handle" };
        case "verify":
          if (state.reply === "409") return { error: "409" };
          // Model a committed change and consumed proof before delivering the reply.
          state.verified = false;
          await state.release;
          if (state.reply === "lost") return { error: "work_unavailable" };
          if (state.reply === "empty") return {};
          if (state.reply === "id") return { ...exact, requestId: next };
          if (state.reply === "fingerprint")
            return { ...exact, fingerprint: "b".repeat(64) };
          return exact;
        default:
          throw new Error("Unexpected operation");
      }
    },
  );
  await page.addInitScript((lang) => {
    localStorage.setItem("secpal-language", lang);
    const methods = [
      "localStatus",
      "status",
      "selectTenant",
      "sites",
      "qualificationMandates",
      "removeListener",
    ];
    Object.assign(window, {
      androidBridge: {},
      Capacitor: {
        PluginHeaders: [
          {
            name: "WorkEndpoint",
            methods: [
              { name: "addListener", rtype: "callback" },
              ...methods.map((name) => ({ name, rtype: "promise" })),
            ],
          },
        ],
        nativeCallback: () => "listener",
        async nativePromise(_: string, method: string, input: unknown) {
          const result = await (
            window as unknown as {
              endpoint: (
                method: string,
                input: unknown,
              ) => Promise<{ error?: string } | undefined>;
            }
          ).endpoint(method, input);
          if (result?.error)
            throw Object.assign(new Error(), { code: result.error });
          return result;
        },
      },
    });
  }, language);
  await page.route("https://work-mobile.test/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    return route.fulfill({
      path: resolve("dist-work", path === "/" ? "index.html" : `.${path}`),
    });
  });
  await page.goto("https://work-mobile.test/");
  const company = page.getByLabel(
    language === "de" ? "Unternehmen" : "Organization",
  );
  await company.selectOption(actor);
  const network = async (offline: boolean) => {
    state.offline = offline;
    await page.evaluate((offline) => {
      window.dispatchEvent(new Event(offline ? "offline" : "online"));
    }, offline);
  };
  const holdStatus = () => {
    const before = state.statusCalls;
    let release!: () => void;
    state.statusDelay = new Promise<void>((resolve) => {
      release = resolve;
    });
    return {
      release,
      started: () =>
        expect.poll(() => state.statusCalls).toBeGreaterThan(before),
    };
  };
  return { calls, company, state, network, holdStatus };
}

async function preview(page: Page) {
  await button(page, "Request a mandate").click();
  await button(page, "More members").click();
  await page.getByLabel("Target member").selectOption(draft.memberId);
  await page.getByLabel("Personnel unit").selectOption(draft.establishmentId);
  await page.getByLabel("Valid until (UTC)").fill("2099-12-01T10:15");
  await button(page, "Review request").click();
}

async function checkDetails(
  page: Page,
  data: typeof draft | typeof pending = draft,
) {
  for (const value of Object.values(data)) {
    if (value && value !== data.state)
      await expect(
        page.getByText(value, { exact: true }).filter({ visible: true }),
      ).toBeVisible();
  }
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
}

test("mandate request needs exact review, browser handoff and explicit WORK finish", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const { calls, network } = await mobile(page);
  await preview(page);
  await checkDetails(page);
  expect(calls.at(-1)).toMatchObject({
    operation: "preview",
    memberId: draft.memberId,
    establishmentId: draft.establishmentId,
    validUntil: draft.validUntil,
  });
  const open = button(page, "Open security key check");
  await expect(open).toBeDisabled();
  await page.getByRole("checkbox").check();
  await open.click();
  const finish = button(page, "Submit request");
  await expect(finish).toBeVisible();
  expect(calls.at(-1)).toMatchObject({
    operation: "options",
    action: "request",
    checked: true,
    mandate: draft,
  });
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await button(page, "Refresh approval status").click();
  await expect(finish).toBeEnabled();
  expect(calls.some((call) => call.operation === "verify")).toBe(false);
  await finish.click();
  await expect(page.getByText(/Keep this WORK session open/)).toBeVisible();
  expect(calls.at(-1)).toMatchObject({
    operation: "verify",
    handle: "opaque-native-handle",
  });
  await button(page, "Refresh approval status").click();
  await expect(button(page, "Manage qualification requests")).toHaveCount(0);
  await expect(page.getByText(/access to the site list/)).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await network(true);
  await expect(page.getByText(/Reconnect to check/)).toBeVisible();
  await expect(page.getByText(draft.fingerprint)).toHaveCount(0);
  await expect(page.getByText(draft.requestId)).toHaveCount(0);
  await network(false);
  await expect(page.getByText(draft.fingerprint)).toBeVisible();
  await expect(finish).toHaveCount(0);
  expect(calls.filter((c) => c.operation === "verify")).toHaveLength(1);
});

test("mandate rejects substituted self and drops a pending handoff across membership changes", async ({
  page,
}) => {
  const { calls, company, state } = await mobile(page);
  state.self = true;
  await preview(page);
  await expect(page.getByText(/Check the current status/)).toBeVisible();
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  state.self = false;
  await preview(page);
  await page.getByRole("checkbox").check();
  await button(page, "Open security key check").click();
  await expect(button(page, "Submit request")).toBeVisible();
  await company.selectOption(draft.tenantId);
  await expect(page.getByText(draft.fingerprint)).toHaveCount(0);
  await company.selectOption(draft.requesterId);
  await expect(button(page, "Submit request")).toHaveCount(0);
  expect(calls.filter((c) => c.operation === "verify")).toHaveLength(0);
});

test("Mandat vorzeitig entziehen: Abbruch, keine Wiederholung bei 409, neue Prüfung", async ({
  page,
}) => {
  const { calls, state } = await mobile(page, "de");
  for (const step of ["cancel", "failure", "success"]) {
    await button(page, "Mandate prüfen und entziehen").click();
    await button(page, "Entzug prüfen").click();
    await checkDetails(page, pending);
    if (step === "cancel") {
      await button(page, "Abbrechen").click();
      expect(calls).toHaveLength(1);
      continue;
    }
    state.reply = step === "failure" ? "409" : "ok";
    await page.getByRole("checkbox").check();
    await button(page, "Schlüsselprüfung öffnen").click();
    await button(page, "Mandat entziehen").click();
    expect(calls.at(-2)).toMatchObject({
      operation: "options",
      action: "revoke",
      mandate: pending,
      checked: true,
    });
    await expect(
      page.getByText(
        step === "failure" ? /Entzug: Abschluss unklar/ : /Mandat entzogen/,
      ),
    ).toBeVisible();
    await expect(button(page, "Mandat entziehen")).toHaveCount(0);
    if (step === "failure") {
      await expect(page.getByText(/Mandat entzogen/)).toHaveCount(0);
      await button(page, "Schließen").click();
    }
  }
  await button(page, "Freigabestatus aktualisieren").click();
  await expect(button(page, "Qualifikationsnachweise anfordern")).toHaveCount(
    0,
  );
  await expect(page.getByText(/Mandat entzogen/)).toBeVisible();
  await expect(page.getByText(/Zugriff auf die Objektliste/)).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(calls.filter((c) => c.operation === "verify")).toHaveLength(2);
});

async function submit(page: Page, action: "request" | "revoke") {
  if (action === "request") await preview(page);
  else {
    await button(page, "Review and revoke mandates").click();
    await button(page, "Review revocation").click();
  }
  await page.getByRole("checkbox").check();
  await button(page, "Open security key check").click();
  await button(
    page,
    action === "request" ? "Submit request" : "Revoke mandate",
  ).click();
}

for (const approval of ["approved", "suspended"]) {
  test(`receipt waits for fresh ${approval} status after reconnect`, async ({
    page,
  }) => {
    const { state, network, calls, holdStatus } = await mobile(page);
    await submit(page, "request");
    const fingerprint = page.getByText(draft.fingerprint);
    const id = page.getByText(draft.requestId);
    const neutral = page.getByText(/Reconnect to check/);
    await expect(fingerprint).toBeVisible();
    await expect(button(page, "Manage qualification requests")).toHaveCount(0);

    // A positive background response started before the loss is not fresh.
    const old = holdStatus();
    await button(page, "Refresh approval status").click();
    await old.started();
    await network(true);
    await expect(neutral).toBeVisible();
    state.approval = approval;
    const fresh = holdStatus();
    await network(false);
    await expect(page.getByText(/access to the site list/)).toBeVisible();
    await expect(id).toHaveCount(0);
    await expect(fingerprint).toHaveCount(0);
    await fresh.started();
    old.release();
    await expect(neutral).toBeVisible();
    await expect(fingerprint).toHaveCount(0);
    await expect(id).toHaveCount(0);

    fresh.release();
    if (approval === "approved") {
      await expect(fingerprint).toBeVisible();
      await expect(id).toBeVisible();
    } else {
      await expect(page.getByText("Example GmbH · Suspended")).toBeVisible();
      await expect(fingerprint).toHaveCount(0);
      await expect(id).toHaveCount(0);
    }
    await expect(neutral).toHaveCount(0);
    expect(calls.filter((c) => c.operation === "verify")).toHaveLength(1);
  });
}

for (const action of ["request", "revoke"] as const) {
  test(`lost ${action} reply survives proof consumption and reconnect only in the same selection`, async ({
    page,
  }) => {
    const { state, network, calls, company } = await mobile(page);
    state.reply = "lost";
    state.active = true;
    await submit(page, action);
    const warning = page.getByRole("alert");
    await expect(warning).toContainText(
      action === "request"
        ? "Request outcome unknown"
        : "Revocation outcome unknown",
    );
    await button(page, "Refresh approval status").click();
    await expect(button(page, "Manage qualification requests")).toHaveCount(0);
    await expect(warning).toContainText("pending and active mandates");
    await network(true);
    await expect(page.getByText(/Reconnect to check/)).toBeVisible();
    for (const value of [
      draft.requestId,
      draft.fingerprint,
      draft.memberName,
      draft.requesterName,
    ])
      await expect(page.getByText(value)).toHaveCount(0);
    await network(false);
    await expect(warning).toContainText("pending and active mandates");
    await expect(
      page.getByText(/Mandate revoked|Requested, not yet approved/),
    ).toHaveCount(0);
    await expect(page.getByText(/access to the site list/)).toBeVisible();
    await company.selectOption(draft.tenantId);
    await expect(warning).toHaveCount(0);
    await company.selectOption(draft.requesterId);
    await expect(company).toHaveValue(draft.requesterId);
    await expect(warning).toHaveCount(0);
    expect(calls.filter((c) => c.operation === "verify")).toHaveLength(1);
  });
}

for (const reply of ["empty", "id", "fingerprint"] as const) {
  test(`no success for ${reply} receipt after a delayed WORK finish`, async ({
    page,
  }) => {
    const { state, network, calls } = await mobile(page);
    state.reply = reply;
    let release!: () => void;
    state.release = new Promise<void>((resolve) => {
      release = resolve;
    });
    await submit(page, "request");
    await expect.poll(() => state.verified).toBe(false);
    await network(true);
    await expect(page.getByText(/Reconnect to check/)).toBeVisible();
    release();
    await network(false);
    await expect(page.getByRole("alert")).toContainText(
      "Request outcome unknown",
    );
    await expect(page.getByText(/Requested, not yet approved/)).toHaveCount(0);
    await expect(page.getByText(draft.fingerprint)).toHaveCount(0);
    expect(calls.filter((c) => c.operation === "verify")).toHaveLength(1);
  });
}

test("a replacement session cannot recover an outcome and status denial stays visible", async ({
  page,
}) => {
  const { state, company } = await mobile(page);
  await submit(page, "request");
  await expect(page.getByText(/Keep this WORK session open/)).toBeVisible();
  state.sessionId = "replacement";
  state.siteError = "503";
  await page.evaluate(() =>
    document.dispatchEvent(new Event("visibilitychange")),
  );
  await expect(company).toHaveValue("");
  await company.selectOption(draft.requesterId);
  await expect(company).toHaveValue(draft.requesterId);
  await expect(page.getByText(draft.fingerprint)).toHaveCount(0);
  await expect(page.getByRole("alert")).toContainText(
    "The site list could not be loaded",
  );
  state.statusError = "403";
  await button(page, "Refresh approval status").click();
  await expect(page.getByRole("alert")).toContainText("do not allow access");
});

test("active mandate: cancel after browser launch discards the handle; expired proof hides the controls", async ({
  page,
}) => {
  const { calls, state } = await mobile(page);
  state.active = true;
  await button(page, "Review and revoke mandates").click();
  await expect(page.getByText("Active", { exact: true })).toBeVisible();
  await button(page, "Review revocation").click();
  await page.getByRole("checkbox").check();
  await button(page, "Open security key check").click();
  await expect(button(page, "Revoke mandate")).toBeVisible();
  await button(page, "Cancel").click();
  await expect
    .poll(() => calls.at(-1))
    .toMatchObject({ operation: "cancel", handle: "opaque-native-handle" });
  state.verified = false;
  await button(page, "Refresh approval status").click();
  await expect(button(page, "Request a mandate")).toHaveCount(0);
  expect(calls.some((call) => call.operation === "verify")).toBe(false);
});

// Serve only local production assets. Exercise Chromium WebAuthn with a virtual
// test key; the identity API, not the browser credential API, is substituted.
async function browser(page: Page) {
  const calls: { path: string; data: Record<string, unknown> }[] = [];
  const scenario = {
    denied: false,
    mismatch: false,
    failed: false,
    assured: true,
    revoke: false,
  };
  const options = { challenge: "AQIDBA", userVerification: "required" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.hostname !== host) return route.abort();
    if (req.isNavigationRequest())
      return route.fulfill({ path: resolve("dist/index.html") });
    if (!url.pathname.startsWith("/api/identity/"))
      return route.fulfill({ path: resolve("dist", `.${url.pathname}`) });
    const path = url.pathname.slice("/api/identity/".length);
    if (path === "csrf") return route.fulfill({ json: { token: "token" } });
    if (path === "authenticators")
      return route.fulfill({
        json: { administratorAssured: scenario.assured, authenticators: [] },
      });
    expect(req.method()).toBe("POST");
    expect(req.headers()["x-csrf-token"]).toBe("token");
    calls.push({ path, data: req.postDataJSON() });
    if (path === `${approval}/review`) {
      if (scenario.denied) return route.fulfill({ status: 403 });
      return route.fulfill({
        json: scenario.mismatch
          ? { ...pending, fingerprint: "a".repeat(64) }
          : pending,
      });
    }
    if (path === `${approval}/options`) return route.fulfill({ json: options });
    if (path === `${proof}/options`)
      return route.fulfill({
        json: {
          options,
          action: scenario.revoke ? "revoke" : "request",
          fingerprint: draft.fingerprint,
        },
      });
    if (path === `${proof}/verify` || path === `${approval}/verify`)
      return route.fulfill({ status: scenario.failed ? 503 : 204 });
    return route.abort();
  });
  const session = await page.context().newCDPSession(page);
  await session.send("WebAuthn.enable");
  await session.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "usb",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const register = () =>
    page.evaluate(async () => {
      await navigator.credentials.create({
        publicKey: {
          challenge: new Uint8Array(32),
          rp: { name: "Test" },
          user: { id: new Uint8Array([1]), name: "test", displayName: "Test" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: {
            residentKey: "required",
            userVerification: "required",
          },
        },
      });
    });
  return { calls, scenario, register };
}

test("system browser removes fragment and transfers only a checked key proof, not a mandate", async ({
  page,
}) => {
  const { calls, register } = await browser(page);
  const url = `https://${host}/work/mandate-proof`;
  await page.goto(`${url}#${ticket}`);
  await expect(page).toHaveURL(url);
  await expect(page.getByText(draft.fingerprint)).toBeVisible();
  await expect(page.getByText(draft.memberName)).toHaveCount(0);
  expect(calls).toEqual([{ path: `${proof}/options`, data: { ticket } }]);
  const send = button(page, "Verify request with security key");
  await expect(send).toBeDisabled();
  await register();
  await page.getByRole("checkbox").check();
  await send.click();
  await expect(page.getByText(/Return to WORK/)).toBeVisible();
  expect(calls[1]).toMatchObject({
    path: `${proof}/verify`,
    data: { ticket, assertion: { type: "public-key" } },
  });
  await page.reload();
  await expect(send).toHaveCount(0);
  expect(calls).toHaveLength(2);
});

test("no installation controls without assurance; German browser cancellation sends no assertion", async ({
  page,
}) => {
  const { calls, scenario } = await browser(page);
  scenario.assured = false;
  await page.goto(`https://${host}/administration`);
  await expect(button(page, "Sign out")).toBeVisible();
  await expect(button(page, "Review a qualification mandate")).toHaveCount(0);
  await page.evaluate(() => localStorage.setItem("secpal-language", "de"));
  scenario.revoke = true;
  const url = `https://${host}/work/mandate-proof`;
  await page.goto(`${url}?wrong=1#${ticket}`);
  await expect(page).toHaveURL(url);
  await expect(page.getByText(/Aktuellen Stand prüfen/)).toBeVisible();
  expect(calls).toHaveLength(0);
  await page.goto(`https://${host}/administration`);
  await page.goto(`${url}#${ticket}`);
  await expect(button(page, "Entzug mit Schlüssel prüfen")).toBeDisabled();
  await button(page, "Abbrechen").click();
  await expect(page.getByText(/Auch in WORK abbrechen/)).toBeVisible();
  await expect(page.getByText(draft.fingerprint)).toHaveCount(0);
  expect(calls).toEqual([{ path: `${proof}/options`, data: { ticket } }]);
});

test("a second fragment cannot reuse an already checked ceremony", async ({
  page,
}) => {
  const { calls } = await browser(page);
  const url = `https://${host}/work/mandate-proof`;
  await page.goto(`${url}#${ticket}`);
  await page.getByRole("checkbox").check();
  await page.evaluate(() => {
    location.hash = "different-ticket";
  });
  await expect(page).toHaveURL(url);
  await expect(page.getByText(/Check the current status/)).toBeVisible();
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  expect(calls).toEqual([{ path: `${proof}/options`, data: { ticket } }]);
});

test("installation review is exact, independent and requires a new key assertion", async ({
  page,
}) => {
  const { calls, scenario, register } = await browser(page);
  await page.goto(`https://${host}/administration`);
  await register();
  for (const step of ["denied", "mismatch", "failed", "success"]) {
    scenario.denied = step === "denied";
    scenario.mismatch = step === "mismatch";
    scenario.failed = step === "failed";
    await button(page, "Review a qualification mandate").click();
    await page.getByLabel("Mandate request ID").fill(exact.requestId);
    await page.getByLabel("Mandate fingerprint").fill(exact.fingerprint);
    await button(page, "Load request").click();
    const confirm = button(page, "Approve with security key");
    if (scenario.denied || scenario.mismatch) {
      await expect(page.getByText(/Check the current status/)).toBeVisible();
      await expect(confirm).toHaveCount(0);
      expect(calls.at(-1)).toEqual({ path: `${approval}/review`, data: exact });
      continue;
    }
    await checkDetails(page, pending);
    await expect(confirm).toBeDisabled();
    await page.getByRole("checkbox").check();
    await confirm.click();
    await expect(
      page.getByText(
        scenario.failed ? /Check the current status/ : /Mandate approved/,
      ),
    ).toBeVisible();
    const request = { ...exact, checked: true };
    expect(calls.at(-2)).toEqual({
      path: `${approval}/options`,
      data: request,
    });
    expect(calls.at(-1)).toMatchObject({
      path: `${approval}/verify`,
      data: { request, assertion: { type: "public-key" } },
    });
  }
});
