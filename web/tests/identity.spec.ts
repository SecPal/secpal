// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import AxeBuilder from "@axe-core/playwright";
import { spawnSync } from "node:child_process";
import {
  createHash,
  randomBytes,
  randomUUID,
  X509Certificate,
} from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer, request as httpsRequest } from "node:https";
import { join, resolve } from "node:path";
import { TLSSocket } from "node:tls";
import {
  chromium,
  expect,
  test,
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  type Locator,
  type Page,
} from "@playwright/test";

import { requestId } from "../src/guard-client";
import type * as ApiModels from "../src/api.schema";
import { checkDutyAlerts } from "./duty-accessibility";

const origin = process.env.SECPAL_TEST_URL!;
const app = process.env.SECPAL_TEST_APP!;
const fixture = process.env.SECPAL_TEST_FIXTURE_DLL!;

function run(program: string, args: string[], input?: string) {
  return spawnSync(program, args, { input, encoding: "utf8", timeout: 45_000 });
}

function bootstrap(...args: string[]) {
  return run("dotnet", [app, "--bootstrap", ...args]);
}

function sql(query: string) {
  const result = run(process.env.SECPAL_TEST_ENGINE!, [
    "exec",
    process.env.SECPAL_TEST_DB!,
    "psql",
    "-v",
    "ON_ERROR_STOP=1",
    "-X",
    "-U",
    "postgres",
    "-d",
    process.env.SECPAL_TEST_DATABASE ?? "secpal",
    "-Atc",
    query,
  ]);
  expect(result.status, result.stderr).toBe(0);
  return result.stdout.trim();
}

async function csrf(request: APIRequestContext) {
  const response = await request.get("/api/identity/csrf");
  expect(response.status()).toBe(200);
  return (await response.json()).token as string;
}

async function write(request: APIRequestContext, path: string, data?: unknown) {
  return request.post(`/api/identity/${path}`, {
    headers: { Origin: origin, "X-CSRF-Token": await csrf(request) },
    data,
  });
}

function begin() {
  const result = bootstrap("begin");
  expect(result.status).toBe(0);
  const [notice, code] = result.stdout.trim().split("\n");
  const id = notice?.match(/[0-9a-f]{8}-[0-9a-f-]{27}/)?.[0];
  expect(Boolean(id && code)).toBe(true);
  return { id: id!, code: code! };
}

async function addVirtualKey(page: Page) {
  const connection = await page.context().newCDPSession(page);
  await connection.send("WebAuthn.enable");
  const { authenticatorId } = await connection.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  return { connection, authenticatorId };
}

test("locally authorized setup, verified passkeys and revocable browser sessions", async ({
  page,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated PostgreSQL and virtual authenticator fixture",
  );
  test.setTimeout(110_000);
  const client = page.request;
  const admin = "/api/identity/administration";

  expect((await client.get(admin)).status()).toBe(401);
  expect((await write(client, "setup/options")).status()).toBe(401);
  expect(
    (await write(client, "setup/redeem", { code: "x".repeat(43) })).status(),
  ).toBe(401);
  expect(
    (
      await client.post("/api/identity/setup/options", {
        headers: { Origin: origin },
      })
    ).status(),
  ).toBe(403);
  expect(
    (
      await client.post("/api/identity/setup/options", {
        headers: {
          Origin: "https://independent.example",
          "X-CSRF-Token": await csrf(client),
        },
      })
    ).status(),
  ).toBe(403);

  const expired = begin();
  expect(bootstrap("begin").status).toBe(1);
  expect(run("dotnet", [app, "--bootstrap", "discard"], "").status).toBe(0);
  expect(
    (await write(client, "setup/redeem", { code: expired.code })).status(),
  ).toBe(401);
  const elapsed = begin();
  sql(
    "UPDATE secpal.identity_bootstrap SET expires_at = clock_timestamp() - interval '1 second'",
  );
  expect(
    (await write(client, "setup/redeem", { code: elapsed.code })).status(),
  ).toBe(401);

  // Separate browsers race to redeem a locally issued code.
  const concurrent = begin();
  const contender = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const results = await Promise.all([
    write(client, "setup/redeem", { code: concurrent.code }),
    write(contender.request, "setup/redeem", { code: concurrent.code }),
  ]);
  expect(results.map((result) => result.status()).sort()).toEqual([200, 401]);
  await contender.close();
  expect(
    bootstrap("activate", concurrent.id, "--confirm-independent-authenticators")
      .status,
  ).toBe(1);
  expect(bootstrap("discard").status).toBe(0);
  expect((await write(client, "setup/options")).status()).toBe(401);

  const { id, code } = begin();
  await page.goto("/");
  await page.getByLabel("One-time setup code").fill(code);
  await page.getByRole("button", { name: "Start setup" }).click();
  await expect(page.getByText("0 of 2 security keys registered")).toBeVisible();
  expect((await write(client, "setup/redeem", { code })).status()).toBe(401);
  expect((await write(client, "login/options")).status()).toBe(503);

  const { connection, authenticatorId } = await addVirtualKey(page);
  await page
    .getByRole("button", { name: "Register first security key" })
    .click();
  await expect(page.getByRole("alert")).toContainText(
    "could not accept this security key",
  );
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId,
  });
  const first = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "usb",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  // Real browser ceremonies, with a test-only attestation CA attached to the outgoing response.
  let thenReplay: string | undefined;
  await page.route("**/api/identity/setup/register", async (route) => {
    const signed = run(
      "dotnet",
      [fixture, "attest"],
      route.request().postData()!,
    );
    expect(signed.status).toBe(0);
    thenReplay = signed.stdout.trim();
    await route.continue({ postData: thenReplay });
  });
  await page
    .getByRole("button", { name: "Register first security key" })
    .click();
  await expect(page.getByText("1 of 2 security keys registered")).toBeVisible();
  expect(
    (await write(client, "setup/register", JSON.parse(thenReplay!))).status(),
  ).toBe(401);
  expect(
    bootstrap("activate", id, "--confirm-independent-authenticators").status,
  ).toBe(1);
  expect(sql("SELECT count(*) FROM secpal.identity_account")).toBe("0");

  const firstCredentials = await connection.send("WebAuthn.getCredentials", {
    authenticatorId: first.authenticatorId,
  });
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: first.authenticatorId,
  });
  const second = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "usb",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page
    .getByRole("button", { name: "Register second security key" })
    .click();
  await expect(page.getByText("2 of 2 security keys registered")).toBeVisible();
  expect(bootstrap("activate", id).status).toBe(1);
  expect(
    run("dotnet", [fixture, "activate", id, "software", "current"]).status,
  ).toBe(1);
  expect(
    run("dotnet", [fixture, "activate", id, "hardware", "expired"]).status,
  ).toBe(1);
  expect(sql("SELECT count(*) FROM secpal.identity_account")).toBe("0");
  expect(
    run("dotnet", [fixture, "activate", id, "hardware", "current"]).status,
  ).toBe(0);
  expect(bootstrap("begin").status).toBe(1);
  expect((await write(client, "setup/redeem", { code })).status()).toBe(401);
  expect(sql("SELECT count(*) FROM secpal.identity_credential")).toBe("2");
  await page.unroute("**/api/identity/setup/register");

  // Test each rejection with a new browser challenge and a real virtual-authenticator signature.
  for (const failure of [
    "challenge",
    "origin",
    "rp",
    "signature",
    "uv",
    "unknown",
    "flags",
  ]) {
    await page.route("**/api/identity/login/verify", async (route) => {
      const body = route.request().postDataJSON();
      const data = Buffer.from(body.response.authenticatorData, "base64url");
      const clientData = JSON.parse(
        Buffer.from(body.response.clientDataJSON, "base64url").toString(),
      );
      if (failure === "challenge")
        clientData.challenge = Buffer.alloc(32, 1).toString("base64url");
      if (failure === "origin")
        clientData.origin = "https://independent.example";
      if (failure === "rp") data[0] = data[0]! ^ 1;
      if (failure === "uv") data[32] = data[32]! & ~4;
      if (failure === "flags") data[32] = data[32]! | 16;
      if (failure === "signature")
        body.response.signature = Buffer.alloc(71).toString("base64url");
      if (failure === "unknown")
        body.id = body.rawId = Buffer.alloc(32, 2).toString("base64url");
      body.response.authenticatorData = data.toString("base64url");
      if (failure === "challenge" || failure === "origin") {
        body.response.clientDataJSON = Buffer.from(
          JSON.stringify(clientData),
        ).toString("base64url");
      }
      await route.continue({ postData: JSON.stringify(body) });
    });
    const checked = page.waitForResponse("**/api/identity/login/verify");
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    expect((await checked).status()).toBe(401);
    await expect(page.getByRole("alert")).toContainText("Sign-in failed");
    await page.unroute("**/api/identity/login/verify");
  }

  const signedIn = page.waitForResponse("**/api/identity/login/verify");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  const assertion = await signedIn;
  expect(assertion.status()).toBe(204);
  await expect(
    page.getByRole("heading", { name: "Installation administration" }),
  ).toBeVisible();
  expect(
    (
      await write(client, "login/verify", assertion.request().postDataJSON())
    ).status(),
  ).toBe(401);

  const cookie = (await page.context().cookies()).find(
    ({ name }) => name === "__Host-secpal-session",
  )!;
  expect(cookie).toMatchObject({
    httpOnly: true,
    secure: true,
    sameSite: "Strict",
    path: "/",
  });
  const other = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  await other.addCookies([cookie]);
  expect((await other.request.get(admin)).status()).toBe(200);
  expect(
    (
      await other.request.post("/api/identity/logout", {
        headers: { Origin: origin },
      })
    ).status(),
  ).toBe(403);

  sql(
    "CREATE TEMP TABLE saved_authority AS SELECT * FROM secpal.installation_identity_authority; " +
      "DELETE FROM secpal.installation_identity_authority; " +
      "CREATE TABLE secpal.test_saved_authority AS SELECT * FROM saved_authority",
  );
  expect((await other.request.get(admin)).status()).toBe(401);
  sql(
    "INSERT INTO secpal.installation_identity_authority " +
      "(installation_id, account_id, independent_authenticators_confirmed_at, generation) " +
      "SELECT installation_id, account_id, independent_authenticators_confirmed_at, generation " +
      "FROM secpal.test_saved_authority; DROP TABLE secpal.test_saved_authority",
  );

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(
    page.getByRole("button", { name: "Sign in with a passkey" }),
  ).toBeVisible();
  expect((await other.request.get(admin)).status()).toBe(401);
  await other.close();

  // The other independently simulated device can sign in as the same identity.
  const secondCredentials = await connection.send("WebAuthn.getCredentials", {
    authenticatorId: second.authenticatorId,
  });
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: second.authenticatorId,
  });
  const replacement = await connection.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  await connection.send("WebAuthn.addCredential", {
    authenticatorId: replacement.authenticatorId,
    credential: firstCredentials.credentials[0]!,
  });
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(
    page.getByRole("heading", { name: "Installation administration" }),
  ).toBeVisible();
  sql(
    "UPDATE secpal.identity_session SET expires_at = clock_timestamp() - interval '1 second'",
  );
  expect((await client.get(admin)).status()).toBe(401);
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  const active = (await page.context().cookies()).find(
    ({ name }) => name === "__Host-secpal-session",
  )!;
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "active-session-header"),
    `Cookie: ${active.name}=${active.value}\n`,
    { mode: 0o600 },
  );

  // Keep a second eligible synthetic device in reserve, then check the loss of quorum
  // separately. Its key is never used for a browser assertion.
  const insertReserve =
    "INSERT INTO secpal.identity_credential " +
    "(id,account_id,public_key,signature_counter,aaguid,metadata_serial,attestation_batch_key,attestation_chain_keys) " +
    "SELECT decode('abcd','hex'),account_id,decode('bcde','hex'),0,aaguid,metadata_serial,'unaffected-reserve',ARRAY['unaffected-reserve'] " +
    "FROM secpal.identity_credential LIMIT 1";
  sql(insertReserve);
  const revokedBrowser = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const revokedPage = await revokedBrowser.newPage();
  const secondKey = await addVirtualKey(revokedPage);
  await secondKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: secondKey.authenticatorId,
    credential: secondCredentials.credentials[0]!,
  });
  await revokedPage.goto("/");
  await revokedPage
    .getByRole("button", { name: "Sign in with a passkey" })
    .click();
  await expect(
    revokedPage.getByRole("button", { name: "Sign out" }),
  ).toBeVisible();

  expect(run("dotnet", [fixture, "publish-status", "information"]).status).toBe(
    0,
  );
  expect((await revokedPage.request.get(admin)).status()).toBe(200);
  expect((await client.get(admin)).status()).toBe(200);

  // The challenge and signature precede the update, but authorization must use the
  // newly committed policy. The previously issued cookie is checked independently.
  await revokedPage.goto("/");
  await revokedPage.route("**/api/identity/login/verify", async (route) => {
    expect(run("dotnet", [fixture, "publish-status", "batch"]).status).toBe(0);
    expect((await client.get(admin)).status()).toBe(200);
    expect((await revokedPage.request.get(admin)).status()).toBe(401);
    // Revocation also invalidates the signed-in CSRF context. Present the new
    // anonymous CSRF token so the assertion reaches the credential policy check.
    await route.continue({
      headers: {
        ...route.request().headers(),
        "x-csrf-token": await csrf(revokedPage.request),
      },
    });
  });
  const rejected = revokedPage.waitForResponse("**/api/identity/login/verify");
  await revokedPage
    .getByRole("button", { name: "Sign in with a passkey" })
    .click();
  expect((await rejected).status()).toBe(401);
  await revokedBrowser.close();

  sql("DELETE FROM secpal.identity_credential WHERE id = decode('abcd','hex')");
  expect((await client.get(admin)).status()).toBe(403);
  expect((await write(client, "login/options")).status()).toBe(403);
  expect(bootstrap("begin").status).toBe(1);
  sql(insertReserve);
  expect((await client.get(admin)).status()).toBe(200);
  const remaining = await connection.send("WebAuthn.getCredentials", {
    authenticatorId: replacement.authenticatorId,
  });
  saveCredential("bootstrap-key", remaining.credentials[0]);
});

function saveCredential(name: string, credential: unknown) {
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, name),
    JSON.stringify(credential),
    { mode: 0o600 },
  );
}

function recovery(...args: string[]) {
  return run("dotnet", [app, "--recovery", ...args]);
}

function target() {
  const installation = sql("SELECT id FROM secpal.installation");
  const account = sql(
    "SELECT account_id FROM secpal.installation_identity_authority",
  );
  return { installation, account };
}

function beginRecovery(purpose: string) {
  const { installation, account } = target();
  const result = recovery(
    "begin",
    purpose,
    installation,
    account,
    "--confirm-identity",
  );
  expect(result.status, result.stderr).toBe(0);
  const [notice, code] = result.stdout.trim().split("\n");
  const id = notice!.match(/[0-9a-f]{8}-[0-9a-f-]{27}/)![0];
  return { id, code: code! };
}

function activateRecovery(id: string, approval: string, policy = "current") {
  return run("dotnet", [fixture, "recover-activate", id, approval, policy]);
}

async function approvalFor(page: Page) {
  await expect(
    page.getByRole("button", { name: "Copy approval fingerprint" }),
  ).toBeVisible();
  const progress = await (
    await page.request.get("/api/identity/recovery/progress")
  ).json();
  return {
    id: progress.transactionId as string,
    approval: progress.approval as string,
  };
}

async function attachFixtureAttestation(page: Page) {
  await page.route("**/api/identity/recovery/register", async (route) => {
    const signed = run(
      "dotnet",
      [fixture, "attest"],
      route.request().postData()!,
    );
    expect(signed.status).toBe(0);
    await route.continue({ postData: signed.stdout.trim() });
  });
}

async function signIn(page: Page, expected: number) {
  await page.goto("/");
  const result = page.waitForResponse("**/api/identity/login/verify");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  expect((await result).status()).toBe(expected);
  if (expected === 204) {
    await expect(
      page.getByRole("heading", { name: "Security keys" }),
    ).toBeVisible();
  }
}

async function registerRecoveryKey(page: Page) {
  const result = page.waitForResponse("**/api/identity/recovery/register");
  await page.getByRole("button", { name: "Register new security key" }).click();
  expect((await result).status()).toBe(204);
}

async function redeemInUi(page: Page, code: string) {
  await page.goto("/recovery");
  await page.getByLabel("One-time recovery code").fill(code);
  await page.getByRole("button", { name: "Start recovery" }).click();
}

const adminPath = "/api/identity/administration";
const virtualOptions = {
  protocol: "ctap2",
  transport: "usb",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
} as const;

test("administrator recovery lifecycle with fresh proof, quorum repair and complete key loss", async ({
  page,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated PostgreSQL and virtual authenticator fixture",
  );
  test.setTimeout(150_000);
  const { installation, account } = target();

  expect(
    (await page.request.get("/api/identity/authenticators")).status(),
  ).toBe(401);
  expect((await write(page.request, "recovery/options")).status()).toBe(401);
  expect(
    (
      await write(page.request, "recovery/redeem", { code: "x".repeat(43) })
    ).status(),
  ).toBe(401);
  expect(recovery("begin", "full", installation, account).status).toBe(1);
  expect(
    recovery("begin", "full", installation, installation, "--confirm-identity")
      .status,
  ).toBe(1);
  expect(
    recovery("begin", "full", account, account, "--confirm-identity").status,
  ).toBe(1);
  expect(
    recovery("begin", "restore", installation, account, "--confirm-identity")
      .status,
  ).toBe(1);

  const first = await addVirtualKey(page);
  const { connection } = first;
  const bootstrapKey = JSON.parse(
    readFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "bootstrap-key"),
      "utf8",
    ),
  );
  await connection.send("WebAuthn.addCredential", {
    authenticatorId: first.authenticatorId,
    credential: bootstrapKey,
  });
  await signIn(page, 204);
  const viewport = page.viewportSize()!;
  await page.setViewportSize({ width: 360, height: 800 });
  await page.getByLabel("Language").selectOption("de");
  await expect(
    page.getByRole("heading", { name: "Installationsverwaltung" }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(360);
  await page.getByLabel("Sprache").selectOption("en");
  await page.setViewportSize(viewport);
  const currentCard = page
    .locator("section,article,.mantine-Paper-root")
    .filter({ hasText: "Used for this sign-in" })
    .last();
  await expect(
    currentCard.getByText("Eligible", { exact: true }),
  ).toBeVisible();

  const inventory = await (
    await page.request.get("/api/identity/authenticators")
  ).json();
  const acting = inventory.authenticators.find(
    (key: { currentSession: boolean }) => key.currentSession,
  ).reference as string;
  expect(
    (await write(page.request, "authenticators/verify", {})).status(),
  ).toBe(403);
  expect(
    (
      await write(page.request, "authenticators/options", {
        action: "rename",
        target: acting,
        label: "Expired",
      })
    ).status(),
  ).toBe(200);
  sql(
    "UPDATE secpal.identity_management_challenge SET expires_at = clock_timestamp() - interval '1 second'",
  );
  expect(
    (await write(page.request, "authenticators/verify", {})).status(),
  ).toBe(403);

  await currentCard.getByRole("button", { name: "Rename key" }).click();
  await page.getByLabel("Security key name").fill("Emergency spare");
  await page.getByRole("button", { name: "Verify with security key" }).click();
  await expect(
    page.getByRole("heading", { name: "Emergency spare" }),
  ).toBeVisible();

  const oldBrowser = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  await oldBrowser.addCookies(await page.context().cookies());
  expect((await oldBrowser.request.get(adminPath)).status()).toBe(200);
  await page.getByRole("button", { name: "Add security key" }).click();
  await expect(
    page.getByRole("heading", { name: "Administrator recovery" }),
  ).toBeVisible();
  await attachFixtureAttestation(page);
  const liveFirst = (
    await connection.send("WebAuthn.getCredentials", {
      authenticatorId: first.authenticatorId,
    })
  ).credentials[0]!;
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: first.authenticatorId,
  });
  const third = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: virtualOptions,
  });
  await registerRecoveryKey(page);
  const addition = await approvalFor(page);
  expect(recovery("inspect", addition.id).stdout).toContain(addition.approval);
  expect(recovery("activate", addition.id, addition.approval).status).toBe(1);
  const beforeAddition = sql("SELECT count(*) FROM secpal.identity_credential");
  await signIn(page, 401);
  expect((await oldBrowser.request.get(adminPath)).status()).toBe(200);
  expect(activateRecovery(addition.id, "0".repeat(64), "stale").status).toBe(1);
  expect(
    activateRecovery(addition.id, addition.approval, "software").status,
  ).toBe(1);
  expect(sql("SELECT count(*) FROM secpal.identity_credential")).toBe(
    beforeAddition,
  );
  const added = activateRecovery(addition.id, addition.approval);
  expect(added.status, added.stderr).toBe(0);
  expect((await oldBrowser.request.get(adminPath)).status()).toBe(401);
  await oldBrowser.close();
  await page.goto("/recovery");
  await expect(
    page.getByText("The administrator's new security keys are active."),
  ).toBeVisible();
  await signIn(page, 204);
  const newKey = (
    await (await page.request.get("/api/identity/authenticators")).json()
  ).authenticators.find(
    (key: { currentSession: boolean }) => key.currentSession,
  ).reference as string;

  // A planned replacement revokes the old key while preserving two eligible devices.
  await page
    .getByRole("heading", { name: "Emergency spare" })
    .locator("..")
    .locator("..")
    .getByRole("button", { name: "Revoke key" })
    .click();
  await page.getByRole("button", { name: "Verify with security key" }).click();
  await expect(
    page.getByText(
      "The key was revoked and all administrator sessions were closed.",
    ),
  ).toBeVisible();
  await signIn(page, 204);

  // The key being revoked cannot authorize its own revocation.
  const challenge = await write(page.request, "authenticators/options", {
    action: "revoke",
    target: newKey,
  });
  const options = await challenge.json();
  const proof = await page.evaluate(async (options) => {
    const credential = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
    });
    return (credential as PublicKeyCredential).toJSON();
  }, options);
  expect(
    (await write(page.request, "authenticators/verify", proof)).status(),
  ).toBe(403);
  expect(sql("SELECT count(*) FROM secpal.administrator_assurance")).toBe("1");

  // Revoke the unavailable reserve key with the surviving hardware credential.
  const reserve = sql(
    "SELECT reference FROM secpal.identity_credential WHERE id = decode('abcd', 'hex')",
  );
  expect(
    (
      await write(page.request, "authenticators/options", {
        action: "revoke",
        target: reserve,
      })
    ).status(),
  ).toBe(200);
  const revokeOptions = await (
    await write(page.request, "authenticators/options", {
      action: "revoke",
      target: reserve,
    })
  ).json();
  const revokeProof = await page.evaluate(async (options) => {
    const credential = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
    });
    return (credential as PublicKeyCredential).toJSON();
  }, revokeOptions);
  expect(
    (await write(page.request, "authenticators/verify", revokeProof)).status(),
  ).toBe(200);
  expect((await page.request.get(adminPath)).status()).toBe(401);
  expect((await write(page.request, "login/options")).status()).toBe(403);

  const expired = beginRecovery("quorum");
  sql(
    "UPDATE secpal.identity_recovery SET issued_at = clock_timestamp() - interval '2 minutes', expires_at = clock_timestamp() - interval '1 minute'",
  );
  expect(
    (
      await write(page.request, "recovery/redeem", { code: expired.code })
    ).status(),
  ).toBe(401);
  const scoped = beginRecovery("quorum");
  expect(
    recovery("begin", "full", installation, account, "--confirm-identity")
      .status,
  ).toBe(1);
  await redeemInUi(page, scoped.code);
  await expect(
    page.getByRole("button", { name: "Verify remaining security key" }),
  ).toBeVisible();
  expect(
    (
      await write(page.request, "recovery/redeem", { code: scoped.code })
    ).status(),
  ).toBe(401);
  expect((await write(page.request, "recovery/options")).status()).toBe(401);

  // The revoked key has a browser-valid signature but cannot prove the surviving factor.
  const surviving = (
    await connection.send("WebAuthn.getCredentials", {
      authenticatorId: third.authenticatorId,
    })
  ).credentials[0]!;
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: third.authenticatorId,
  });
  const wrong = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: virtualOptions,
  });
  await connection.send("WebAuthn.addCredential", {
    authenticatorId: wrong.authenticatorId,
    credential: liveFirst,
  });
  const rejected = page.waitForResponse(
    "**/api/identity/recovery/proof/verify",
  );
  await page
    .getByRole("button", { name: "Verify remaining security key" })
    .click();
  expect((await rejected).status()).toBe(401);
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: wrong.authenticatorId,
  });
  const survivor = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: virtualOptions,
  });
  await connection.send("WebAuthn.addCredential", {
    authenticatorId: survivor.authenticatorId,
    credential: surviving,
  });
  await page
    .getByRole("button", { name: "Verify remaining security key" })
    .click();
  await expect(
    page.getByRole("button", { name: "Register new security key" }),
  ).toBeVisible();
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: survivor.authenticatorId,
  });
  const quorumNew = await connection.send("WebAuthn.addVirtualAuthenticator", {
    options: virtualOptions,
  });
  await registerRecoveryKey(page);
  const quorum = await approvalFor(page);
  const repaired = activateRecovery(quorum.id, quorum.approval);
  expect(repaired.status, repaired.stderr).toBe(0);
  expect(activateRecovery(quorum.id, quorum.approval, "stale").status).toBe(1);
  await signIn(page, 204);

  // Starting or discarding a locally authorized request leaves existing authority in place.
  const abandoned = beginRecovery("full");
  expect(recovery("target").stdout).toContain(abandoned.id);
  expect((await page.request.get(adminPath)).status()).toBe(200);
  const contenders = await Promise.all([
    browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true }),
    browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true }),
  ]);
  const redemption = await Promise.all(
    contenders.map(({ request }) =>
      write(request, "recovery/redeem", { code: abandoned.code }),
    ),
  );
  expect(redemption.map((response) => response.status()).sort()).toEqual([
    200, 401,
  ]);
  await Promise.all(contenders.map((context) => context.close()));
  expect(recovery("discard", abandoned.id).status).toBe(0);
  expect(
    (
      await write(page.request, "recovery/redeem", { code: abandoned.code })
    ).status(),
  ).toBe(401);
  const full = beginRecovery("full");
  expect((await page.request.get(adminPath)).status()).toBe(200);
  const oldKey = (
    await connection.send("WebAuthn.getCredentials", {
      authenticatorId: quorumNew.authenticatorId,
    })
  ).credentials[0]!;
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: quorumNew.authenticatorId,
  });
  await redeemInUi(page, full.code);
  const replacementOne = await connection.send(
    "WebAuthn.addVirtualAuthenticator",
    { options: virtualOptions },
  );
  await registerRecoveryKey(page);
  await expect(
    page.getByText("1 of 2 new security keys awaiting activation"),
  ).toBeVisible();
  const firstReplacement = (
    await connection.send("WebAuthn.getCredentials", {
      authenticatorId: replacementOne.authenticatorId,
    })
  ).credentials[0]!;
  await connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: replacementOne.authenticatorId,
  });
  const replacementTwo = await connection.send(
    "WebAuthn.addVirtualAuthenticator",
    { options: virtualOptions },
  );
  await registerRecoveryKey(page);
  const staged = await approvalFor(page);
  const secondId = sql(
    "SELECT encode(id, 'hex') FROM secpal.identity_recovery_credential WHERE slot = 2",
  );
  const previousGeneration = sql(
    "SELECT generation FROM secpal.installation_identity_authority",
  );
  sql(
    `ALTER TABLE secpal.identity_credential ADD CONSTRAINT fixture_reject_second CHECK (id <> decode('${secondId}', 'hex')) NOT VALID`,
  );
  try {
    expect(activateRecovery(staged.id, staged.approval).status).toBe(1);
    expect(
      sql("SELECT generation FROM secpal.installation_identity_authority"),
    ).toBe(previousGeneration);
    expect(
      sql(
        "SELECT count(*) FROM secpal.identity_credential WHERE revoked_at IS NULL",
      ),
    ).toBe("2");
    expect((await page.request.get(adminPath)).status()).toBe(200);
  } finally {
    sql(
      "ALTER TABLE secpal.identity_credential DROP CONSTRAINT fixture_reject_second",
    );
  }
  const recovered = activateRecovery(staged.id, staged.approval);
  expect(recovered.status, recovered.stderr).toBe(0);
  expect((await page.request.get(adminPath)).status()).toBe(401);
  expect(
    sql(
      "SELECT count(*) FROM secpal.identity_credential WHERE revoked_at IS NULL",
    ),
  ).toBe("2");
  expect(
    sql(
      "SELECT count(*) FROM secpal.identity_security_event WHERE event = 'activated'",
    ),
  ).toBe("3");
  expect(bootstrap("begin").status).toBe(1);
  await signIn(page, 204);
  const active = (await page.context().cookies()).find(
    ({ name }) => name === "__Host-secpal-session",
  )!;
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "active-session-header"),
    `Cookie: ${active.name}=${active.value}\n`,
    { mode: 0o600 },
  );
  saveCredential("pre-restore-key", firstReplacement);
  saveCredential("replaced-key", oldKey);
});

test("post-restore recovery renews only the existing installation administrator", async ({
  page,
}, info) => {
  test.skip(
    info.project.name !== "desktop" ||
      process.env.SECPAL_TEST_DATABASE !== "secpal_recovery",
    "Uses the isolated logical restore",
  );
  test.setTimeout(90_000);
  const { installation, account } = target();
  expect((await page.request.get(adminPath)).status()).toBe(401);
  expect((await write(page.request, "login/options")).status()).toBe(503);
  expect(
    recovery("begin", "full", installation, account, "--confirm-identity")
      .status,
  ).toBe(1);
  const flow = beginRecovery("restore");
  await redeemInUi(page, flow.code);
  await attachFixtureAttestation(page);
  const one = await addVirtualKey(page);
  await registerRecoveryKey(page);
  await expect(
    page.getByText("1 of 2 new security keys awaiting activation"),
  ).toBeVisible();
  // Keep the other restored key for a separate, concurrent approval session.
  const spare = await one.connection.send("WebAuthn.getCredentials", {
    authenticatorId: one.authenticatorId,
  });
  saveCredential("field-second-key", spare.credentials);
  await one.connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: one.authenticatorId,
  });
  const two = await one.connection.send("WebAuthn.addVirtualAuthenticator", {
    options: virtualOptions,
  });
  await registerRecoveryKey(page);
  const staged = await approvalFor(page);
  expect(activateRecovery(staged.id, staged.approval, "stale").status).toBe(1);
  expect((await write(page.request, "login/options")).status()).toBe(503);
  const restored = activateRecovery(staged.id, staged.approval);
  expect(restored.status, restored.stderr).toBe(0);
  expect(target()).toEqual({ installation, account });
  expect(
    sql(
      "SELECT count(*) FROM secpal.identity_credential WHERE revoked_at IS NULL",
    ),
  ).toBe("2");
  expect(bootstrap("begin").status).toBe(1);
  await signIn(page, 204);
  const restoredCredentials = await one.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: two.authenticatorId },
  );
  saveCredential(
    "restored-administrator-key",
    restoredCredentials.credentials[0],
  );

  await one.connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: two.authenticatorId,
  });
  const historical = await one.connection.send(
    "WebAuthn.addVirtualAuthenticator",
    { options: virtualOptions },
  );
  for (const name of ["pre-restore-key", "replaced-key"]) {
    const credential = JSON.parse(
      readFileSync(join(process.env.SECPAL_TEST_FIXTURE!, name), "utf8"),
    );
    await one.connection.send("WebAuthn.clearCredentials", {
      authenticatorId: historical.authenticatorId,
    });
    await one.connection.send("WebAuthn.addCredential", {
      authenticatorId: historical.authenticatorId,
      credential,
    });
    await signIn(page, 401);
  }
});

function localStatus(
  address: string,
  method: "GET" | "POST",
  path: string,
  headers?: Record<string, string>,
  body?: string,
): Promise<number> {
  const { port } = new URL(origin);
  const socketPath = process.env.SECPAL_TEST_SOCKET;
  const send = socketPath ? httpRequest : httpsRequest;
  const connection = socketPath
    ? { socketPath }
    : {
        hostname: "127.0.0.1",
        port,
        servername: "localhost",
        rejectUnauthorized: false,
        localAddress: address,
      };
  return new Promise((resolve, reject) => {
    const probe = send(
      {
        ...connection,
        method,
        path: `/api/identity/${path}`,
        headers,
      },
      (response) => {
        response.resume();
        resolve(response.statusCode!);
      },
    );
    probe.setTimeout(5000, () =>
      probe.destroy(new Error("Local identity probe timed out")),
    );
    probe.on("error", reject);
    probe.end(body);
  });
}

async function reachLimit(
  probe: () => Promise<number>,
  allowed: number,
  expectedStatus: number,
) {
  for (let attempt = 0; attempt <= allowed; attempt++) {
    const status = await probe();
    if (status === 429) return;
    expect(status).toBe(expectedStatus);
  }
  throw new Error("Identity policy did not enforce its request allowance");
}

test("identity rate limits isolate unrelated callers and credential management", async ({
  page,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated PostgreSQL and virtual authenticator fixture",
  );
  const key = await addVirtualKey(page);
  await key.connection.send("WebAuthn.addCredential", {
    authenticatorId: key.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "pre-restore-key"),
        "utf8",
      ),
    ),
  });
  await signIn(page, 204);
  const { credentials } = await key.connection.send("WebAuthn.getCredentials", {
    authenticatorId: key.authenticatorId,
  });
  saveCredential("pre-restore-key", credentials[0]);

  const first = "127.0.0.2";
  const second = "127.0.0.3";
  const policies = [
    { method: "GET", path: "recovery/progress", limit: 90, expected: 401 },
    { method: "GET", path: "setup/progress", limit: 45, expected: 401 },
    { method: "POST", path: "login/options", limit: 90, expected: 403 },
  ] as const;
  for (const { method, path, limit, expected } of policies) {
    await reachLimit(() => localStatus(first, method, path), limit, expected);
    expect(
      await localStatus(first, method, path, {
        "X-Forwarded-For": "192.0.2.9",
      }),
      path,
    ).toBe(429);
    expect.soft(await localStatus(second, method, path), path).toBe(expected);
  }

  const token = await csrf(page.request);
  const cookies = await page.context().cookies(origin);
  expect(
    await localStatus(
      first,
      "POST",
      "authenticators/options",
      {
        Origin: origin,
        Cookie: cookies.map(({ name, value }) => `${name}=${value}`).join("; "),
        "X-CSRF-Token": token,
        "Content-Type": "application/json",
      },
      JSON.stringify({ action: "add" }),
    ),
  ).toBe(200);
});

test("trusted proxy preserves independent recovery allowances", async ({}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated product listener",
  );
  const trusted = "127.0.0.3";
  const progress = "recovery/progress";
  const first = "2001:db8:1::1";
  const viaProxy = (forwardedFor: string) =>
    localStatus(trusted, "GET", progress, { "X-Forwarded-For": forwardedFor });
  await reachLimit(() => viaProxy(first), 90, 401);
  expect(await viaProxy("2001:db8:1::2")).toBe(429);
  expect(await viaProxy(`192.0.2.9, ${first}`)).toBe(429);
  expect(await viaProxy("2001:db8:2::1")).toBe(401);

  if (!process.env.SECPAL_TEST_SOCKET) {
    // This loopback peer is outside the configured, exact proxy address.
    expect(
      await localStatus("127.0.0.1", "GET", progress, {
        "X-Forwarded-For": first,
      }),
    ).toBe(401);
  }
});

test("ordinary account lifecycle isolates invitations, passkeys, suspension and exact recovery", async ({
  page: administrator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated PostgreSQL and virtual authenticator fixture",
  );
  test.setTimeout(110_000);

  const adminKey = await addVirtualKey(administrator);
  await adminKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: adminKey.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "pre-restore-key"),
        "utf8",
      ),
    ),
  });
  await signIn(administrator, 204);
  const admin = administrator.request;
  const firstContext = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const secondContext = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
    viewport: { width: 360, height: 800 },
    locale: "de-DE",
  });
  const replacementContext = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const first = await firstContext.newPage();
  const second = await secondContext.newPage();
  const replacement = await replacementContext.newPage();
  const firstKey = await addVirtualKey(first);
  await firstKey.connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: firstKey.authenticatorId,
  });
  const synchronized = await firstKey.connection.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        ...virtualOptions,
        transport: "internal",
        defaultBackupEligibility: true,
        defaultBackupState: true,
      },
    },
  );
  const secondKey = await addVirtualKey(second);
  const recoveryKey = await addVirtualKey(replacement);

  async function assertion(
    page: Page,
    options: PublicKeyCredentialRequestOptionsJSON,
  ) {
    return page.evaluate(async (options) => {
      const credential = await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
      });
      return (credential as PublicKeyCredential).toJSON();
    }, options);
  }

  async function verifyAction(
    page: Page,
    path: string,
    action: object,
    status = 200,
  ) {
    const options = await write(page.request, `${path}/options`, action);
    expect(options.status()).toBe(200);
    const proof = await assertion(page, await options.json());
    const changed = await write(page.request, `${path}/verify`, proof);
    expect(changed.status()).toBe(status);
    return changed;
  }

  async function authenticate(page: Page, status: number) {
    const options = await write(page.request, "login/options");
    expect(options.status()).toBe(200);
    const proof = await assertion(page, await options.json());
    expect((await write(page.request, "login/verify", proof)).status()).toBe(
      status,
    );
  }

  async function stage(
    page: Page,
    purpose: "invite" | "recover",
    code: string,
    inUi = false,
  ) {
    const path = `user-enrollment/${purpose}`;
    if (inUi) {
      await page.goto(purpose === "invite" ? "/invite" : "/account/recovery");
      await page.getByLabel("One-time code").fill(code);
      await page.getByRole("button", { name: "Continue with code" }).click();
      const saved = page.waitForResponse(`**/api/identity/${path}/register`);
      await page.getByRole("button", { name: "Create a passkey" }).click();
      expect((await saved).status()).toBe(204);
      const replay = (await saved).request().postDataJSON();
      expect(
        (await write(page.request, `${path}/register`, replay)).status(),
      ).toBe(422);
    } else {
      expect(
        (await write(page.request, `${path}/redeem`, { code })).status(),
      ).toBe(200);
      const options = await (
        await write(page.request, `${path}/options`)
      ).json();
      const credential = await page.evaluate(async (options) => {
        const created = await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
        });
        return (created as PublicKeyCredential).toJSON();
      }, options);
      expect(
        (await write(page.request, `${path}/register`, credential)).status(),
      ).toBe(204);
    }
    const progress = await (
      await page.request.get(`/api/identity/${path}/progress`)
    ).json();
    expect(progress.fingerprint).toMatch(/^[a-f0-9]{64}$/);
    return progress as { requestId: string; fingerprint: string };
  }

  async function accounts() {
    return (await (await admin.get("/api/identity/users")).json()) as {
      accountId: string;
      displayName: string;
      state: string;
    }[];
  }

  async function identity(name: string) {
    return (await accounts()).find((account) => account.displayName === name)!
      .accountId;
  }

  async function codeFor(action: string, target: string) {
    const issued = await verifyAction(administrator, "users", {
      action,
      target,
      identityVerified: true,
    });
    return (await issued.json()).authorization.code as string;
  }

  async function personal(page: Page) {
    const account = await page.request.get("/api/identity/account");
    expect(account.status()).toBe(200);
    return (await account.json()) as {
      accountId: string;
      passkeys: {
        reference: string;
        syncEligible: boolean;
        label: string | null;
      }[];
    };
  }

  await first.goto("/invite");
  await second.goto("/invite");
  await replacement.goto("/account/recovery");
  expect((await first.request.get("/api/identity/users")).status()).toBe(401);
  expect((await first.request.get("/api/identity/account")).status()).toBe(401);
  expect(
    (
      await admin.post("/api/identity/users/options", {
        data: {
          action: "invite",
          name: "Missing CSRF",
          identityVerified: true,
        },
      })
    ).status(),
  ).toBe(403);
  expect(
    (
      await write(admin, "users/options", {
        action: "invite",
        name: "Unverified",
      })
    ).status(),
  ).toBe(400);

  await administrator
    .getByRole("link", { name: "User identity administration" })
    .click();
  await administrator.getByRole("button", { name: "Invite a user" }).click();
  await administrator.getByLabel("User display name").fill("Alex Example");
  await administrator
    .getByRole("checkbox", {
      name: "I independently verified this person's identity.",
    })
    .check();
  const issuance = administrator.waitForResponse(
    "**/api/identity/users/verify",
  );
  await administrator
    .getByRole("button", { name: "Verify and confirm" })
    .click();
  const initialCode = (await (await issuance).json()).authorization.code;
  const alex = await identity("Alex Example");
  sql(
    "UPDATE secpal.user_enrollment SET expires_at = clock_timestamp() - interval '1 second'",
  );
  expect(
    (
      await write(first.request, "user-enrollment/invite/redeem", {
        code: initialCode,
      })
    ).status(),
  ).toBe(401);

  const alexCode = await codeFor("invite", alex);
  expect(
    (
      await write(first.request, "user-enrollment/recover/redeem", {
        code: alexCode,
      })
    ).status(),
  ).toBe(401);
  expect(
    (await write(first.request, "setup/redeem", { code: alexCode })).status(),
  ).toBe(401);
  expect(
    (
      await write(first.request, "recovery/redeem", { code: alexCode })
    ).status(),
  ).toBe(401);
  const stagedAlex = await stage(first, "invite", alexCode, true);
  expect(
    (
      await write(second.request, "user-enrollment/invite/redeem", {
        code: alexCode,
      })
    ).status(),
  ).toBe(401);
  await authenticate(first, 401);

  const issued = await verifyAction(administrator, "users", {
    action: "invite",
    name: "Kim Example",
    identityVerified: true,
  });
  const kim = await identity("Kim Example");
  const stagedKim = await stage(
    second,
    "invite",
    (await issued.json()).authorization.code,
  );
  await verifyAction(
    administrator,
    "users",
    { action: "approve", target: kim, ...stagedAlex, identityVerified: true },
    403,
  );
  await verifyAction(
    administrator,
    "users",
    {
      action: "approve",
      target: alex,
      ...stagedAlex,
      fingerprint: "0".repeat(64),
      identityVerified: true,
    },
    403,
  );
  await verifyAction(administrator, "users", {
    action: "approve",
    target: kim,
    ...stagedKim,
    identityVerified: true,
  });

  await administrator.getByRole("button", { name: "Refresh list" }).click();
  const alexPanel = administrator.locator(".mantine-Paper-root").filter({
    has: administrator.getByRole("heading", { name: "Alex Example" }),
  });
  await alexPanel.getByRole("button", { name: "Approve passkey" }).click();
  await administrator
    .getByLabel("Passkey fingerprint")
    .fill(stagedAlex.fingerprint);
  await administrator
    .getByRole("checkbox", {
      name: "I verified the person and observed them create this passkey for this exact request.",
    })
    .check();
  await administrator
    .getByRole("button", { name: "Verify and confirm" })
    .click();
  await expect(first.getByText("Your passkey is active.")).toBeVisible();

  await first.getByRole("link", { name: "Go to sign-in" }).click();
  await first.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(
    first.getByRole("heading", { name: "My account" }),
  ).toBeVisible();
  expect(await personal(first)).toMatchObject({
    accountId: alex,
    passkeys: [{ syncEligible: true }],
  });
  await authenticate(second, 204);
  await second.goto("/account");
  await expect(
    second.getByRole("heading", { name: "Mein Konto" }),
  ).toBeVisible();
  const accountLogo = second
    .getByRole("link", { name: "SecPal" })
    .locator("img");
  for (const scheme of ["light", "dark"] as const) {
    await second.getByLabel("Darstellung").selectOption(scheme);
    await expect(accountLogo).toHaveAttribute(
      "src",
      `/brand/logo-${scheme}.svg`,
    );
    expect(
      (
        await new AxeBuilder({ page: second })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
          .analyze()
      ).violations,
    ).toEqual([]);
  }
  expect(
    await second.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(360);
  const kimAccount = await personal(second);
  expect(kimAccount).toMatchObject({
    accountId: kim,
    passkeys: [{ syncEligible: false }],
  });
  expect((await first.request.get(adminPath)).status()).toBe(403);
  expect((await first.request.get("/api/identity/users")).status()).toBe(403);
  expect(
    (await first.request.get("/api/identity/authenticators")).status(),
  ).toBe(401);
  expect(
    (
      await write(first.request, "users/options", {
        action: "suspend",
        target: kim,
      })
    ).status(),
  ).toBe(403);
  expect(
    (
      await write(first.request, "account/options", {
        action: "rename",
        target: kimAccount.passkeys[0]!.reference,
        name: "Wrong account",
      })
    ).status(),
  ).toBe(403);
  expect((await write(first.request, "account/verify", {})).status()).toBe(403);
  expect((await write(first.request, "account/enroll/options")).status()).toBe(
    401,
  );
  expect(
    (await write(admin, "account/options", { action: "add" })).status(),
  ).toBe(403);
  expect(
    sql(`
    DO \$\$ BEGIN
      UPDATE secpal.installation_identity_authority SET account_id = '${alex}';
      RAISE EXCEPTION 'User acquired installation authority';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END \$\$
  `),
  ).toBe("DO");

  const firstReference = (await personal(first)).passkeys[0]!.reference;
  const rename = await write(first.request, "account/options", {
    action: "rename",
    target: firstReference,
    name: "Primary provider",
  });
  expect(rename.status()).toBe(200);
  expect(
    (
      await write(
        first.request,
        "account/verify",
        await assertion(second, await rename.json()),
      )
    ).status(),
  ).toBe(403);
  expect((await personal(first)).passkeys[0]!.label).toBeNull();
  await verifyAction(first, "account", {
    action: "rename",
    target: firstReference,
    name: "Primary provider",
  });
  expect((await personal(first)).passkeys[0]!.label).toBe("Primary provider");
  await verifyAction(
    first,
    "account",
    { action: "revoke", target: firstReference },
    403,
  );

  await first.reload();
  await first.getByRole("button", { name: "Add a passkey" }).click();
  await expect(
    first.getByRole("button", { name: "Create a passkey" }),
  ).toBeVisible();
  const copied = (
    await firstKey.connection.send("WebAuthn.getCredentials", {
      authenticatorId: synchronized.authenticatorId,
    })
  ).credentials[0]!;
  await firstKey.connection.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: synchronized.authenticatorId,
  });
  const reserve = await firstKey.connection.send(
    "WebAuthn.addVirtualAuthenticator",
    { options: virtualOptions },
  );
  await first.getByRole("button", { name: "Create a passkey" }).click();
  await expect(first.getByText("Your passkey is active.")).toBeVisible();
  await expect(first.getByText("Passkey 2", { exact: true })).toBeVisible();
  await expect
    .poll(async () => (await personal(first)).passkeys.length)
    .toBe(2);
  await verifyAction(first, "account", {
    action: "revoke",
    target: firstReference,
  });
  expect((await first.request.get("/api/identity/account")).status()).toBe(401);
  expect((await personal(second)).accountId).toBe(kim);
  await authenticate(first, 204);
  const reserveCredential = (
    await firstKey.connection.send("WebAuthn.getCredentials", {
      authenticatorId: reserve.authenticatorId,
    })
  ).credentials[0]!;

  const staleOptions = await (
    await write(first.request, "login/options")
  ).json();
  const staleLogin = await assertion(first, staleOptions);
  await verifyAction(administrator, "users", {
    action: "suspend",
    target: alex,
  });
  expect((await first.request.get("/api/identity/account")).status()).toBe(401);
  expect((await personal(second)).accountId).toBe(kim);
  // A different browser preserves the stale challenge while a fresh login is tried.
  await recoveryKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: recoveryKey.authenticatorId,
    credential: reserveCredential,
  });
  await authenticate(replacement, 401);
  await recoveryKey.connection.send("WebAuthn.clearCredentials", {
    authenticatorId: recoveryKey.authenticatorId,
  });
  await verifyAction(administrator, "users", {
    action: "reactivate",
    target: alex,
  });
  expect(
    (await write(first.request, "login/verify", staleLogin)).status(),
  ).toBe(401);
  await authenticate(first, 204);

  const recoveryCode = await codeFor("recover", alex);
  expect(
    (
      await write(replacement.request, "user-enrollment/invite/redeem", {
        code: recoveryCode,
      })
    ).status(),
  ).toBe(401);
  const staged = await stage(replacement, "recover", recoveryCode, true);
  await authenticate(replacement, 401);
  expect((await personal(first)).accountId).toBe(alex);
  const decision = {
    action: "approve",
    target: alex,
    ...staged,
    identityVerified: true,
  };
  sql(`
    CREATE FUNCTION secpal.reject_user_recovery() RETURNS trigger LANGUAGE plpgsql AS \$\$
    BEGIN IF NEW.purpose = 'recover' AND NEW.event = 'activated' THEN RAISE EXCEPTION 'Injected failure'; END IF;
    RETURN NEW; END \$\$;
    CREATE TRIGGER reject_user_recovery BEFORE INSERT ON secpal.identity_security_event
      FOR EACH ROW EXECUTE FUNCTION secpal.reject_user_recovery()
  `);
  try {
    await verifyAction(administrator, "users", decision, 503);
    expect((await personal(first)).accountId).toBe(alex);
    await authenticate(replacement, 401);
  } finally {
    sql(
      "DROP TRIGGER reject_user_recovery ON secpal.identity_security_event; DROP FUNCTION secpal.reject_user_recovery()",
    );
  }
  await verifyAction(administrator, "users", decision);
  expect((await first.request.get("/api/identity/account")).status()).toBe(401);
  await authenticate(first, 401);
  await firstKey.connection.send("WebAuthn.clearCredentials", {
    authenticatorId: reserve.authenticatorId,
  });
  await firstKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: reserve.authenticatorId,
    credential: copied,
  });
  await authenticate(first, 401);
  await verifyAction(administrator, "users", decision, 403);
  await authenticate(replacement, 204);
  expect(await personal(replacement)).toMatchObject({
    accountId: alex,
    passkeys: [{ syncEligible: false }],
  });
  expect(await personal(second)).toEqual(kimAccount);
  expect((await admin.get(adminPath)).status()).toBe(200);
  expect(sql("SELECT count(*) FROM secpal.administrator_assurance")).toBe("1");
  const { credentials } = await adminKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: adminKey.authenticatorId,
    },
  );
  saveCredential("pre-restore-key", credentials[0]);
});

async function fixtureTenantKey(
  page: Page,
  id: string,
  name: string,
  kind: "passkey" | "hardware",
) {
  const model =
    kind === "hardware"
      ? sql("SELECT known_models[1] FROM secpal.fido_metadata")
      : null;
  if (kind === "hardware") expect(model).toMatch(/^[a-f0-9-]{36}$/);
  const fixtureOptions = run("dotnet", [
    fixture,
    "tenant-key-options",
    id,
    kind,
    name,
  ]);
  expect(fixtureOptions.status, fixtureOptions.stderr).toBe(0);
  const options = JSON.parse(fixtureOptions.stdout);
  if (kind === "passkey") {
    // Keep the single personal credential discoverable, and attest hardware separately.
    options.authenticatorSelection.residentKey = "required";
  }
  const raw = await page.evaluate(async (options) => {
    const created = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
    });
    return (created as PublicKeyCredential).toJSON();
  }, options);
  const parsed = run(
    "dotnet",
    [fixture, "tenant-key-material"],
    JSON.stringify(raw),
  );
  expect(parsed.status, parsed.stderr).toBe(0);
  const credential = JSON.parse(parsed.stdout) as {
    id: string;
    key: string;
  };
  expect(credential.id).toMatch(/^[A-F0-9]+$/);
  expect(credential.key).toMatch(/^[A-F0-9]+$/);
  // The fixture uses synthetic devices only. Production qualification requires
  // verified attestation; the fixture seeds the resulting evidence directly.
  return sql(`WITH added AS (INSERT INTO secpal.identity_credential
      (id, account_id, account_kind, public_key, signature_counter, aaguid, metadata_serial, attestation_batch_key, attestation_chain_keys)
      VALUES (decode('${credential.id}', 'hex'), '${id}', 'user', decode('${credential.key}', 'hex'), 0,
      ${kind === "hardware" ? `'${model}', (SELECT serial FROM secpal.fido_metadata), repeat('a',64), ARRAY[repeat('a',64)]` : "NULL, NULL, NULL, NULL"}) RETURNING reference) SELECT reference FROM added;`);
}

async function fixtureAssertion(
  page: Page,
  options: PublicKeyCredentialRequestOptionsJSON,
) {
  return page.evaluate(async (options) => {
    const credential = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
    });
    return (credential as PublicKeyCredential).toJSON();
  }, options);
}

async function tenantPost(
  request: APIRequestContext,
  path: string,
  data?: unknown,
  status: number | number[] = 204,
) {
  const response = await request.post(path, {
    headers: { Origin: origin, "X-CSRF-Token": await csrf(request) },
    data,
  });
  expect(
    Array.isArray(status) ? status : [status],
    `${path}: ${await response.text()}`,
  ).toContain(response.status());
  return response;
}

type AuthorityEvidence = {
  requestId: string;
  fingerprint: string;
  purpose?: string;
};
async function tenantApproval(
  page: Page,
  path: string,
  evidence: AuthorityEvidence,
  status = 204,
  changed?: AuthorityEvidence,
) {
  const request = {
    requestId: evidence.requestId,
    fingerprint: evidence.fingerprint,
    confirmed: true,
  };
  const assertion = await fixtureAssertion(
    page,
    await (
      await tenantPost(page.request, `${path}/options`, request, 200)
    ).json(),
  );
  return tenantPost(
    page.request,
    `${path}/verify`,
    {
      request: changed ? { ...changed, confirmed: true } : request,
      assertion,
    },
    status,
  );
}

async function recoverFixturePersonalIdentity(
  operator: Page,
  page: Page,
  account: string,
  wasSuspended = false,
) {
  const act = async (action: object) => {
    const options = await write(operator.request, "users/options", action);
    expect(options.status()).toBe(200);
    const changed = await write(
      operator.request,
      "users/verify",
      await fixtureAssertion(operator, await options.json()),
    );
    expect(changed.status()).toBe(200);
    return changed.json();
  };
  const issued = await act({
    action: "recover",
    target: account,
    identityVerified: true,
  });
  await page.goto("/account/recovery");
  const enroll = "user-enrollment/recover";
  expect(
    (
      await write(page.request, `${enroll}/redeem`, {
        code: issued.authorization.code,
      })
    ).status(),
  ).toBe(200);
  const options = await (await write(page.request, `${enroll}/options`)).json();
  const passkey = await page.evaluate(async (options) => {
    const credential = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
    });
    return (credential as PublicKeyCredential).toJSON();
  }, options);
  expect(
    (await write(page.request, `${enroll}/register`, passkey)).status(),
  ).toBe(204);
  const progress = await (
    await page.request.get(`/api/identity/${enroll}/progress`)
  ).json();
  await act({
    action: "approve",
    target: account,
    requestId: progress.requestId,
    fingerprint: progress.fingerprint,
    identityVerified: true,
  });
  if (wasSuspended) {
    await act({ action: "reactivate", target: account });
  }
  const login = await (await write(page.request, "login/options")).json();
  expect(
    (
      await write(
        page.request,
        "login/verify",
        await fixtureAssertion(page, login),
      )
    ).status(),
  ).toBe(204);
}

test("tenant WORK isolates real memberships, scopes, delegation and temporal access", async ({
  page: operator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(155_000);
  const adminKey = await addVirtualKey(operator);
  await adminKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: adminKey.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "pre-restore-key"),
        "utf8",
      ),
    ),
  });
  await signIn(operator, 204);
  const operatorRequest = operator.request;
  const site = process.env.SECPAL_IDENTITY_ORIGIN!;
  async function browserUser(name: string, hardware: boolean, german = false) {
    const context = await browser.newContext({
      baseURL: origin,
      ignoreHTTPSErrors: true,
      locale: german ? "de-DE" : "en-US",
      viewport: german
        ? { width: 360, height: 800 }
        : { width: 1280, height: 900 },
      colorScheme: german ? "dark" : "light",
    });
    const page = await context.newPage();
    await page.goto("/");
    const virtual = await addVirtualKey(page);
    const id = sql("SELECT gen_random_uuid()");
    sql(`INSERT INTO secpal.identity_account (id, kind, activated_at) VALUES ('${id}', 'user', now());
      INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
      SELECT '${id}', id, '${name}', 'active' FROM secpal.installation;`);

    await fixtureTenantKey(page, id, name, "passkey");
    const keys = hardware
      ? [
          await fixtureTenantKey(page, id, name, "hardware"),
          await fixtureTenantKey(page, id, name, "hardware"),
          await fixtureTenantKey(page, id, name, "hardware"),
        ]
      : [];
    const result = page.waitForResponse("**/api/identity/login/verify");
    await page
      .getByRole("button", {
        name: german ? "Mit Passkey anmelden" : "Sign in with a passkey",
      })
      .click();
    expect((await result).status()).toBe(204);
    const credentials = await virtual.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: virtual.authenticatorId },
    );
    saveCredential(
      `tenant-${name}-key`,
      credentials.credentials.find((key) => key.isResidentCredential),
    );
    return { context, page, request: page.request, id, keys, virtual };
  }

  type User = Awaited<ReturnType<typeof browserUser>>;
  const leadA = await browserUser("Tenant A lead", true);
  const leadB = await browserUser("Tenant B lead", true, true);
  const userA = await browserUser("Tenant A only", false);
  const userB = await browserUser("Tenant B only", false);
  const dual = await browserUser("Dual", true);
  expect(
    sql(
      `SELECT count(*) FROM secpal.tenant_hardware_assurance WHERE account_id IN ('${leadA.id}', '${leadB.id}', '${dual.id}')`,
    ),
  ).toBe("0");

  async function read<T>(
    request: APIRequestContext,
    path: string,
    status = 200,
  ) {
    const response = await request.get(path);
    expect(response.status(), path).toBe(status);
    return response.json() as Promise<T>;
  }

  const post = tenantPost;

  const personal = "/api/identity/tenants";
  const establish = "/api/identity/tenant-establishment";
  const sample = {
    legalForm: "GmbH",
    street: "Hafenstraße 1",
    city: "Hamburg",
    postalCode: "20457",
    country: "DE",
  };
  expect(await read(operatorRequest, personal)).toEqual([]);
  const unproven = {
    profile: { ...sample, legalName: "Unproven GbR" },
    firstAdministrator: leadA.id,
    administratorRole: "Lead",
  };
  expect(
    (
      await write(operatorRequest, "tenant-establishment", {
        request: unproven,
        assertion: {},
      })
    ).status(),
  ).toBe(403);
  const challenge = await (
    await post(operatorRequest, `${establish}/options`, unproven, 200)
  ).json();
  const proofForUnproven = await operator.evaluate(async (options) => {
    const credential = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
    });
    return (credential as PublicKeyCredential).toJSON();
  }, challenge);
  await post(
    operatorRequest,
    establish,
    {
      request: { ...unproven, firstAdministrator: leadB.id },
      assertion: proofForUnproven,
    },
    403,
  );
  await post(
    operatorRequest,
    establish,
    { request: unproven, assertion: proofForUnproven },
    403,
  );
  expect((await leadA.request.get(`${establish}/hardware`)).status()).toBe(403);

  await post(
    leadA.request,
    `${personal}/hardware/proof/options`,
    undefined,
    403,
  );
  const hardwareApproval = `${establish}/approval/hardware`;
  const replacement = `${personal}/hardware/replace`;
  const stageSet = async (user: User, first: string, second: string) =>
    (await (
      await post(
        user.request,
        `${personal}/hardware/set`,
        {
          first,
          second,
          independenceConfirmed: true,
        },
        200,
      )
    ).json()) as AuthorityEvidence;

  await post(
    leadA.request,
    `${personal}/hardware/set`,
    {
      first: leadA.keys[0],
      second: leadB.keys[0],
      independenceConfirmed: true,
    },
    403,
  );
  for (const user of [leadA, leadB, dual]) {
    const pending = await stageSet(user, user.keys[0]!, user.keys[1]!);
    expect(pending.purpose).toBe("initial");
    expect(pending).toMatchObject({
      identityId: user.id,
      firstReference: user.keys[0],
      secondReference: user.keys[1],
    });
    if (user === leadA) {
      await post(
        leadA.request,
        `${hardwareApproval}/options`,
        { ...pending, confirmed: true },
        403,
      );
      await tenantApproval(operator, hardwareApproval, pending, 403, {
        ...pending,
        fingerprint: "0".repeat(64),
      });
      await post(
        leadA.request,
        `${personal}/hardware/proof/options`,
        undefined,
        403,
      );
    }
    await tenantApproval(operator, hardwareApproval, pending);
  }

  for (const [lead, label] of [
    [leadA, "Elbe Security GmbH"],
    [leadB, "Rhine Services GmbH"],
  ] as const) {
    await operator.goto("/administration/tenants");
    await operator.getByLabel("Legal name").fill(label);
    await operator.getByLabel("Legal form").fill(sample.legalForm);
    await operator.getByLabel("Street and building number").fill(sample.street);
    await operator.getByLabel("City").fill(sample.city);
    await operator.getByLabel("Postal code").fill(sample.postalCode);
    await operator
      .getByLabel("Country code (two letters)")
      .fill(sample.country);
    await operator
      .getByLabel("First administrator’s identity reference")
      .fill(lead.id);
    await operator.getByRole("button", { name: "Establish a tenant" }).click();
    await expect(operator.getByRole("status")).toContainText(
      "Tenant established",
    );
  }

  type Membership = { id: string; accountId: string; state: string };
  type Personal = {
    membershipId: string;
    legalName: string;
    state: string;
    selected: boolean;
  };
  type Role = { id: string; name: string };
  type Effective = { permissions: number; hardwareVerified: boolean };

  const memberships = (user: User) => read<Personal[]>(user.request, personal);
  async function select(user: User, membershipId: string, status = 204) {
    await post(user.request, `${personal}/select`, { membershipId }, status);
    return `/api/work/tenants/${membershipId}`;
  }
  async function prove(user: User) {
    const options = await (
      await post(
        user.request,
        `${personal}/hardware/proof/options`,
        undefined,
        200,
      )
    ).json();
    const proof = await user.page.evaluate(async (options) => {
      const credential = await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
      });
      return (credential as PublicKeyCredential).toJSON();
    }, options);
    await post(user.request, `${personal}/hardware/proof/verify`, proof);
    await post(user.request, `${personal}/hardware/proof/verify`, proof, 403);
  }

  const aMember = (await memberships(leadA))[0]!.membershipId;
  const bMember = (await memberships(leadB))[0]!.membershipId;
  const workA = await select(leadA, aMember);
  const workB = await select(leadB, bMember);
  const effective = (user: User, work: string) =>
    read<Effective>(user.request, `${work}/effective`);
  expect(await effective(leadA, workA)).toMatchObject({
    permissions: 31,
    hardwareVerified: false,
  });
  await read(leadA.request, `${workA}/roles`, 403);
  await post(
    operatorRequest,
    `${personal}/select`,
    { membershipId: aMember },
    403,
  );
  await read(operatorRequest, `${workA}/effective`, 403);
  await post(
    userA.request,
    `${personal}/hardware/proof/options`,
    undefined,
    403,
  );
  await prove(leadA);
  const target = { membershipId: aMember };
  const stillLive = await fixtureAssertion(
    leadA.page,
    await (
      await post(leadA.request, `${personal}/recovery/options`, target, 200)
    ).json(),
  );
  await post(
    leadA.request,
    `${personal}/recovery/request`,
    { request: target, assertion: stillLive },
    403,
  );

  await prove(leadB);
  expect(await effective(leadA, workA)).toMatchObject({
    permissions: 31,
    hardwareVerified: true,
  });

  await leadA.page.goto(`/work/${aMember}`);
  const effectiveTab = leadA.page.getByRole("tab", {
    name: "Your effective permissions",
  });
  await expect(effectiveTab).toBeVisible();
  await effectiveTab.focus();
  await leadA.page.keyboard.press("ArrowRight");
  await expect(
    leadA.page.getByRole("tab", { name: "Legal entity profile" }),
  ).toBeFocused();
  await leadA.page.keyboard.press("Enter");
  await leadA.page.getByLabel("Trading name (optional)").fill("Elbe");
  await leadA.page.getByRole("button", { name: "Save changes" }).click();
  await expect(leadA.page.getByRole("status")).toContainText("Changes saved");
  await leadA.page.getByRole("tab", { name: "Roles" }).click();
  const definition = leadA.page
    .locator("form")
    .filter({ has: leadA.page.getByRole("button", { name: "Define a role" }) });
  await definition.getByLabel("Role name").fill("Read legal profile");
  await definition
    .getByRole("checkbox", { name: "View legal entity profile" })
    .check();
  await definition.getByRole("button", { name: "Define a role" }).click();
  await expect(
    leadA.page.getByRole("heading", { name: "Read legal profile" }),
  ).toBeVisible();

  await leadB.page.goto(`/work/${bMember}`);
  await leadB.page.getByRole("tab", { name: "Mitgliedschaften" }).click();
  await expect(
    leadB.page.getByRole("heading", { name: "Mitgliedschaften" }),
  ).toBeVisible();
  for (const mode of ["auto", "light", "dark"]) {
    await leadB.page.getByLabel("Darstellung").selectOption(mode);
    expect(
      await leadB.page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(360);
    expect(
      (
        await new AxeBuilder({ page: leadB.page })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
          .analyze()
      ).violations,
    ).toEqual([]);
  }

  const membersAt = (user: User, work: string) =>
    read<Membership[]>(user.request, `${work}/memberships`);
  await leadB.page.getByLabel("Persönliche Identitätsreferenz").fill(userB.id);
  await leadB.page
    .getByRole("button", { name: "Mitgliedschaft hinzufügen" })
    .click();
  await expect(
    leadB.page.getByRole("heading", { name: "Tenant B only" }),
  ).toBeVisible();
  for (const [lead, work, targets] of [
    [leadA, workA, [userA, dual]],
    [leadB, workB, [dual]],
  ] as const) {
    for (const user of targets)
      await post(lead.request, `${work}/memberships`, { accountId: user.id });
  }
  await post(
    leadA.request,
    `${workA}/memberships`,
    { accountId: leadA.id },
    403,
  );
  await post(
    leadA.request,
    `${workA}/memberships/${aMember}`,
    { state: "revoked" },
    403,
  );
  await post(
    leadA.request,
    `${workA}/memberships/${bMember}`,
    { state: "revoked" },
    403,
  );
  expect(
    (await membersAt(leadA, workA)).map(({ accountId }) => accountId).sort(),
  ).toEqual([leadA.id, userA.id, dual.id].sort());
  expect(
    (await membersAt(leadB, workB)).map(({ accountId }) => accountId).sort(),
  ).toEqual([leadB.id, userB.id, dual.id].sort());

  const role = async (lead: User, work: string, name: string) =>
    (await read<Role[]>(lead.request, `${work}/roles`)).find(
      (candidate) => candidate.name === name,
    )!.id;
  await post(leadA.request, `${workA}/roles`, {
    name: "Assignment manager",
    permissions: 16,
  });
  await post(leadB.request, `${workB}/roles`, {
    name: "Profile editor",
    permissions: 2,
  });
  const reader = await role(leadA, workA, "Read legal profile");
  const manager = await role(leadA, workA, "Assignment manager");
  const editor = await role(leadB, workB, "Profile editor");
  const ownerA = await role(leadA, workA, "Tenant administrator");
  const aOnly = (await memberships(userA))[0]!.membershipId;
  const bOnly = (await memberships(userB))[0]!.membershipId;
  const dualA = (await memberships(dual)).find(({ legalName }) =>
    legalName.includes("Elbe"),
  )!.membershipId;
  const dualB = (await memberships(dual)).find(({ legalName }) =>
    legalName.includes("Rhine"),
  )!.membershipId;
  const assign = (
    lead: User,
    work: string,
    member: string,
    targetRole: string,
    status = 204,
    validFrom?: string,
    validUntil?: string,
  ) =>
    post(
      lead.request,
      `${work}/assignments`,
      { membershipId: member, roleId: targetRole, validFrom, validUntil },
      status,
    );
  await assign(leadA, workA, dualA, editor, 403);
  await assign(leadA, workA, bOnly, reader, 403);
  await assign(leadA, workA, aMember, ownerA, 403);
  await leadA.page.getByRole("tab", { name: "Access assignments" }).click();
  await leadA.page
    .getByRole("combobox", { name: "Membership", exact: true })
    .selectOption(aOnly);
  await leadA.page
    .getByRole("combobox", { name: "Role", exact: true })
    .selectOption(reader);
  await leadA.page.getByRole("button", { name: "Assign access" }).click();
  await expect(
    leadA.page.getByRole("heading", { name: "Tenant A only" }),
  ).toBeVisible();
  await assign(leadA, workA, dualA, reader);
  await assign(leadA, workA, dualA, manager);
  await assign(leadB, workB, dualB, editor);
  const workOnlyA = await select(userA, aOnly);
  await select(userA, bOnly, 403);
  const workOnlyB = await select(userB, bOnly);
  await select(userB, aOnly, 403);
  const workDualA = await select(dual, dualA);
  expect((await effective(userA, workOnlyA)).permissions).toBe(1);
  expect((await effective(userB, workOnlyB)).permissions).toBe(0);
  expect((await effective(dual, workDualA)).permissions).toBe(17);
  await prove(dual);
  const delegated = await post(
    dual.request,
    `${workDualA}/assignments`,
    { membershipId: aOnly, roleId: reader },
    403,
  );
  expect(await delegated.json()).toEqual({ reason: "delegation" });
  const workDualB = await select(dual, dualB);
  expect((await effective(dual, workDualB)).permissions).toBe(2);
  await read(dual.request, `${workDualB}/profile`, 403);
  await read(dual.request, `${workDualA}/profile`, 403);
  await read(userA.request, `${workOnlyB}/profile`, 403);
  expect(await read(userA.request, `${workOnlyA}/profile`)).toMatchObject({
    legalName: "Elbe Security GmbH",
    tradingName: "Elbe",
  });

  // Ordinary passkey revocation closes sessions and proofs while leaving the
  // sole tenant administrator and the dual member's assignments intact.
  for (const user of [leadA, dual]) {
    const passkey = sql(`WITH added AS (INSERT INTO secpal.identity_credential
      (id, account_id, account_kind, public_key, signature_counter)
      VALUES (uuid_send(gen_random_uuid()), '${user.id}', 'user', uuid_send(gen_random_uuid()), 0)
      RETURNING reference) SELECT reference FROM added`);
    const before = sql(
      `SELECT generation || '|' || authority_epoch FROM secpal.user_identity WHERE account_id = '${user.id}'`,
    );
    const proof = await fixtureAssertion(
      user.page,
      await (
        await write(user.request, "account/options", {
          action: "revoke",
          target: passkey,
          identityVerified: false,
        })
      ).json(),
    );
    expect((await write(user.request, "account/verify", proof)).status()).toBe(
      200,
    );
    expect((await user.request.get(personal)).status()).toBe(401);
    const after = sql(
      `SELECT generation || '|' || authority_epoch FROM secpal.user_identity WHERE account_id = '${user.id}'`,
    );
    expect(after.split("|")[0]).not.toBe(before.split("|")[0]);
    expect(after.split("|")[1]).toBe(before.split("|")[1]);
    const options = await (await write(user.request, "login/options")).json();
    expect(
      (
        await write(
          user.request,
          "login/verify",
          await fixtureAssertion(user.page, options),
        )
      ).status(),
    ).toBe(204);
  }
  await select(leadA, aMember);
  expect(await effective(leadA, workA)).toMatchObject({
    permissions: 31,
    hardwareVerified: false,
  });
  await prove(leadA);
  await select(dual, dualA);
  expect(await effective(dual, workDualA)).toMatchObject({
    permissions: 17,
    hardwareVerified: false,
  });
  await prove(dual);
  await select(dual, dualB);
  expect((await effective(dual, workDualB)).permissions).toBe(2);

  const revised = await stageSet(leadA, leadA.keys[0]!, leadA.keys[2]!);
  expect(revised.purpose).toBe("replacement");
  await tenantApproval(leadA.page, replacement, revised, 403);
  await tenantApproval(leadA.page, `${replacement}/retain`, revised);
  await tenantApproval(leadA.page, replacement, revised);
  expect(await effective(leadA, workA)).toMatchObject({
    permissions: 31,
    hardwareVerified: false,
  });
  expect(
    sql(
      `SELECT revoked_at IS NOT NULL FROM secpal.identity_credential WHERE reference = '${leadA.keys[1]}'`,
    ),
  ).toBe("t");
  await prove(leadA);

  const tenantA = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${aMember}'`,
  );
  const tenantB = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${bMember}'`,
  );
  const binding =
    sql(`SELECT encode(s.hash, 'hex') || '|' || replace(s.process_id::text, '-', '')
    FROM secpal.identity_session s JOIN secpal.tenant_selection t ON t.session_hash = s.hash WHERE t.membership_id = '${aMember}'`).split(
      "|",
    );
  const context = `SET LOCAL secpal.tenant = '${tenantA}'; SET LOCAL secpal.session = '${binding[0]}';
    SET LOCAL secpal.process = '${binding[1]}'; SET LOCAL secpal.origin = '${site}';`;
  // Send statements separately in one connection so ROLLBACK checks the
  // transaction-local settings without rolling back SET ROLE itself.
  const isolation = run(
    process.env.SECPAL_TEST_ENGINE!,
    [
      "exec",
      "-i",
      process.env.SECPAL_TEST_DB!,
      "psql",
      "-X",
      "-U",
      "postgres",
      "-d",
      "secpal",
      "-Atq",
    ],
    `
    SET ROLE secpal_runtime;
    SELECT current_user;
    SELECT count(*) FROM secpal.tenant;
    BEGIN;
    ${context}
    SET LOCAL secpal.tenant = 'invalid';
    SELECT count(*) FROM secpal.tenant;
    SET LOCAL secpal.tenant = '${tenantB}';
    SELECT count(*) FROM secpal.tenant;
    ROLLBACK;
    BEGIN;
    ${context}
    SELECT count(*) FROM secpal.tenant;
    SELECT count(*) FROM secpal.tenant WHERE id = '${tenantB}';
    SELECT count(*) FROM secpal.tenant_membership;
    UPDATE secpal.tenant SET trading_name = 'Blocked' WHERE id = '${tenantB}' RETURNING id;
    SAVEPOINT invalid_assignment;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
        VALUES ('${tenantA}', '${aOnly}', '${editor}', '${tenantA}', gen_random_uuid(), gen_random_uuid(), now());
    ROLLBACK TO invalid_assignment;
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
        VALUES ('${tenantA}', '${aOnly}', '${reader}', '${tenantB}', gen_random_uuid(), gen_random_uuid(), now());
    ROLLBACK;
    SELECT current_user;
    SELECT count(*) FROM secpal.tenant;
  `,
  );
  expect(isolation.status, isolation.stderr).toBe(0);
  expect(isolation.stderr).toContain("violates foreign key constraint");
  expect(isolation.stderr).toContain("violates check constraint");
  expect(isolation.stdout.trim().split("\n")).toEqual([
    "secpal_runtime",
    "0",
    "0",
    "0",
    "1",
    "0",
    "3",
    "secpal_runtime",
    "0",
  ]);

  await post(leadA.request, `${workA}/roles`, {
    name: "Time-limited delegate",
    permissions: 17,
  });
  const limited = await role(leadA, workA, "Time-limited delegate");
  const twoMinutes = new Date(Date.now() + 120000).toISOString();
  const fiveMinutes = new Date(Date.now() + 300000).toISOString();
  await assign(leadA, workA, dualA, limited, 204, undefined, twoMinutes);
  await select(dual, dualA);
  await assign(dual, workDualA, aOnly, reader, 403);
  await assign(dual, workDualA, aOnly, reader, 403, undefined, fiveMinutes);
  await assign(dual, workDualA, aOnly, reader, 204, undefined, twoMinutes);
  await select(dual, dualB);

  const directory = await read<{
    assignments: { id: string; membershipId: string; roleId: string }[];
  }>(leadA.request, `${workA}/assignments`);
  const revoked = directory.assignments.filter(
    ({ membershipId, roleId }) =>
      membershipId === dualA && [manager, limited].includes(roleId),
  );
  expect(revoked).toHaveLength(2);
  for (const grant of revoked)
    await post(leadA.request, `${workA}/assignments/${grant.id}/revoke`);
  await select(dual, dualA);
  expect((await effective(dual, workDualA)).permissions).toBe(1);
  await select(dual, dualB);

  const future = new Date(Date.now() + 3600000).toISOString();
  await assign(leadB, workB, bOnly, editor, 204, future);
  expect((await effective(userB, workOnlyB)).permissions).toBe(0);
  sql(`UPDATE secpal.tenant_assignment SET valid_from = now() - interval '2 seconds', valid_until = now() - interval '1 second'
    WHERE membership_id = '${bOnly}'`);
  expect((await effective(userB, workOnlyB)).permissions).toBe(0);
  await post(leadA.request, `${workA}/memberships/${dualA}`, {
    state: "suspended",
  });
  expect((await effective(dual, workDualB)).permissions).toBe(2);
  await select(dual, dualA, 403);
  await post(leadA.request, `${workA}/memberships/${dualA}`, {
    state: "active",
  });
  await select(dual, dualA);
  expect((await effective(dual, workDualA)).permissions).toBe(0);
  await post(leadA.request, `${workA}/memberships/${dualA}`, {
    state: "revoked",
  });
  await read(dual.request, `${workDualA}/effective`, 403);
  await select(dual, dualB);
  expect((await effective(dual, workDualB)).permissions).toBe(2);

  sql(
    `UPDATE secpal.identity_credential SET revoked_at = now() WHERE reference = '${leadB.keys[1]}'`,
  );
  expect(await effective(leadB, workB)).toMatchObject({
    permissions: 31,
    hardwareVerified: false,
  });
  await read(leadB.request, `${workB}/roles`, 403);
  expect((await memberships(leadB))[0]).toMatchObject({
    state: "active",
    selected: true,
  });
  const recovery = await stageSet(leadB, leadB.keys[0]!, leadB.keys[2]!);
  expect(recovery.purpose).toBe("recovery");
  await post(
    leadB.request,
    `${replacement}/options`,
    { ...recovery, confirmed: true },
    403,
  );
  await tenantApproval(operator, hardwareApproval, recovery);
  await prove(leadB);

  const authenticators = await dual.virtual.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: dual.virtual.authenticatorId },
  );
  saveCredential(
    "tenant-Dual-hardware",
    authenticators.credentials.filter((key) => !key.isResidentCredential),
  );
  saveCredential(
    "tenant-Dual-key",
    authenticators.credentials.find((key) => key.isResidentCredential),
  );

  for (const [label, lead] of [
    ["A", leadA],
    ["B", leadB],
  ] as const) {
    const { credentials } = await lead.virtual.connection.send(
      "WebAuthn.getCredentials",
      {
        authenticatorId: lead.virtual.authenticatorId,
      },
    );
    saveCredential(`tenant-recovery-${label}-keys`, credentials);
  }

  const operatorCredentials = await adminKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: adminKey.authenticatorId,
    },
  );
  saveCredential("pre-restore-key", operatorCredentials.credentials[0]);
  for (const user of [leadA, leadB, userA, userB, dual])
    await user.context.close();
});

test("live tenant recovery checks for usable full delegation", async ({
  page: operator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the tenant fixtures in an independent synthetic WORK process",
  );
  test.setTimeout(60_000);

  const admin = await addVirtualKey(operator);
  await admin.connection.send("WebAuthn.addCredential", {
    authenticatorId: admin.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "pre-restore-key"),
        "utf8",
      ),
    ),
  });
  await signIn(operator, 204);
  const post = tenantPost;
  const personal = "/api/identity/tenants";
  const establish = "/api/identity/tenant-establishment";
  const tenantA = sql(
    "SELECT id FROM secpal.tenant WHERE legal_name = 'Elbe Security GmbH'",
  );
  const aAccount = sql(
    "SELECT account_id FROM secpal.user_identity WHERE display_name = 'Tenant A lead'",
  );
  const bAccount = sql(
    "SELECT account_id FROM secpal.user_identity WHERE display_name = 'Tenant B lead'",
  );
  const aMember = sql(
    `SELECT id FROM secpal.tenant_membership WHERE tenant_id = '${tenantA}' AND account_id = '${aAccount}'`,
  );
  const ownerA = sql(
    `SELECT id FROM secpal.tenant_role WHERE tenant_id = '${tenantA}' AND permissions = 31`,
  );
  const manager = sql(
    `SELECT id FROM secpal.tenant_role WHERE tenant_id = '${tenantA}' AND permissions = 16`,
  );
  const bHardware = sql(`SELECT c.reference FROM secpal.identity_credential c
    JOIN secpal.approved_tenant_hardware_key h ON h.id = c.id WHERE h.account_id = '${bAccount}' LIMIT 1`);
  const workA = `/api/work/tenants/${aMember}`;

  async function signInMember(label: "A" | "B") {
    const context = await browser.newContext({
      baseURL: origin,
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();
    const device = await addVirtualKey(page);
    for (const credential of JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, `tenant-recovery-${label}-keys`),
        "utf8",
      ),
    )) {
      await device.connection.send("WebAuthn.addCredential", {
        authenticatorId: device.authenticatorId,
        credential,
      });
    }
    await page.goto("/");
    const options = await (await write(page.request, "login/options")).json();
    expect(
      (
        await write(
          page.request,
          "login/verify",
          await fixtureAssertion(page, options),
        )
      ).status(),
    ).toBe(204);
    return { page, device };
  }
  async function prove(page: Page) {
    const options = await (
      await post(
        page.request,
        `${personal}/hardware/proof/options`,
        undefined,
        200,
      )
    ).json();
    await post(
      page.request,
      `${personal}/hardware/proof/verify`,
      await fixtureAssertion(page, options),
    );
  }
  async function memberships(page: Page) {
    const response = await page.request.get(personal);
    expect(response.status()).toBe(200);
    return response.json() as Promise<
      { membershipId: string; legalName: string; recoveryAvailable: boolean }[]
    >;
  }
  async function effective(page: Page, work: string) {
    const response = await page.request.get(`${work}/effective`);
    expect(response.status()).toBe(200);
    return response.json();
  }
  const assign = (
    page: Page,
    work: string,
    membershipId: string,
    roleId: string,
    status = 204,
  ) =>
    post(page.request, `${work}/assignments`, { membershipId, roleId }, status);

  const { page: previous } = await signInMember("A");
  const { page: delegate, device: delegateKey } = await signInMember("B");
  await post(previous.request, `${personal}/select`, { membershipId: aMember });
  await prove(previous);
  await post(previous.request, `${workA}/memberships`, { accountId: bAccount });
  const bMember = (await memberships(delegate)).find(
    ({ legalName }) => legalName === "Elbe Security GmbH",
  )!.membershipId;
  const workB = `/api/work/tenants/${bMember}`;
  await assign(previous, workA, bMember, manager);

  const context = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  const recoveredKey = await addVirtualKey(page);
  const previousEpoch = sql(
    `SELECT authority_epoch FROM secpal.user_identity WHERE account_id = '${aAccount}'`,
  );
  await recoverFixturePersonalIdentity(operator, page, aAccount);
  expect(
    sql(
      `SELECT authority_epoch FROM secpal.user_identity WHERE account_id = '${aAccount}'`,
    ),
  ).not.toBe(previousEpoch);
  expect((await previous.request.get(personal)).status()).toBe(401);

  const first = await fixtureTenantKey(
    page,
    aAccount,
    "Tenant A lead",
    "hardware",
  );
  const second = await fixtureTenantKey(
    page,
    aAccount,
    "Tenant A lead",
    "hardware",
  );
  const hardware = await (
    await post(
      page.request,
      `${personal}/hardware/set`,
      {
        first,
        second,
        independenceConfirmed: true,
      },
      200,
    )
  ).json();
  expect(hardware.purpose).toBe("recovery");
  await tenantApproval(operator, `${establish}/approval/hardware`, hardware);
  await post(page.request, `${personal}/select`, { membershipId: aMember });
  expect((await effective(page, workA)).permissions).toBe(0);
  await post(delegate.request, `${personal}/select`, { membershipId: bMember });
  await prove(delegate);
  expect((await effective(delegate, workB)).permissions).toBe(16);
  const denied = await assign(delegate, workB, aMember, ownerA, 403);
  expect(await denied.json()).toEqual({ reason: "delegation" });

  const recoveryAvailable = async () =>
    (await memberships(page)).find(
      ({ membershipId }) => membershipId === aMember,
    )!.recoveryAvailable;
  const requestRecovery = async (status: number) => {
    const request = { membershipId: aMember };
    const options = await (
      await post(page.request, `${personal}/recovery/options`, request, 200)
    ).json();
    return post(
      page.request,
      `${personal}/recovery/request`,
      { request, assertion: await fixtureAssertion(page, options) },
      status,
    );
  };
  const pending = await (await requestRecovery(200)).json();
  expect(pending).toMatchObject({
    tenantId: tenantA,
    roleName: "Tenant administrator",
  });
  expect(await recoveryAvailable()).toBe(true);

  // Advance one synthetic grant through the eligibility cases with PostgreSQL
  // timestamps. It remains scoped to the same active member and tenant.
  const extra = sql(`WITH added AS (
    INSERT INTO secpal.tenant_assignment (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    SELECT t.id, '${bMember}', '${ownerA}', t.id, u.authority_epoch, t.authority_epoch, now() + interval '1 hour'
    FROM secpal.tenant t JOIN secpal.user_identity u ON u.account_id = '${bAccount}' WHERE t.id = '${tenantA}'
    RETURNING id
  ) SELECT id FROM added`);
  expect(await recoveryAvailable(), "scheduled full grant").toBe(true);
  sql(`UPDATE secpal.tenant_assignment SET valid_from = now() - interval '2 hours',
    valid_until = now() - interval '1 hour' WHERE id = '${extra}'`);
  expect(await recoveryAvailable(), "expired full grant").toBe(true);
  sql(
    `UPDATE secpal.tenant_assignment SET valid_until = now() + interval '1 hour' WHERE id = '${extra}'`,
  );
  expect(
    await recoveryAvailable(),
    "current full grant with a finite delegation window",
  ).toBe(true);
  await assign(delegate, workB, aMember, ownerA, 403);

  sql(
    `UPDATE secpal.tenant_assignment SET valid_until = NULL WHERE id = '${extra}'`,
  );
  sql(
    `UPDATE secpal.tenant_membership SET state = 'suspended' WHERE id = '${bMember}'`,
  );
  expect(await recoveryAvailable(), "suspended membership").toBe(true);
  sql(
    `UPDATE secpal.tenant_membership SET state = 'active' WHERE id = '${bMember}'`,
  );
  sql(
    `UPDATE secpal.user_identity SET state = 'suspended' WHERE account_id = '${bAccount}'`,
  );
  expect(await recoveryAvailable(), "suspended identity").toBe(true);
  sql(
    `UPDATE secpal.user_identity SET state = 'active' WHERE account_id = '${bAccount}'`,
  );
  sql(
    `UPDATE secpal.identity_credential SET revoked_at = now() WHERE reference = '${bHardware}'`,
  );
  expect(await recoveryAvailable(), "missing hardware quorum").toBe(true);
  sql(
    `UPDATE secpal.identity_credential SET revoked_at = NULL WHERE reference = '${bHardware}'`,
  );

  expect(await effective(delegate, workB)).toMatchObject({
    permissions: 31,
    hardwareVerified: true,
  });
  expect(await recoveryAvailable(), "usable current full grant").toBe(false);
  await requestRecovery(403);
  const approval = `${establish}/approval/recovery`;
  await tenantApproval(operator, approval, pending, 403);

  sql(`DELETE FROM secpal.tenant_assignment WHERE id = '${extra}'`);
  await tenantApproval(operator, approval, pending);
  expect((await effective(page, workA)).permissions).toBe(31);
  await prove(page);

  const { credentials } = await admin.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: admin.authenticatorId },
  );
  saveCredential("pre-restore-key", credentials[0]);
  const recovered = await recoveredKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: recoveredKey.authenticatorId,
    },
  );
  saveCredential("tenant-personnel-A-keys", recovered.credentials);
  const retained = await delegateKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: delegateKey.authenticatorId,
    },
  );
  saveCredential("tenant-personnel-B-keys", retained.credentials);
  for (const member of [previous, delegate, page])
    await member.context().close();
});

test("personnel WORK enforces scoped organization, employment and published personal access", async ({
  page: operator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(155_000);
  const post = tenantPost;
  const personal = "/api/identity/tenants";
  const approval = "/api/identity/tenant-establishment/approval/recovery";
  const operatorKey = await addVirtualKey(operator);
  await operatorKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: operatorKey.authenticatorId,
    credential: fixtureCredential("pre-restore-key"),
  });
  await signIn(operator, 204);
  const contexts: BrowserContext[] = [];
  async function signedIn(file: string, mobile = false) {
    const context = await browser.newContext({
      baseURL: origin,
      ignoreHTTPSErrors: true,
      locale: mobile ? "de-DE" : "en-US",
      viewport: mobile
        ? { width: 360, height: 800 }
        : { width: 1280, height: 900 },
      colorScheme: mobile ? "dark" : "light",
      timezoneId: "Pacific/Honolulu",
    });
    contexts.push(context);
    const page = await context.newPage();
    const device = await addVirtualKey(page);
    const saved = fixtureCredential(file);
    for (const credential of Array.isArray(saved) ? saved : [saved]) {
      await device.connection.send("WebAuthn.addCredential", {
        authenticatorId: device.authenticatorId,
        credential,
      });
    }
    await page.goto("/");
    const options = await (await write(page.request, "login/options")).json();
    expect(
      (
        await write(
          page.request,
          "login/verify",
          await fixtureAssertion(page, options),
        )
      ).status(),
    ).toBe(204);
    return { page, device };
  }
  function fixtureCredential(file: string) {
    return JSON.parse(
      readFileSync(join(process.env.SECPAL_TEST_FIXTURE!, file), "utf8"),
    );
  }
  async function read(page: Page, path: string, status = 200) {
    const response = await page.request.get(path);
    expect(response.status(), `${path}: ${await response.text()}`).toBe(status);
    return response.json();
  }
  async function select(page: Page, company: string) {
    const members = await read(page, personal);
    const member = members.find(
      (item: { legalName: string; state: string }) =>
        item.legalName === company && item.state === "active",
    );
    expect(member).toBeTruthy();
    await post(page.request, `${personal}/select`, {
      membershipId: member.membershipId,
    });
    return `/api/work/tenants/${member.membershipId}`;
  }
  async function proof(page: Page) {
    const options = await (
      await post(
        page.request,
        `${personal}/hardware/proof/options`,
        undefined,
        200,
      )
    ).json();
    await post(
      page.request,
      `${personal}/hardware/proof/verify`,
      await fixtureAssertion(page, options),
    );
  }
  async function enable(page: Page, work: string) {
    expect((await read(page, `${work}/effective`)).permissions).toBe(31);
    await read(page, `${work}/personnel`, 403);
    const request = {
      membershipId: work.split("/").at(-1),
      enablePersonnel: true,
    };
    const options = await (
      await post(page.request, `${personal}/recovery/options`, request, 200)
    ).json();
    const staged = await (
      await post(
        page.request,
        `${personal}/recovery/request`,
        {
          request,
          assertion: await fixtureAssertion(page, options),
        },
        200,
      )
    ).json();
    expect(staged.permissions).toBe(65535);
    await tenantApproval(operator, approval, staged, 403, {
      requestId: staged.requestId,
      fingerprint: "0".repeat(64),
    });
    await read(page, `${work}/personnel`, 403);
    await tenantApproval(operator, approval, staged);
    await tenantApproval(operator, approval, staged, 403);
    await proof(page);
    expect((await read(page, `${work}/effective`)).permissions).toBe(65535);
  }
  const { page: a, device: aKey } = await signedIn("tenant-personnel-A-keys");
  const { page: b, device: bKey } = await signedIn(
    "tenant-personnel-B-keys",
    true,
  );
  const { page: dual, device: dualKey } = await signedIn("tenant-Dual-key");
  const workA = await select(a, "Elbe Security GmbH");
  const workB = await select(b, "Rhine Services GmbH");
  await enable(a, workA);
  await enable(b, workB);
  const { businessDate } = await read(a, `${workA}/personnel`);
  const date = (delta: number) =>
    new Date(Date.parse(`${businessDate}T00:00:00Z`) + delta * 86400000)
      .toISOString()
      .slice(0, 10);

  await a.goto(`/work/${workA.split("/").at(-1)}`);
  await a.getByRole("tab", { name: "Company organization" }).focus();
  await a.keyboard.press("Enter");
  await a.getByLabel("Unit name").fill("East branch");
  await a.getByLabel("Location or function").fill("Hamburg");
  await a.getByRole("button", { name: "Create record" }).click();
  await expect(
    a.getByRole("paragraph").filter({ hasText: /^East branch$/ }),
  ).toBeVisible();
  await post(a.request, `${workA}/organization`, { name: "West branch" });
  const units = (await read(a, `${workA}/organization`)) as Array<{
    id: string;
    name: string;
    isDefault: boolean;
  }>;
  expect(units.filter((unit) => unit.isDefault)).toHaveLength(1);
  const east = units.find((unit) => unit.name === "East branch")!.id;
  const west = units.find((unit) => unit.name === "West branch")!.id;
  const bUnit = (await read(b, `${workB}/organization`))[0].id;

  async function create(
    page: Page,
    work: string,
    establishmentId: string,
    reference: string,
    givenName: string,
  ) {
    return (
      await (
        await post(
          page.request,
          `${work}/personnel`,
          {
            employee: {
              reference,
              givenName,
              familyName: "Synthetic",
              email: null,
              phone: null,
            },
            establishmentId,
            placementStartsOn: date(-280),
          },
          201,
        )
      ).json()
    ).id as string;
  }
  const alice = await create(a, workA, east, "E-100", "Alice Transfer");
  const other = await create(a, workA, west, "W-200", "Hidden Branch");
  const otherTenant = await create(b, workB, bUnit, "B-100", "Hidden Tenant");
  const alicePath = `${workA}/personnel/${alice}`;
  await read(a, `${workA}/personnel/${otherTenant}`, 403);
  const search = await read(a, `${workA}/personnel?search=Hidden%20Tenant`);
  expect(search.employees).toEqual([]);

  await b.goto(`/work/${workB.split("/").at(-1)}`);
  await b.getByRole("tab", { name: "Personalverzeichnis" }).click();
  await expect(b.locator('input[name="startsOn"]')).toHaveValue(businessDate);
  await expect(
    b.getByRole("heading", { name: "Hidden Tenant Synthetic" }),
  ).toBeVisible();
  await b
    .getByRole("button", { name: "Akte für Hidden Tenant Synthetic öffnen" })
    .click();
  await expect(
    b.getByRole("heading", { name: "Beschäftigungsverlauf" }),
  ).toBeVisible();
  for (const mode of ["dark", "light", "auto"]) {
    await b.getByLabel("Darstellung").selectOption(mode, { timeout: 5000 });
    expect(
      await b.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(360);
    expect(
      (
        await new AxeBuilder({ page: b })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
          .analyze()
      ).violations,
    ).toEqual([]);
  }

  const aMember = workA.split("/").at(-1);
  const bMember = workB.split("/").at(-1);
  const tenantA = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${aMember}'`,
  );
  const tenantB = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${bMember}'`,
  );
  const [session, processId] =
    sql(`SELECT encode(s.hash, 'hex') || '|' || replace(s.process_id::text, '-', '')
    FROM secpal.identity_session s JOIN secpal.tenant_selection selected ON selected.session_hash = s.hash
    WHERE selected.membership_id = '${aMember}'
    ORDER BY s.expires_at DESC LIMIT 1`).split("|");
  expect(processId).toMatch(/^[a-f0-9]{32}$/);
  const isolated = run(
    process.env.SECPAL_TEST_ENGINE!,
    [
      "exec",
      "-i",
      process.env.SECPAL_TEST_DB!,
      "psql",
      "-X",
      "-U",
      "postgres",
      "-d",
      "secpal",
      "-Atq",
    ],
    `
    SET ROLE secpal_runtime;
    SELECT count(*) FROM secpal.employee;
    BEGIN;
    SET LOCAL secpal.tenant = '${tenantA}'; SET LOCAL secpal.session = '${session}';
    SET LOCAL secpal.process = '${processId}'; SET LOCAL secpal.origin = '${process.env.SECPAL_IDENTITY_ORIGIN}';
    SELECT count(*) FROM secpal.employee;
    SELECT count(*) FROM secpal.employee WHERE id = '${otherTenant}';
    SAVEPOINT bad_link;
    INSERT INTO secpal.employee_membership (tenant_id, employee_id, membership_id, linked_by)
    VALUES ('${tenantA}', '${alice}', '${bMember}', '${aMember}');
    ROLLBACK TO bad_link;
    SET LOCAL secpal.tenant = '${tenantB}';
    SELECT count(*) FROM secpal.employee;
    ROLLBACK;
    SELECT count(*) FROM secpal.employee;
  `,
  );
  expect(isolated.status, isolated.stderr).toBe(0);
  expect(isolated.stderr).toContain("violates foreign key constraint");
  expect(isolated.stdout.trim().split("\n")).toEqual(["0", "2", "0", "0", "0"]);

  const account = sql(
    "SELECT account_id FROM secpal.user_identity WHERE display_name = 'Dual'",
  );
  await post(a.request, `${workA}/memberships`, { accountId: account });
  const dualB = await select(dual, "Rhine Services GmbH");
  expect((await read(dual, `${dualB}/effective`)).permissions).toBe(2);
  const dualA = await select(dual, "Elbe Security GmbH");
  const dualMember = dualA.split("/").at(-1);
  const foreignMember = dualB.split("/").at(-1);
  await post(
    a.request,
    `${alicePath}/membership`,
    { membershipId: foreignMember },
    403,
  );
  await post(a.request, `${alicePath}/membership`, {
    membershipId: dualMember,
  });
  await post(
    a.request,
    `${workA}/personnel/${other}/membership`,
    { membershipId: dualMember },
    409,
  );

  async function period(start: number, end?: number, status = 201) {
    return post(
      a.request,
      `${alicePath}/employment`,
      {
        startsOn: date(start),
        endsBefore: end === undefined ? null : date(end),
        terms: {
          effectiveOn: date(start),
          position: "Field role",
          workingTimeBasis: "fixed_weekly",
          weeklyMinutes: 2400,
        },
      },
      status,
    );
  }
  const past = (await (await period(-260, -230)).json()).id;
  const current = (await (await period(-20)).json()).id;
  await period(-5, 5, 409);
  expect(await read(dual, `${personal}/employment`)).toEqual([]);
  await post(a.request, `${alicePath}/employment/${past}/personal-access`, {
    enabled: true,
  });
  expect(await read(dual, `${personal}/employment`)).toEqual([]);
  await post(a.request, `${alicePath}/employment/${past}/personal-access`, {
    enabled: true,
    until: date(45),
  });
  await post(a.request, `${alicePath}/employment/${current}/personal-access`, {
    enabled: true,
  });
  let own = await read(dual, `${personal}/employment`);
  expect(own).toHaveLength(2);
  expect(await read(a, `${personal}/employment`)).toEqual([]);
  expect(own[0]).toMatchObject({
    personnelReference: "E-100",
    legalName: "Elbe Security GmbH",
  });
  await post(a.request, `${workA}/personnel-policy`, { months: 0 });

  await post(a.request, `${alicePath}/employment/${current}/terms`, {
    effectiveOn: date(4),
    position: "Future role",
    workingTimeBasis: "variable",
    weeklyMinutes: null,
  });
  const scheduled = (await read(a, alicePath)).employment[0];
  expect(scheduled.applicableTermsOn).toBe(date(-20));
  expect(
    scheduled.terms.map((term: { position: string }) => term.position),
  ).toEqual(["Future role", "Field role"]);

  await post(a.request, `${workA}/roles`, {
    name: "East employment reader",
    permissions: 32 | 128 | 512,
  });
  const roles = (await read(a, `${workA}/roles`)) as Array<{
    id: string;
    name: string;
  }>;
  const scopedRole = roles.find(
    (role) => role.name === "East employment reader",
  )!.id;
  await post(
    a.request,
    `${workA}/assignments`,
    { membershipId: dualMember, roleId: scopedRole, establishmentId: bUnit },
    403,
  );
  await post(a.request, `${workA}/assignments`, {
    membershipId: dualMember,
    roleId: scopedRole,
    establishmentId: east,
    employmentPeriodId: current,
  });
  expect(await read(dual, `${dualA}/effective`)).toMatchObject({
    permissions: 0,
    establishments: [{ id: east, permissions: 672 }],
  });
  const scopedDirectory = await read(dual, `${dualA}/personnel`);
  expect(
    scopedDirectory.employees.map((employee: { id: string }) => employee.id),
  ).toEqual([alice]);
  expect(scopedDirectory.hasMore).toBe(false);
  expect(
    (await read(dual, `${dualA}/personnel?search=W-200&establishment=${west}`))
      .employees,
  ).toEqual([]);
  expect(await read(dual, `${dualA}/personnel/${other}`, 403)).toEqual({
    reason: "target",
  });
  await post(
    dual.request,
    `${dualA}/assignments`,
    { membershipId: dualMember, roleId: scopedRole, establishmentId: east },
    403,
  );

  await post(a.request, `${alicePath}/employment/${current}/end`, {
    endsBefore: date(0),
  });
  expect((await read(dual, `${dualA}/effective`)).establishments).toEqual([]);
  await read(dual, `${dualA}/personnel/${alice}`, 403);
  own = await read(dual, `${personal}/employment`);
  expect(own[0].endsBefore).toBe(date(0));
  expect(own[0].personalAccessUntil > date(160)).toBe(true);
  expect(
    own[0].terms.map((term: { position: string }) => term.position),
  ).toEqual(["Field role"]);
  const future = (await (await period(2)).json()).id;
  await post(a.request, `${workA}/assignments`, {
    membershipId: dualMember,
    roleId: scopedRole,
    establishmentId: east,
    employmentPeriodId: future,
  });
  expect((await read(dual, `${dualA}/effective`)).establishments).toEqual([]);
  expect(
    (await read(dual, `${await select(dual, "Rhine Services GmbH")}/effective`))
      .permissions,
  ).toBe(2);

  await select(dual, "Elbe Security GmbH");
  await post(a.request, `${workA}/assignments`, {
    membershipId: dualMember,
    roleId: scopedRole,
    establishmentId: east,
  });
  await read(dual, `${dualA}/personnel/${alice}`);
  await post(a.request, `${alicePath}/transfer`, {
    establishmentId: west,
    startsOn: date(0),
  });
  await read(dual, `${dualA}/personnel/${alice}`, 403);
  const after = await read(a, alicePath);
  expect(
    after.placements.map(
      (row: { establishmentId: string }) => row.establishmentId,
    ),
  ).toEqual([west, east]);
  expect(after.placements[1].endsBefore).toBe(date(0));
  expect(after.employment.map((item: { state: string }) => item.state)).toEqual(
    ["planned", "completed", "completed"],
  );

  await post(a.request, `${alicePath}/qualifications`, {
    title: "Synthetic course",
    issuer: "Example issuer",
  });
  let qualification = (await read(a, alicePath)).qualifications[0];
  expect(qualification.state).toBe("claimed");
  const record = `${alicePath}/qualifications/${qualification.id}`;
  await post(a.request, `${record}/verify`, {}, 400);
  await post(
    a.request,
    `${record}/verify`,
    { evidenceVersion: qualification.evidenceVersion },
    409,
  );

  const editorWork = await select(b, "Elbe Security GmbH");
  await post(a.request, `${workA}/roles`, {
    name: "West qualification evidence editor",
    permissions: 128 | 2048 | 4096,
  });
  const evidenceRole = (await read(a, `${workA}/roles`)).find(
    (entry: { name: string }) =>
      entry.name === "West qualification evidence editor",
  ).id;
  await post(a.request, `${workA}/assignments`, {
    membershipId: editorWork.split("/").at(-1),
    roleId: evidenceRole,
    establishmentId: west,
  });
  await proof(b);
  const editorRecord = `${editorWork}/personnel/${alice}/qualifications/${qualification.id}`;
  await post(b.request, `${editorRecord}/evidence`, {
    evidenceReference: "EVIDENCE-A",
  });
  const reviewed = (await read(a, alicePath)).qualifications[0];
  expect(reviewed).toMatchObject({
    state: "evidence",
    qualification: { evidenceReference: "EVIDENCE-A" },
  });
  await post(b.request, `${editorRecord}/evidence`, {
    evidenceReference: "EVIDENCE-B",
  });
  await post(
    a.request,
    `${record}/verify`,
    { evidenceVersion: reviewed.evidenceVersion },
    409,
  );
  const replaced = (await read(a, alicePath)).qualifications[0];
  expect(replaced).toMatchObject({
    state: "evidence",
    qualification: { evidenceReference: "EVIDENCE-B" },
    verifiedAt: null,
  });

  await post(b.request, `${editorRecord}/evidence`, {
    evidenceReference: "EVIDENCE-A",
  });
  await post(
    a.request,
    `${record}/verify`,
    { evidenceVersion: reviewed.evidenceVersion },
    409,
  );
  const rereviewed = (await read(a, alicePath)).qualifications[0];
  expect(rereviewed.evidenceVersion).not.toBe(reviewed.evidenceVersion);
  await post(
    b.request,
    `${editorRecord}/verify`,
    { evidenceVersion: rereviewed.evidenceVersion },
    403,
  );
  await a.goto(`/work/${workA.split("/").at(-1)}`);
  await a.getByRole("tab", { name: "Personnel directory" }).click();
  await a
    .getByRole("button", { name: "Open record for Alice Transfer Synthetic" })
    .click();
  await a
    .locator("summary")
    .filter({ hasText: /^Verify qualification$/ })
    .click();
  const verification = a.locator("form").filter({
    has: a.getByRole("heading", { name: "Verify qualification" }),
  });
  await expect(verification.getByText(/EVIDENCE-A/)).toBeVisible();
  await verification.getByRole("checkbox").check();
  const submitted = a.waitForResponse(`**${record}/verify`);
  await verification
    .getByRole("button", { name: "Verify qualification" })
    .click();
  const approvalResponse = await submitted;
  expect(approvalResponse.status()).toBe(204);
  expect(approvalResponse.request().postDataJSON()).toEqual({
    evidenceVersion: rereviewed.evidenceVersion,
  });
  qualification = (await read(a, alicePath)).qualifications[0];
  expect(qualification).toMatchObject({
    state: "verified",
    verifiedBy: "Tenant A lead",
    qualification: { evidenceReference: "EVIDENCE-A" },
  });
  expect(qualification.verifiedAt).toBeTruthy();
  await post(a.request, `${record}/invalidate`);
  expect((await read(a, alicePath)).qualifications[0].state).toBe("invalid");
  await post(
    a.request,
    `${record}/verify`,
    { evidenceVersion: rereviewed.evidenceVersion },
    409,
  );

  await dual.goto("/account/employment");
  await expect(
    dual.getByRole("heading", { name: "My employment information" }),
  ).toBeVisible();
  await expect(dual.getByText(/E-100/).first()).toBeVisible();
  await post(a.request, `${alicePath}/membership`, { membershipId: null });
  expect(await read(dual, `${personal}/employment`)).toEqual([]);
  await post(a.request, `${alicePath}/membership`, {
    membershipId: dualMember,
  });
  expect(await read(dual, `${personal}/employment`)).toEqual([]);
  await post(a.request, `${alicePath}/employment/${current}/personal-access`, {
    enabled: true,
    until: date(45),
  });
  expect(await read(dual, `${personal}/employment`)).toHaveLength(1);

  const credentials = await operatorKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: operatorKey.authenticatorId,
    },
  );
  saveCredential("pre-restore-key", credentials.credentials[0]);
  const updatedDual = await dualKey.connection.send("WebAuthn.getCredentials", {
    authenticatorId: dualKey.authenticatorId,
  });
  saveCredential("tenant-Dual-key", updatedDual.credentials[0]);
  for (const [label, device] of [
    ["A", aKey],
    ["B", bKey],
  ] as const) {
    const keys = await device.connection.send("WebAuthn.getCredentials", {
      authenticatorId: device.authenticatorId,
    });
    saveCredential(`tenant-operations-${label}-keys`, keys.credentials);
  }
  for (const context of contexts) await context.close();
});

function savedOperationsCredential(file: string) {
  return JSON.parse(
    readFileSync(join(process.env.SECPAL_TEST_FIXTURE!, file), "utf8"),
  );
}
async function signedInOperationsFixture(
  browser: Browser,
  file: string,
  mobile = false,
) {
  const context = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
    locale: mobile ? "de-DE" : "en-US",
    viewport: mobile
      ? { width: 360, height: 800 }
      : { width: 1280, height: 900 },
    colorScheme: mobile ? "dark" : "light",
  });
  const page = await context.newPage();
  const device = await addVirtualKey(page);
  const credentials = savedOperationsCredential(file);
  for (const credential of Array.isArray(credentials)
    ? credentials
    : [credentials]) {
    await device.connection.send("WebAuthn.addCredential", {
      authenticatorId: device.authenticatorId,
      credential,
    });
  }
  await page.goto("/");
  const options = await (await write(page.request, "login/options")).json();
  expect(
    (
      await write(
        page.request,
        "login/verify",
        await fixtureAssertion(page, options),
      )
    ).status(),
  ).toBe(204);
  return { context, page, device };
}
async function readOperations(page: Page, path: string, expected = 200) {
  const response = await page.request.get(path);
  expect(response.status(), `${path}: ${await response.text()}`).toBe(expected);
  return response.json();
}
async function selectOperationsTenant(page: Page, legalName: string) {
  const member = (await readOperations(page, "/api/identity/tenants")).find(
    (item: { legalName: string; state: string }) =>
      item.legalName === legalName && item.state === "active",
  );
  expect(member).toBeTruthy();
  await tenantPost(page.request, `/api/identity/tenants/select`, {
    membershipId: member.membershipId,
  });
  return `/api/work/tenants/${member.membershipId}`;
}
async function proveOperationsHardware(page: Page) {
  const options = await (
    await tenantPost(
      page.request,
      `/api/identity/tenants/hardware/proof/options`,
      undefined,
      200,
    )
  ).json();
  await tenantPost(
    page.request,
    `/api/identity/tenants/hardware/proof/verify`,
    await fixtureAssertion(page, options),
  );
}

test("customer operations isolate sites, scope changes and employment-dependent authority", async ({
  page: operator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(155_000);
  const post = tenantPost;
  const personal = "/api/identity/tenants";
  const approval = "/api/identity/tenant-establishment/approval/recovery";
  const key = await addVirtualKey(operator);
  await key.connection.send("WebAuthn.addCredential", {
    authenticatorId: key.authenticatorId,
    credential: savedOperationsCredential("pre-restore-key"),
  });
  await signIn(operator, 204);
  const contexts: BrowserContext[] = [];
  const read = readOperations;
  const select = selectOperationsTenant;
  const prove = proveOperationsHardware;
  async function signedIn(file: string, mobile = false) {
    const session = await signedInOperationsFixture(browser, file, mobile);
    contexts.push(session.context);
    return session;
  }
  async function enable(page: Page, work: string) {
    expect((await read(page, `${work}/effective`)).permissions).toBe(65535);
    await read(page, `${work}/customers`, 403);
    const target = {
      membershipId: work.split("/").at(-1),
      enableOperations: true,
    };
    const options = await (
      await post(page.request, `${personal}/recovery/options`, target, 200)
    ).json();
    const request = await (
      await post(
        page.request,
        `${personal}/recovery/request`,
        {
          request: target,
          assertion: await fixtureAssertion(page, options),
        },
        200,
      )
    ).json();
    expect(request.permissions).toBe(16777215);
    await tenantApproval(operator, approval, request, 403, {
      requestId: request.requestId,
      fingerprint: "0".repeat(64),
    });
    await read(page, `${work}/customers`, 403);
    await tenantApproval(operator, approval, request);
    await tenantApproval(operator, approval, request, 403);
    await prove(page);
    expect((await read(page, `${work}/effective`)).permissions).toBe(16777215);
  }

  const { page: a, device: aKey } = await signedIn("tenant-operations-A-keys");
  const { page: b, device: bKey } = await signedIn(
    "tenant-operations-B-keys",
    true,
  );
  const { page: dual, device: dualKey } = await signedIn("tenant-Dual-key");
  const { page: staff, device: staffKey } = await signedIn(
    "tenant-Tenant A only-key",
  );
  const workA = await select(a, "Elbe Security GmbH");
  const workB = await select(b, "Rhine Services GmbH");
  await enable(a, workA);
  await enable(b, workB);
  const { businessDate } = await read(a, `${workA}/sites`);
  const date = (delta: number) =>
    new Date(Date.parse(`${businessDate}T00:00:00Z`) + delta * 86400000)
      .toISOString()
      .slice(0, 10);
  const address = {
    street: "Kai 7",
    postalCode: "20457",
    city: "Hamburg",
    country: "DE",
  };

  await a.goto(`/work/${workA.split("/").at(-1)}`);
  const customerTab = a.getByRole("tab", { name: "Customers", exact: true });
  await customerTab.focus();
  await a.keyboard.press("Enter");
  await a
    .locator("summary")
    .filter({ hasText: /^Create customer$/ })
    .click();
  const customerForm = a
    .locator("form")
    .filter({ has: a.getByRole("heading", { name: "Create customer" }) });
  await customerForm.getByLabel("Customer reference").fill("C-100");
  await customerForm.getByLabel("Legal name").fill("Harbor Contract GmbH");
  await customerForm.locator('input[name="street"]').fill(address.street);
  await customerForm
    .locator('input[name="postalCode"]')
    .fill(address.postalCode);
  await customerForm.locator('input[name="city"]').fill(address.city);
  await customerForm
    .getByLabel("Business contact")
    .fill("Private company contact");
  await customerForm.getByRole("button", { name: "Create customer" }).click();
  await expect(
    a.getByRole("heading", { name: "Harbor Contract GmbH" }),
  ).toBeVisible();

  const customer = (await read(a, `${workA}/customers?search=C-100`))
    .customers[0].id;
  const customerPath = `${workA}/customers/${customer}`;
  const customerRecord = (await read(a, customerPath)).customer;
  await post(
    a.request,
    customerPath,
    { ...customerRecord, legalName: "Different contracting party" },
    400,
  );
  await post(a.request, customerPath, {
    ...customerRecord,
    sameContractingParty: true,
    tradingName: "Harbor services",
  });
  expect((await read(a, customerPath)).customer.tradingName).toBe(
    "Harbor services",
  );
  const foreignCustomer = (
    await (
      await post(
        b.request,
        `${workB}/customers`,
        {
          ...customerRecord,
          reference: "C-100",
          legalName: "Foreign Contract GmbH",
        },
        201,
      )
    ).json()
  ).id;
  await read(a, `${workA}/customers/${foreignCustomer}`, 403);
  expect(
    (await read(a, `${workA}/customers?search=Foreign`)).customers,
  ).toEqual([]);

  const units = (await read(a, `${workA}/organization`)) as Array<{
    id: string;
    name: string;
  }>;
  const east = units.find((unit) => unit.name === "East branch")!.id;
  const west = units.find((unit) => unit.name === "West branch")!.id;
  const site = (reference: string, name: string) => ({
    reference,
    name,
    address,
  });
  async function createSite(
    page: Page,
    work: string,
    body: Record<string, unknown>,
  ) {
    return (await (await post(page.request, `${work}/sites`, body, 201)).json())
      .id as string;
  }
  const harbor = await createSite(a, workA, {
    customerId: customer,
    site: site("S-100", "Harbor gate"),
    establishmentId: east,
    startsOn: date(-3),
    establishmentAccess: true,
  });
  const warehouse = await createSite(a, workA, {
    customerId: customer,
    site: site("S-101", "Warehouse gate"),
    establishmentId: west,
    startsOn: date(-3),
  });
  const foreignSite = await createSite(b, workB, {
    customerId: foreignCustomer,
    site: site("S-100", "Remote post"),
  });
  const harborPath = `${workA}/sites/${harbor}`;
  const warehousePath = `${workA}/sites/${warehouse}`;
  const aMember = workA.split("/").at(-1);
  const aTenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${aMember}'`,
  );
  const [session, processId] =
    sql(`SELECT encode(s.hash, 'hex') || '|' || replace(s.process_id::text, '-', '')
    FROM secpal.identity_session s JOIN secpal.tenant_selection selected ON selected.session_hash = s.hash
    WHERE selected.membership_id = '${aMember}' ORDER BY s.expires_at DESC LIMIT 1`).split(
      "|",
    );
  const isolated = run(
    process.env.SECPAL_TEST_ENGINE!,
    [
      "exec",
      "-i",
      process.env.SECPAL_TEST_DB!,
      "psql",
      "-X",
      "-U",
      "postgres",
      "-d",
      "secpal",
      "-Atq",
    ],
    `
    SET ROLE secpal_runtime;
    SELECT count(*) FROM secpal.customer_site;
    BEGIN;
    SET LOCAL secpal.tenant = '${aTenant}'; SET LOCAL secpal.session = '${session}';
    SET LOCAL secpal.process = '${processId}'; SET LOCAL secpal.origin = '${process.env.SECPAL_IDENTITY_ORIGIN}';
    SELECT count(*) FROM secpal.customer_site;
    SELECT count(*) FROM secpal.customer_site WHERE id = '${foreignSite}';
    SAVEPOINT cross_customer;
    INSERT INTO secpal.customer_site (tenant_id,customer_id,reference,name,street,postal_code,city,country)
    VALUES ('${aTenant}','${foreignCustomer}','FK','Boundary','Test 1','10115','Berlin','DE');
    ROLLBACK TO cross_customer;
    ROLLBACK;
    SELECT count(*) FROM secpal.customer_site;
  `,
  );
  expect(isolated.status, isolated.stderr).toBe(0);
  expect(isolated.stderr).toContain("violates foreign key constraint");
  expect(isolated.stdout.trim().split("\n")).toEqual(["0", "2", "0", "0"]);

  await read(a, `${workA}/sites/${foreignSite}`, 403);
  await post(
    a.request,
    harborPath,
    { ...site("S-100", "Harbor gate"), customerId: foreignCustomer },
    400,
  );
  expect((await read(a, harborPath)).customerId).toBe(customer);
  await post(a.request, `${customerPath}/deactivate`, undefined, 409);

  await b.goto(`/work/${workB.split("/").at(-1)}`);
  await b.getByRole("tab", { name: "Objekte", exact: true }).click();
  await b
    .getByRole("button", { name: "Details für Remote post öffnen" })
    .click();
  await expect(b.getByRole("heading", { name: "Remote post" })).toBeVisible();
  for (const mode of ["auto", "light", "dark"]) {
    await b.getByLabel("Darstellung").selectOption(mode, { timeout: 5000 });
    expect(
      await b.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(360);
    expect(
      (
        await new AxeBuilder({ page: b })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
          .analyze()
      ).violations,
    ).toEqual([]);
  }

  await post(a.request, `${workA}/activities`, {
    reference: "ACT-1",
    name: "Harbor patrol",
  });
  const activity = (await read(a, `${workA}/activities?search=ACT-1`))
    .activities[0].id;
  await post(a.request, `${harborPath}/activities/${activity}`, {
    available: true,
  });
  expect((await read(a, harborPath)).activities[0]).toMatchObject({
    activityId: activity,
    disabledAt: null,
  });
  expect((await read(a, warehousePath)).activities).toEqual([]);

  const dualWork = await select(dual, "Elbe Security GmbH");
  const staffWork = await select(staff, "Elbe Security GmbH");
  const dualMember = dualWork.split("/").at(-1);
  const staffMember = staffWork.split("/").at(-1);
  const foreignMember = workB.split("/").at(-1);
  await post(
    a.request,
    `${warehousePath}/responsibility`,
    { targetId: foreignMember, startsOn: date(0) },
    403,
  );
  await post(a.request, `${warehousePath}/responsibility`, {
    targetId: dualMember,
    startsOn: date(0),
  });
  const dualEmployee = (await read(a, `${workA}/personnel?search=E-100`))
    .employees[0].id;
  await post(a.request, `${workA}/personnel/${dualEmployee}/home-site`, {
    targetId: warehouse,
    startsOn: date(0),
  });
  expect(
    (await read(a, `${workA}/personnel/${dualEmployee}/home-site`)).history[0]
      .targetId,
  ).toBe(warehouse);
  await read(dual, `${dualWork}/sites/${warehouse}`, 403);

  await post(a.request, `${workA}/roles`, {
    name: "Scoped site reader",
    permissions: 262144,
  });
  const role = (await read(a, `${workA}/roles`)).find(
    (entry: { name: string }) => entry.name === "Scoped site reader",
  ).id;
  const assign = (
    membershipId: string | undefined,
    scope: Record<string, unknown>,
    expected = 204,
  ) =>
    post(
      a.request,
      `${workA}/assignments`,
      { membershipId, roleId: role, ...scope },
      expected,
    );
  await assign(dualMember, { siteId: foreignSite }, 403);
  await assign(dualMember, { siteId: harbor, establishmentId: east }, 400);
  await a.goto(`/work/${workA.split("/").at(-1)}`);
  await a.getByRole("tab", { name: "Access assignments" }).click();
  await a
    .getByRole("combobox", { name: "Membership", exact: true })
    .selectOption(dualMember!, { timeout: 5000 });
  await a
    .getByRole("combobox", { name: "Role", exact: true })
    .selectOption(role, { timeout: 5000 });
  await a
    .getByRole("combobox", { name: "Scope", exact: true })
    .selectOption(`site:${harbor}`, { timeout: 5000 });
  const created = a.waitForResponse(
    (response) =>
      response.request().method() === "POST" &&
      response.url().endsWith(`${workA}/assignments`),
    { timeout: 5000 },
  );
  await a.getByRole("button", { name: "Assign access" }).click();
  const response = await created;
  expect(response.status()).toBe(204);
  expect(response.request().postDataJSON().siteId).toBe(harbor);
  await assign(dualMember, {
    siteId: warehouse,
    validFrom: new Date(Date.now() + 3600000).toISOString(),
  });
  await assign(staffMember, { establishmentId: east });
  await assign(staffMember, { establishmentId: west });
  expect((await read(dual, `${dualWork}/effective`)).sites).toMatchObject([
    { id: harbor, permissions: 262144 },
  ]);

  const scoped = await read(dual, `${dualWork}/sites?search=Harbor`);
  expect(scoped.sites.map((row: { id: string }) => row.id)).toEqual([harbor]);
  expect(scoped.establishments).toEqual([{ id: east, name: "East branch" }]);
  expect(scoped.hasMore).toBe(false);
  await read(dual, `${dualWork}/sites?customer=${customer}`, 403);
  await read(dual, `${dualWork}/customers/${customer}`, 403);
  expect(await read(dual, `${dualWork}/sites/${warehouse}`, 403)).toEqual({
    reason: "target",
  });
  expect(await read(dual, `${dualWork}/sites/${foreignSite}`, 403)).toEqual({
    reason: "target",
  });
  const ownSite = await read(dual, `${dualWork}/sites/${harbor}`);
  expect(ownSite).toMatchObject({
    customerId: null,
    summary: { customerName: "Harbor Contract GmbH" },
  });
  expect(JSON.stringify(ownSite)).not.toContain("Private company contact");
  await post(
    dual.request,
    `${dualWork}/assignments`,
    { membershipId: dualMember, roleId: role, siteId: warehouse },
    403,
  );
  await read(staff, `${staffWork}/sites/${harbor}`);
  await read(staff, `${staffWork}/sites/${warehouse}`, 403);

  const staffEmployee = (
    await (
      await post(
        a.request,
        `${workA}/personnel`,
        {
          employee: {
            reference: "SITE-STAFF",
            givenName: "Synthetic",
            familyName: "Site staff",
          },
          establishmentId: east,
          placementStartsOn: date(-2),
        },
        201,
      )
    ).json()
  ).id;
  const employment = `${workA}/personnel/${staffEmployee}/employment`;
  await post(a.request, `${workA}/personnel/${staffEmployee}/membership`, {
    membershipId: staffMember,
  });
  const period = (
    await (
      await post(
        a.request,
        employment,
        {
          startsOn: date(-1),
          terms: {
            effectiveOn: date(-1),
            position: "Synthetic staff",
            workingTimeBasis: "variable",
          },
        },
        201,
      )
    ).json()
  ).id;
  await assign(staffMember, { siteId: warehouse, employmentPeriodId: period });
  await read(staff, `${staffWork}/sites/${warehouse}`);
  await post(a.request, `${employment}/${period}/end`, { endsBefore: date(0) });
  await read(staff, `${staffWork}/sites/${warehouse}`, 403);
  await read(staff, `${staffWork}/sites/${harbor}`);

  await post(a.request, `${harborPath}/establishment`, {
    targetId: west,
    startsOn: date(0),
  });
  const transferred = await read(a, harborPath);
  expect(transferred.summary.establishmentName).toBe("West branch");
  expect(
    transferred.establishments.map((entry: { name: string }) => entry.name),
  ).toEqual(["West branch", "East branch"]);
  expect(transferred.establishments[1].endsBefore).toBe(date(0));
  await read(staff, `${staffWork}/sites/${harbor}`, 403);
  await read(dual, `${dualWork}/sites/${harbor}`);

  await post(a.request, `${harborPath}/deactivate`);
  await read(dual, `${dualWork}/sites/${harbor}`, 403);
  expect((await read(dual, `${dualWork}/effective`)).sites).toEqual([]);
  const archived = await read(a, harborPath);
  expect(archived.summary).toMatchObject({ reference: "S-100", active: false });
  expect(archived.activities[0].disabledAt).toBeTruthy();
  await post(
    a.request,
    `${harborPath}/activities/${activity}`,
    { available: true },
    403,
  );
  await post(a.request, `${customerPath}/deactivate`, undefined, 409);
  await post(a.request, `${warehousePath}/deactivate`);
  await post(a.request, `${customerPath}/deactivate`);
  expect((await read(a, customerPath)).active).toBe(false);
  expect(
    (await read(a, `${workA}/sites?customer=${customer}&state=inactive`)).sites,
  ).toHaveLength(2);
  expect(
    (await read(dual, `${await select(dual, "Rhine Services GmbH")}/effective`))
      .permissions,
  ).toBe(2);

  const operatorCredentials = await key.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: key.authenticatorId },
  );
  saveCredential("pre-restore-key", operatorCredentials.credentials[0]);
  const dualCredentials = await dualKey.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: dualKey.authenticatorId },
  );
  saveCredential("tenant-Dual-key", dualCredentials.credentials[0]);
  for (const [label, device] of [
    ["A", aKey],
    ["B", bKey],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      {
        authenticatorId: device.authenticatorId,
      },
    );
    saveCredential(`tenant-operations-${label}-keys`, credentials);
  }
  const staffCredentials = await staffKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: staffKey.authenticatorId,
    },
  );
  saveCredential("tenant-Tenant A only-key", staffCredentials.credentials[0]);
  for (const context of contexts) await context.close();
});

test("assignment administration and immediate establishment access withdrawal respect site scope", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic WORK fixture",
  );
  test.setTimeout(75_000);
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  const staff = await signedInOperationsFixture(
    browser,
    "tenant-Tenant A only-key",
  );
  const company = "Elbe Security GmbH";
  const work = await selectOperationsTenant(a.page, company);
  const staffWork = await selectOperationsTenant(staff.page, company);
  const staffMember = staffWork.split("/").at(-1);
  const adminMember = work.split("/").at(-1);
  await proveOperationsHardware(a.page);

  const delegated = await selectOperationsTenant(b.page, company);
  const delegatedMember = delegated.split("/").at(-1);
  await proveOperationsHardware(b.page);
  const roleNames = {
    reader: "Review site reader",
    editor: "Review establishment site editor",
  };
  for (const [name, permissions] of [
    [roleNames.reader, 262144],
    [roleNames.editor, 262144 | 524288],
  ]) {
    await tenantPost(a.page.request, `${work}/roles`, { name, permissions });
  }
  const roles: { id: string; name: string; permissions: number }[] =
    await readOperations(a.page, `${work}/roles`);
  const legacy = roles.find((role) => role.permissions === 31)!.id;
  const manager = roles.find((role) => role.permissions === 16)!.id;
  const reader = roles.find((role) => role.name === roleNames.reader)!.id;
  const editor = roles.find((role) => role.name === roleNames.editor)!.id;
  async function assign(
    membershipId: string | undefined,
    roleId: string,
    scope?: { siteId: string } | { establishmentId: string },
  ) {
    await tenantPost(a.page.request, `${work}/assignments`, {
      membershipId,
      roleId,
      ...scope,
    });
  }
  type Assignment = {
    id: string;
    membershipId: string;
    roleId: string;
    siteId: string | null;
    status: string;
  };
  async function assignments() {
    return (await readOperations(a.page, `${work}/assignments`))
      .assignments as Assignment[];
  }
  async function revoke(grant: Assignment) {
    await tenantPost(a.page.request, `${work}/assignments/${grant.id}/revoke`);
  }
  const address = {
    street: "Kai 7",
    postalCode: "20457",
    city: "Hamburg",
    country: "DE",
  };
  const customer = (
    await (
      await tenantPost(
        a.page.request,
        `${work}/customers`,
        {
          reference: "REVIEW-CUSTOMER",
          legalName: "Synthetic Access Review GmbH",
          address,
        },
        201,
      )
    ).json()
  ).id;
  const today = (await readOperations(a.page, `${work}/sites`))
    .businessDate as string;
  const future = new Date(Date.parse(`${today}T00:00:00Z`) + 2 * 86400000)
    .toISOString()
    .slice(0, 10);
  const units: { id: string; name: string }[] = await readOperations(
    a.page,
    `${work}/organization`,
  );
  const east = units.find((unit) => unit.name === "East branch")!.id;
  const west = units.find((unit) => unit.name === "West branch")!.id;
  async function site(reference: string, name: string, startsOn: string) {
    const input = { reference, name, address };
    const { id } = await (
      await tenantPost(
        a.page.request,
        `${work}/sites`,
        {
          customerId: customer,
          site: input,
          establishmentId: east,
          startsOn,
          establishmentAccess: true,
        },
        201,
      )
    ).json();
    return { id: id as string, input };
  }
  const firstSite = await site("REVIEW-TODAY", "Same-day access review", today);
  const futureSite = await site(
    "REVIEW-FUTURE",
    "Future access review",
    future,
  );
  const otherSite = await site(
    "REVIEW-OTHER",
    "Independent access review",
    today,
  );
  const sitePath = (root: string, id: string) => `${root}/sites/${id}`;
  const withdrawal = (root: string, id: string) =>
    `${sitePath(root, id)}/establishment/access/withdraw`;
  await assign(staffMember, reader, { siteId: firstSite.id });
  await assign(staffMember, reader, { siteId: futureSite.id });
  const active = (await assignments()).find(
    (grant) => grant.siteId === firstSite.id,
  )!;
  const historical = (await assignments()).find(
    (grant) => grant.siteId === futureSite.id,
  )!;
  await revoke(historical);
  expect(
    (await assignments()).find((grant) => grant.id === historical.id)?.status,
  ).toBe("revoked");

  const scopedIds = [
    firstSite.id,
    futureSite.id,
    otherSite.id,
    active.id,
    historical.id,
  ];
  async function expectLimitedDirectory(mask: number) {
    expect(
      (await readOperations(b.page, `${delegated}/effective`)).permissions,
    ).toBe(mask);
    const directory = await readOperations(b.page, `${delegated}/assignments`);
    expect(directory.sites).toEqual([]);
    expect(
      directory.roles.map((role: { id: string }) => role.id),
    ).not.toContain(reader);
    expect(
      directory.assignments.every((grant: Assignment) => grant.siteId === null),
    ).toBe(true);
    for (const value of [
      ...scopedIds,
      "REVIEW-TODAY",
      "REVIEW-FUTURE",
      "REVIEW-OTHER",
    ])
      expect(JSON.stringify(directory)).not.toContain(value);
    await b.page.goto(`/work/${delegatedMember}`);
    await b.page.getByRole("tab", { name: "Access assignments" }).click();
    const browserRoles = b.page.getByRole("combobox", {
      name: "Role",
      exact: true,
    });
    await browserRoles.selectOption(mask === 31 ? legacy : manager);
    await expect(browserRoles.locator(`option[value="${reader}"]`)).toHaveCount(
      0,
    );
    await expect(b.page.locator('option[value^="site:"]')).toHaveCount(0);
  }
  await assign(delegatedMember, legacy);
  await readOperations(b.page, `${delegated}/sites`, 403);
  await expectLimitedDirectory(31);
  expect(
    await (
      await tenantPost(
        b.page.request,
        `${delegated}/assignments/${active.id}/revoke`,
        undefined,
        403,
      )
    ).json(),
  ).toEqual({ reason: "target" });
  await revoke(
    (await assignments()).find(
      (grant) =>
        grant.membershipId === delegatedMember && grant.roleId === legacy,
    )!,
  );
  await readOperations(b.page, `${delegated}/sites`, 403);
  await expectLimitedDirectory(16);
  await assign(delegatedMember, reader, { siteId: firstSite.id });
  expect(
    (await readOperations(b.page, `${delegated}/sites`)).sites.map(
      (site: { id: string }) => site.id,
    ),
  ).toEqual([firstSite.id]);
  await expectLimitedDirectory(16);
  await tenantPost(
    b.page.request,
    `${delegated}/assignments`,
    {
      membershipId: staffMember,
      roleId: reader,
      siteId: firstSite.id,
    },
    403,
  );
  await tenantPost(
    b.page.request,
    withdrawal(delegated, firstSite.id),
    undefined,
    403,
  );

  const administratorDirectory = await readOperations(
    a.page,
    `${work}/assignments`,
  );
  expect(
    administratorDirectory.sites.map((site: { id: string }) => site.id),
  ).toEqual(expect.arrayContaining(scopedIds.slice(0, 3)));
  expect(administratorDirectory.assignments).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ id: active.id, siteId: firstSite.id }),
      expect.objectContaining({
        id: historical.id,
        siteId: futureSite.id,
        status: "revoked",
      }),
    ]),
  );
  const archived = administratorDirectory.sites.find(
    (site: { name: string; active: boolean }) =>
      !site.active && site.name === "Harbor gate",
  );
  const archivedGrant = administratorDirectory.assignments.find(
    (grant: Assignment) =>
      grant.siteId === archived.id && grant.status === "inactive",
  );
  await revoke(archivedGrant);
  expect(
    (await assignments()).find((grant) => grant.id === archivedGrant.id)
      ?.status,
  ).toBe("revoked");
  await a.page.goto(`/work/${adminMember}`);
  await a.page.getByRole("tab", { name: "Access assignments" }).click();
  await a.page
    .getByRole("combobox", { name: "Role", exact: true })
    .selectOption(reader);
  const scope = a.page.getByRole("combobox", { name: "Scope", exact: true });
  await expect(
    scope.locator(`option[value="site:${firstSite.id}"]`),
  ).toHaveText(/Same-day access review/);
  await expect(
    scope.locator(`option[value="site:${futureSite.id}"]`),
  ).toHaveText(/Future access review/);

  await revoke(
    (await assignments()).find(
      (grant) =>
        grant.membershipId === delegatedMember && grant.siteId === firstSite.id,
    )!,
  );
  await assign(delegatedMember, editor, { establishmentId: east });
  await tenantPost(
    b.page.request,
    sitePath(delegated, firstSite.id),
    firstSite.input,
  );
  await readOperations(b.page, sitePath(delegated, futureSite.id), 403);
  const prior = await readOperations(a.page, sitePath(work, firstSite.id));
  const planned = await readOperations(a.page, sitePath(work, futureSite.id));
  expect(prior.canWithdrawEstablishmentAccess).toBe(true);
  expect(planned.canWithdrawEstablishmentAccess).toBe(true);
  for (const target of [firstSite, futureSite]) {
    await tenantPost(
      a.page.request,
      `${sitePath(work, target.id)}/establishment`,
      {
        targetId: west,
        startsOn: today,
      },
      409,
    );
  }
  const activity = (
    await readOperations(a.page, `${work}/activities?search=ACT-1`)
  ).activities[0].id;
  await tenantPost(
    a.page.request,
    `${sitePath(work, firstSite.id)}/activities/${activity}`,
    { available: true },
  );

  await a.page.getByRole("tab", { name: "Sites", exact: true }).click();
  await a.page
    .getByRole("button", { name: "Open details for Same-day access review" })
    .click();
  const withdrawLabel = "Withdraw access through the internal unit";
  await a.page.locator("summary").filter({ hasText: withdrawLabel }).click();
  await a.page
    .getByRole("checkbox", {
      name: "I confirm the withdrawal of access through this unit.",
    })
    .check();
  const withdrawn = a.page.waitForResponse(
    `**${withdrawal(work, firstSite.id)}`,
  );
  await a.page.getByRole("button", { name: withdrawLabel }).click();
  expect((await withdrawn).status()).toBe(204);
  await expect(
    a.page.locator("summary").filter({ hasText: withdrawLabel }),
  ).toHaveCount(0);
  await tenantPost(a.page.request, withdrawal(work, futureSite.id));
  const foreignSite = sql(
    "SELECT id FROM secpal.customer_site WHERE name = 'Remote post'",
  );
  await tenantPost(
    a.page.request,
    withdrawal(work, foreignSite),
    undefined,
    403,
  );
  await tenantPost(
    a.page.request,
    withdrawal(work, firstSite.id),
    undefined,
    403,
  );
  await readOperations(b.page, sitePath(delegated, firstSite.id), 403);
  await tenantPost(
    b.page.request,
    sitePath(delegated, firstSite.id),
    firstSite.input,
    403,
  );
  await readOperations(staff.page, sitePath(staffWork, firstSite.id));
  await readOperations(b.page, sitePath(delegated, otherSite.id));
  const remaining = await readOperations(a.page, sitePath(work, firstSite.id));
  expect(remaining).toMatchObject({
    summary: { active: true, establishmentId: east },
    canWithdrawEstablishmentAccess: false,
    establishments: prior.establishments,
    activities: [
      expect.objectContaining({ activityId: activity, disabledAt: null }),
    ],
  });
  const futureDetail = await readOperations(
    a.page,
    sitePath(work, futureSite.id),
  );
  expect(futureDetail.establishments).toEqual(planned.establishments);
  expect(futureDetail.canWithdrawEstablishmentAccess).toBe(false);
  expect(
    sql(`
    SELECT count(*) FROM secpal.site_establishment
    WHERE site_id IN ('${firstSite.id}', '${futureSite.id}') AND initial_access_boundary
      AND access_withdrawn_at IS NOT NULL AND access_withdrawn_by = '${adminMember}'
  `),
  ).toBe("2");

  const businessDate = sql(
    "SELECT pg_get_functiondef('secpal.business_date(text,timestamptz)'::regprocedure)",
  );
  const advanced = businessDate.replace(
    "instant AT TIME ZONE zone",
    "(instant + interval '2 days') AT TIME ZONE zone",
  );
  expect(advanced).not.toBe(businessDate);
  sql(advanced);
  try {
    const directory = await readOperations(
      b.page,
      `${delegated}/sites?search=access+review`,
    );
    expect(directory.businessDate).toBe(future);
    expect(directory.sites.map((site: { id: string }) => site.id)).toEqual([
      otherSite.id,
    ]);
    await readOperations(b.page, sitePath(delegated, futureSite.id), 403);
    await tenantPost(
      b.page.request,
      sitePath(delegated, futureSite.id),
      futureSite.input,
      403,
    );
    expect(
      (await readOperations(a.page, sitePath(work, futureSite.id))).summary
        .establishmentId,
    ).toBe(east);
  } finally {
    sql(businessDate);
  }

  for (const [file, { device, context }] of [
    ["tenant-operations-A-keys", a],
    ["tenant-operations-B-keys", b],
    ["tenant-Tenant A only-key", staff],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: device.authenticatorId },
    );
    saveCredential(file, credentials);
    await context.close();
  }
});

test("production WORK rejects caller qualification even with an authorized membership", async ({
  page,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses a user from the synthetic integration fixture",
  );
  const key = await addVirtualKey(page);
  await key.connection.send("WebAuthn.addCredential", {
    authenticatorId: key.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "tenant-Dual-key"),
        "utf8",
      ),
    ),
  });
  await page.goto("/");
  const result = page.waitForResponse("**/api/identity/login/verify");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  expect((await result).status()).toBe(204);
  const list = await (await page.request.get("/api/identity/tenants")).json();
  const membershipId = list.find(
    (entry: { state: string }) => entry.state === "active",
  ).membershipId;
  expect(
    (await write(page.request, "tenants/select", { membershipId })).status(),
  ).toBe(204);
  for (const endpoint of [
    "effective",
    "organization",
    "personnel",
    "customers",
    "sites",
    "activities",
    `sites/${membershipId}/guard-log/setup`,
  ]) {
    const work = await page.request.get(
      `/api/work/tenants/${membershipId}/${endpoint}`,
      {
        headers: { "X-Work-Endpoint": "qualified", "X-Tenant": membershipId },
      },
    );
    expect(work.status()).toBe(403);
    expect(await work.json()).toEqual({ reason: "work_endpoint" });
  }
  const duty = await tenantPost(
    page.request,
    `/api/work/tenants/${membershipId}/sites/${membershipId}/guard-log/duty-view`,
    { book: null },
    403,
  );
  expect(await duty.json()).toEqual({ reason: "work_endpoint" });
  const android = await page.request.get("/api/work/android/status", {
    headers: {
      Authorization: "Bearer copied-token",
      "SecPal-Work-Client-Cert": "caller-supplied-certificate",
    },
  });
  expect(android.status()).toBe(404);
  expect(
    (
      await page.request.get(
        `/api/work/android/tenants/${membershipId}/sites/${membershipId}/guard-log/setup`,
      )
    ).status(),
  ).toBe(404);
  expect((await page.request.get("/api/identity/account")).status()).toBe(200);
  const withdrawal = await page.request.post(
    `/api/work/tenants/${membershipId}/sites/${membershipId}/establishment/access/withdraw`,
    {
      headers: {
        Origin: origin,
        "X-CSRF-Token": await csrf(page.request),
        "X-Work-Endpoint": "qualified",
      },
    },
  );
  expect(withdrawal.status()).toBe(403);
  expect(await withdrawal.json()).toEqual({ reason: "work_endpoint" });
  const adminContext = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const administrator = await adminContext.newPage();
  const adminKey = await addVirtualKey(administrator);
  await adminKey.connection.send("WebAuthn.addCredential", {
    authenticatorId: adminKey.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "pre-restore-key"),
        "utf8",
      ),
    ),
  });
  await signIn(administrator, 204);
  const cookie = (await adminContext.cookies()).find(
    ({ name }) => name === "__Host-secpal-session",
  )!;
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "active-session-header"),
    `Cookie: ${cookie.name}=${cookie.value}\n`,
    { mode: 0o600 },
  );
  const credentials = await adminKey.connection.send(
    "WebAuthn.getCredentials",
    {
      authenticatorId: adminKey.authenticatorId,
    },
  );
  saveCredential("pre-restore-key", credentials.credentials[0]);
  await adminContext.close();
});

test("tenant authority recovers one initialized tenant after logical restore", async ({
  page: operator,
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" ||
      process.env.SECPAL_TEST_DATABASE !== "secpal_recovery",
    "Uses the separately restored PostgreSQL database and synthetic WORK artifact",
  );
  test.setTimeout(100_000);
  const admin = await addVirtualKey(operator);
  await admin.connection.send("WebAuthn.addCredential", {
    authenticatorId: admin.authenticatorId,
    credential: JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "restored-administrator-key"),
        "utf8",
      ),
    ),
  });
  await signIn(operator, 204);
  const operatorRequest = operator.request;
  const tenant = sql(
    "SELECT id FROM secpal.tenant WHERE legal_name = 'Elbe Security GmbH'",
  );
  const account = sql(
    "SELECT account_id FROM secpal.user_identity WHERE display_name = 'Tenant A lead'",
  );
  const epoch = sql(
    `SELECT authority_epoch FROM secpal.tenant WHERE id = '${tenant}'`,
  );
  const personalEpoch = sql(
    `SELECT authority_epoch FROM secpal.user_identity WHERE account_id = '${account}'`,
  );
  const previous = sql(
    `SELECT id FROM secpal.tenant_assignment WHERE tenant_id = '${tenant}' ORDER BY id`,
  ).split("\n");
  const revocations = sql(
    `SELECT id FROM secpal.tenant_assignment WHERE tenant_id = '${tenant}' AND revoked_at IS NOT NULL ORDER BY id`,
  );
  const membership = sql(
    `SELECT id FROM secpal.tenant_membership WHERE tenant_id = '${tenant}' AND account_id = '${account}'`,
  );
  const work = `/api/work/tenants/${membership}`;

  const context = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  const recoveredKeys = await addVirtualKey(page);
  await recoverFixturePersonalIdentity(operator, page, account, true);
  expect(
    sql(
      `SELECT authority_epoch FROM secpal.user_identity WHERE account_id = '${account}'`,
    ),
  ).not.toBe(personalEpoch);

  const first = await fixtureTenantKey(
    page,
    account,
    "Tenant A lead",
    "hardware",
  );
  const second = await fixtureTenantKey(
    page,
    account,
    "Tenant A lead",
    "hardware",
  );
  const personal = "/api/identity/tenants";
  await tenantPost(
    page.request,
    `${personal}/select`,
    { membershipId: membership },
    403,
  );
  await tenantPost(
    page.request,
    `${personal}/recovery/options`,
    { membershipId: membership },
    403,
  );
  const staged = await (
    await tenantPost(
      page.request,
      `${personal}/hardware/set`,
      {
        first,
        second,
        independenceConfirmed: true,
      },
      200,
    )
  ).json();
  expect(staged.purpose).toBe("recovery");
  await tenantApproval(
    operator,
    "/api/identity/tenant-establishment/approval/hardware",
    staged,
  );

  await page.goto("/account/tenants");
  await expect(page.getByText("Tenant authority locked")).toBeVisible();
  const issuedRecovery = page.waitForResponse(
    "**/api/identity/tenants/recovery/request",
  );
  await page
    .getByRole("button", { name: "Request tenant authority recovery" })
    .click();
  const response = await issuedRecovery;
  expect(response.status(), await response.text()).toBe(200);
  const request = await response.json();
  expect(request).toMatchObject({
    tenantId: tenant,
    roleName: expect.stringMatching(/^Company operations administration /),
    identityId: account,
    permissions: 16777215,
  });
  await expect(page.getByText(request.fingerprint)).toBeVisible();

  const approval = "/api/identity/tenant-establishment/approval/recovery";
  await tenantApproval(operator, approval, request, 403, {
    requestId: request.requestId,
    fingerprint: "0".repeat(64),
  });
  await tenantPost(
    page.request,
    `${personal}/select`,
    { membershipId: membership },
    403,
  );
  await operator.goto("/administration/tenants");
  const panel = operator.locator("form").filter({
    has: operator.getByRole("heading", {
      name: "Approve tenant authority recovery",
    }),
  });
  await panel.getByLabel("Approval request reference").fill(request.requestId);
  await panel.getByLabel("Approval fingerprint").fill(request.fingerprint);
  await panel.getByRole("checkbox").check();
  await panel.getByRole("button", { name: "Confirm", exact: true }).click();
  await expect(panel.getByRole("status")).toContainText("Changes saved");
  await tenantApproval(operator, approval, request, 403);

  expect(sql("SELECT tenant_id FROM secpal.tenant_continuity")).toBe(tenant);
  expect(
    sql(`SELECT authority_epoch FROM secpal.tenant WHERE id = '${tenant}'`),
  ).not.toBe(epoch);
  expect(
    sql(
      `SELECT id FROM secpal.tenant_assignment WHERE tenant_id = '${tenant}' AND revoked_at IS NOT NULL ORDER BY id`,
    ),
  ).toBe(revocations);
  const retained = sql(
    `SELECT id FROM secpal.tenant_assignment WHERE tenant_id = '${tenant}' ORDER BY id`,
  ).split("\n");
  expect(retained).toEqual(expect.arrayContaining(previous));
  expect(retained).toHaveLength(previous.length + 1);
  expect(
    sql(`SELECT count(*) FROM secpal.tenant_assignment a JOIN secpal.tenant t ON a.tenant_epoch = t.authority_epoch
    WHERE a.tenant_id = '${tenant}' AND t.id = a.tenant_id`),
  ).toBe("1");
  await tenantPost(
    operatorRequest,
    `${personal}/select`,
    { membershipId: membership },
    403,
  );
  expect((await operatorRequest.get(`${work}/profile`)).status()).toBe(403);
  await tenantPost(page.request, `${personal}/select`, {
    membershipId: membership,
  });
  const profile = await page.request.get(`${work}/profile`);
  expect(profile.status()).toBe(200);
  expect(await profile.json()).toMatchObject({
    legalName: "Elbe Security GmbH",
    tradingName: "Elbe",
  });
  const sites = await page.request.get(`${work}/sites?state=inactive`);
  expect(sites.status()).toBe(200);
  const recoveredSites = (await sites.json()).sites;
  expect(
    recoveredSites.map((site: { reference: string }) => site.reference).sort(),
  ).toEqual(["S-100", "S-101"]);
  const harbor = recoveredSites.find(
    (site: { reference: string }) => site.reference === "S-100",
  );
  const site = await (
    await page.request.get(`${work}/sites/${harbor.id}`)
  ).json();
  expect(site.establishments).toHaveLength(2);
  expect(site.activities[0].disabledAt).toBeTruthy();
  const people = await page.request.get(`${work}/personnel`);
  expect(people.status()).toBe(200);
  const restoredEmployee = (await people.json()).employees.find(
    (employee: { reference: string }) => employee.reference === "E-100",
  );
  expect(restoredEmployee).toMatchObject({
    establishmentName: "West branch",
    givenName: "Alice Transfer",
  });
  const detail = await (
    await page.request.get(`${work}/personnel/${restoredEmployee.id}`)
  ).json();
  expect(detail.placements).toHaveLength(2);
  expect(detail.employment).toHaveLength(3);
  expect(detail.qualifications[0]).toMatchObject({ state: "invalid" });
  expect(
    sql(`SELECT count(*) FROM secpal.employment_period p JOIN secpal.tenant t ON t.id = p.tenant_id
    WHERE p.employee_id = '${restoredEmployee.id}' AND p.personal_access AND p.personal_access_epoch <> t.authority_epoch`),
  ).toBe("1");

  const proof = await fixtureAssertion(
    page,
    await (
      await tenantPost(
        page.request,
        `${personal}/hardware/proof/options`,
        undefined,
        200,
      )
    ).json(),
  );
  await tenantPost(page.request, `${personal}/hardware/proof/verify`, proof);
  const directory = await (
    await page.request.get(`${work}/memberships`)
  ).json();
  expect(directory).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        displayName: "Tenant A only",
        state: "review",
      }),
      expect.objectContaining({ displayName: "Dual", state: "revoked" }),
    ]),
  );
  await tenantPost(page.request, `${work}/profile`, {
    ...(await profile.json()),
    tradingName: "Elbe restored",
  });
  expect(
    await (await page.request.get(`${work}/profile`)).json(),
  ).toMatchObject({ tradingName: "Elbe restored" });
  expect(await readOperations(page, personal)).toContainEqual(
    expect.objectContaining({ membershipId: membership, fieldLocked: true }),
  );
  for (const [label, device] of [
    ["installation", admin],
    ["company", recoveredKeys],
  ] as const) {
    const keys = await device.connection.send("WebAuthn.getCredentials", {
      authenticatorId: device.authenticatorId,
    });
    saveCredential("first-duty-" + label, keys.credentials);
  }
  await context.close();
});

// Independent UI expectations in bit order, not translations imported from the app.
// Check the visible label as well as the accessible name and its numeric binding.
type FieldMasks = { fieldPermissions: number; dutyPermissions: number };
type FieldLanguage = "en" | "de";
const fieldLabels = [
  ["Read guard log", "Wachbuch lesen"],
  ["Record guard events", "Wachbuchereignisse erfassen"],
  ["Correct own guard entries", "Eigene Wachbucheinträge berichtigen"],
  ["Correct other guard entries", "Fremde Wachbucheinträge berichtigen"],
  ["Cancel guard entries", "Wachbucheinträge stornieren"],
  ["Report guard entry errors", "Fehler in Wachbucheinträgen melden"],
  ["Manage ongoing guard matters", "Fortbestehende Sachverhalte bearbeiten"],
  [
    "Submit confidential guard reports",
    "Vertrauliche Wachbuchmeldungen erstellen",
  ],
  [
    "Read addressed confidential guard reports",
    "Adressierte vertrauliche Wachbuchmeldungen lesen",
  ],
  ["Manage guard logbooks", "Wachbücher verwalten"],
  ["Manage guard templates", "Wachbuchvorlagen verwalten"],
  ["Read guard history", "Wachbuchhistorie lesen"],
  ["Export guard evidence", "Wachbuchnachweise exportieren"],
  ["Manage guard retention", "Aufbewahrung für Wachbücher verwalten"],
  [
    "Manage guard reporting routes",
    "Vertrauliche Wachbuch-Meldewege verwalten",
  ],
  [
    "Resolve withheld offline entries",
    "Zurückgehaltene Offline-Einträge klären",
  ],
  [
    "Archive undeliverable confidential reports",
    "Unzustellbare vertrauliche Meldungen archivieren",
  ],
  ["View stock", "Bestand sehen"],
  ["Issue items", "Ausgeben"],
  ["Receive items", "Zurücknehmen"],
  [
    "Record observations and discrepancies",
    "Feststellungen und Abweichungen dokumentieren",
  ],
  ["Set up stock and custody", "Bestand und Verwahrung einrichten"],
  ["Manage issue rules and recipients", "Ausgaberegeln und Empfänger pflegen"],
  ["Approve exceptions", "Ausnahmen genehmigen"],
  ["Resolve discrepancies", "Abweichungen klären"],
  ["Read stock history", "Bestandshistorie sehen"],
  ["View movement evidence", "Bestandsnachweise ansehen"],
  ["Export movement evidence", "Bestandsnachweise exportieren"],
  ["Manage stock retention and holds", "Bestandsfristen und Sperren verwalten"],
] as const;
const actionLabels = [
  ["Read duty handovers", "Dienstübernahmen lesen"],
  ["Declare duty handover", "Dienstübernahme erklären"],
  ["Manage handover notices", "Übergabehinweise pflegen"],
  ["Manage handover rules", "Übernahmeregeln verwalten"],
  ["Amend duty handovers", "Dienstübernahmen berichtigen"],
  ["Read protected duty evidence", "Geschützte Dienstnachweise lesen"],
  ["Export duty evidence", "Dienstnachweise exportieren"],
  ["Manage duty retention", "Aufbewahrung von Dienstnachweisen verwalten"],
  [
    "Process pending logbook actions for duty declarations",
    "Offene Wachbuchfolgen der Dienstübernahme bearbeiten",
  ],
  ["Receive duty reports", "Dienstmeldungen empfangen"],
  ["Transmit duty reports", "Dienstmeldungen übermitteln"],
  [
    "Review withheld duty declarations",
    "Zurückgehaltene Dienstübernahmen klären",
  ],
  [
    "Manage holds on duty declarations",
    "Löschsperren für Dienstübernahmen verwalten",
  ],
  [
    "Erase duty declarations after retention",
    "Dienstübernahmen nach Fristablauf löschen",
  ],
  [
    "Manage duty report routing",
    "Zuständigkeiten für Dienstmeldungen verwalten",
  ],
] as const;

async function selectFieldRights(
  panel: Locator,
  language: FieldLanguage,
  masks: FieldMasks,
) {
  const selected: string[] = [];
  const fields = panel.locator("fieldset");
  await expect(fields.getByRole("checkbox")).toHaveCount(44);
  await expect(fields.getByRole("checkbox", { checked: true })).toHaveCount(0);
  for (const [labels, offset, name, mask] of [
    [fieldLabels, 24, "permission", masks.fieldPermissions],
    [actionLabels, 0, "duty", masks.dutyPermissions],
  ] as const) {
    for (const [index, pair] of labels.entries()) {
      const bit = 2 ** (index + offset);
      const label = pair[language === "en" ? 0 : 1];
      const option = fields.getByRole("checkbox", { name: label, exact: true });
      await expect(fields.getByText(label, { exact: true })).toBeVisible();
      await expect(option).toHaveAttribute("name", name);
      await expect(option).toHaveValue(String(bit));
      if (BigInt(mask) & BigInt(bit)) {
        await option.check();
        selected.push(label);
      }
    }
  }
  await expect(fields.getByRole("checkbox", { checked: true })).toHaveCount(
    selected.length,
  );
  return selected;
}

async function requestFieldInBrowser(
  page: Page,
  language: FieldLanguage,
  masks: FieldMasks,
  membershipId: string,
  identityId: string,
) {
  await page.goto("/account/tenants");
  const name =
    language === "en"
      ? "Request field permissions"
      : "Operative Rechte beantragen";
  const form = page
    .locator("details")
    .filter({ has: page.locator("summary", { hasText: name }) });
  await form.locator("summary").click();
  const labels = await selectFieldRights(form, language, masks);
  const pending = page.waitForResponse(
    "**/api/identity/tenants/recovery/request",
  );
  await form.getByRole("button", { name, exact: true }).click();
  const response = await pending;
  expect(response.status()).toBe(200);
  expect(response.request().postDataJSON().request).toMatchObject({
    membershipId,
    ...masks,
  });
  const proposal = (await response.json()) as ApiModels.TenantRecoveryRequest;
  expect(proposal).toMatchObject({
    permissions: masks.fieldPermissions + 262172,
    dutyPermissions: masks.dutyPermissions,
    identityId,
  });
  await expect(
    form.getByText(proposal.fingerprint, { exact: true }),
  ).toBeVisible();
  const baseline =
    language === "en"
      ? [
          "Manage memberships",
          "Manage roles",
          "Manage access assignments",
          "View sites",
        ]
      : [
          "Mitgliedschaften verwalten",
          "Rollen verwalten",
          "Zugriffszuweisungen verwalten",
          "Objekte ansehen",
        ];
  await expect(form.getByRole("list")).toBeVisible();
  await expect(form.getByRole("listitem")).toHaveText([...baseline, ...labels]);
  return proposal;
}

function fieldApproval(proposal: AuthorityEvidence, masks: FieldMasks) {
  return {
    requestId: proposal.requestId,
    fingerprint: proposal.fingerprint,
    confirmed: true,
    ...masks,
  };
}

async function approveFieldInBrowser(
  operator: Page,
  language: FieldLanguage,
  proposal: AuthorityEvidence,
  masks: FieldMasks,
) {
  await operator.goto("/administration/tenants");
  const de = language === "de";
  const review = operator.locator("form").filter({
    has: operator.getByRole("heading", {
      name: de
        ? "Wiederherstellung der Mandantenberechtigungen freigeben"
        : "Approve tenant authority recovery",
    }),
  });
  await review
    .getByLabel(de ? "Freigabereferenz" : "Approval request reference")
    .fill(proposal.requestId);
  await review
    .getByLabel(de ? "Freigabe-Fingerabdruck" : "Approval fingerprint")
    .fill(proposal.fingerprint);
  await review.locator("summary").click();
  await selectFieldRights(review, language, masks);
  await review
    .getByRole("checkbox", {
      name: de
        ? "Ich habe diese Identität und ihre aktuelle Berechtigung zur Administration dieses Mandanten unabhängig geprüft."
        : "I independently verified this identity and their current authority to administer this exact tenant.",
      exact: true,
    })
    .check();
  const pending = operator.waitForResponse(
    "**/api/identity/tenant-establishment/approval/recovery/verify",
  );
  await review
    .getByRole("button", { name: de ? "Bestätigen" : "Confirm", exact: true })
    .click();
  const response = await pending;
  expect(response.status()).toBe(204);
  expect(response.request().postDataJSON().request).toEqual(
    fieldApproval(proposal, masks),
  );
  await expect(review.getByRole("status")).toContainText(
    de ? "Änderungen gespeichert" : "Changes saved",
  );
}

// Start with the two verified administrative sign-ins from the isolated
// recovery exercise. No company, worker, grant, admission or business data
// for this duty comes from SQL. Virtual authenticators and loopback WORK
// test the browser path, not physical attestation or Android qualification.
test("first duty through independent approval and scoped delegation", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" ||
      process.env.SECPAL_TEST_DATABASE !== "secpal_recovery",
    "Requires the isolated recovered installation",
  );
  test.setTimeout(150_000);
  const admin = await signedInOperationsFixture(
    browser,
    "first-duty-installation",
  );
  const lead = await signedInOperationsFixture(
    browser,
    "first-duty-company",
    true,
  );
  const operator = admin.page;
  const page = lead.page;
  const contexts = [admin.context, lead.context];
  const personal = "/api/identity/tenants";
  const establish = "/api/identity/tenant-establishment";
  const approval = establish + "/approval/recovery";
  const address = {
    street: "Testweg 4",
    postalCode: "20095",
    city: "Hamburg",
    country: "DE",
  };
  const legalName = "First Duty GmbH";
  const account = await readOperations(page, "/api/identity/account");
  const company = {
    profile: { ...address, legalName, legalForm: "GmbH" },
    firstAdministrator: account.accountId,
    administratorRole: "Office",
  };
  async function signed(
    actor: Page,
    path: string,
    request: object,
    action: string,
    status: number,
  ) {
    const options = await (
      await tenantPost(actor.request, path + "/options", request, 200)
    ).json();
    return tenantPost(
      actor.request,
      path + action,
      { request, assertion: await fixtureAssertion(actor, options) },
      status,
    );
  }
  await signed(operator, establish, company, "", 201);
  const work = await selectOperationsTenant(page, legalName);
  const membershipId = work.split("/").at(-1)!;
  const read = (suffix: string) => readOperations(page, work + suffix);
  const post = (suffix: string, data?: unknown, status = 204) =>
    tenantPost(page.request, work + suffix, data, status);
  const create = async (suffix: string, data: object): Promise<string> =>
    (await (await post(suffix, data, 201)).json()).id;
  const request = async (target: object, status = 200) =>
    signed(
      page,
      personal + "/recovery",
      { membershipId, ...target },
      "/request",
      status,
    );
  const bits = (...positions: number[]) =>
    positions.reduce((n, i) => n + 2 ** i, 0);
  const fieldPermissions = bits(24, 25, 33, 34, 37, 41, 42, 43, 44, 45, 46, 52);
  const dutyPermissions = bits(0, 1, 3, 9, 10, 14);
  const field = { fieldPermissions, dutyPermissions };
  expect((await read("/effective")).permissions).toBe(31);
  await request(field, 403);
  const operations = await (await request({ enableOperations: true })).json();
  await tenantApproval(operator, approval, operations);
  expect(await read("/effective")).toMatchObject({
    permissions: 16777215,
    dutyPermissions: 0,
  });
  await readOperations(operator, work + "/effective", 403);
  for (const invalid of [
    { fieldPermissions: 1 },
    { dutyPermissions: 32768 },
    { ...field, enablePersonnel: true },
  ]) {
    await tenantPost(
      page.request,
      personal + "/recovery/options",
      { membershipId, ...invalid },
      403,
    );
  }
  const interrupted = await (await request(field)).json();
  const proposal = await requestFieldInBrowser(
    page,
    "de",
    field,
    membershipId,
    account.accountId,
  );
  const exact = fieldApproval(proposal, field);
  await signed(
    operator,
    approval,
    {
      ...exact,
      requestId: interrupted.requestId,
      fingerprint: interrupted.fingerprint,
    },
    "/verify",
    403,
  );
  await signed(
    operator,
    approval,
    { ...exact, dutyPermissions: dutyPermissions - 1 },
    "/verify",
    403,
  );
  await signed(
    operator,
    approval,
    { ...exact, fieldPermissions: fieldPermissions - 2 ** 52 },
    "/verify",
    403,
  );
  await tenantApproval(operator, approval, proposal, 403);
  expect(await read("/effective")).toMatchObject({
    permissions: 16777215,
    dutyPermissions: 0,
  });
  await approveFieldInBrowser(operator, "en", proposal, field);
  await signed(operator, approval, exact, "/verify", 403);
  expect(await read("/effective")).toMatchObject({
    permissions: fieldPermissions + 16777215,
    dutyPermissions,
  });
  await proveOperationsHardware(page);
  await post("/profile", { ...company.profile, tradingName: "First Duty" });
  await post("/roles", { name: "Not approved", permissions: 2 ** 32 }, 403);
  await post(
    "/roles",
    { name: "Not approved", permissions: 0, dutyPermissions: 1 << 13 },
    403,
  );
  await post("/organization", { name: "Port" });
  const unit = (await read("/organization")).find(
    (u: { name: string }) => u.name === "Port",
  ).id;
  const customerId = await create("/customers", {
    reference: "C1",
    legalName: "Test Port GmbH",
    address,
  });
  const site = await create("/sites", {
    customerId,
    site: { reference: "S1", name: "North gate", address },
  });
  const other = await create("/sites", {
    customerId,
    site: { reference: "S2", name: "South gate", address },
  });
  const { businessDate } = await read("/sites");
  const root = "/sites/" + site + "/guard-log";
  await post(root + "/books", { name: null });
  await post("/guard-log/retention", { categoryId: null, days: 30 });
  const setup = (await read(root + "/setup")) as ApiModels.GuardSetup;
  const book = setup.books.find((b) => b.general)!.id;
  const template = setup.templates.find(
    (t) => t.form.label.en === "Information",
  )!;
  const point = randomUUID();
  await post(
    root + "/duty-plans",
    {
      book,
      company: false,
      points: [{ id: point, label: "Gate clear", required: true }],
    },
    200,
  );
  const stockAdmin = (data: object) => post(root + "/equipment-admin", data);
  await stockAdmin({
    action: "standard",
    policy: {
      days: 30,
      purpose: "First duty",
      receipt: "none",
      checks: ["identity"],
    },
  });
  await stockAdmin({
    action: "place",
    place: { id: randomUUID(), name: "Gate cabinet", control: "exclusive" },
  });
  const stock = async () =>
    (await read(root + "/equipment")) as ApiModels.EquipmentView;
  const home = (await stock()).places[0]!.id;
  for (const kind of ["key", "radio", "material"]) {
    await stockAdmin({
      action: "item",
      item: {
        kind,
        home,
        name: kind,
        ...(kind === "material" && { unit: "pcs" }),
      },
    });
  }
  const key = (await stock()).items.find((i) => i.details.kind === "key")!;
  await stockAdmin({
    action: "rule",
    id: key.id,
    revision: key.revision,
    rule: { mode: "any", allowed: [] },
  });
  const role = {
    name: "Gate duty",
    permissions: bits(18, 24, 25, 41, 42, 43, 44),
    dutyPermissions: 3,
  };
  await post("/roles", role);
  const roles = (await read("/roles")) as ApiModels.TenantRole[];
  const roleId = roles.find((r) => r.name === role.name)!.id;
  expect(roles.find((r) => r.name === "Office")).toMatchObject({
    permissions: 31,
    dutyPermissions: 0,
  });
  await post("/assignments", { membershipId, roleId, siteId: site }, 403);

  async function manage(action: object) {
    const options = await write(operator.request, "users/options", {
      ...action,
      identityVerified: true,
    });
    expect(options.status()).toBe(200);
    const result = await write(
      operator.request,
      "users/verify",
      await fixtureAssertion(operator, await options.json()),
    );
    expect(result.status()).toBe(200);
    return result.json();
  }
  async function worker(name: string, locale: string) {
    const context = await browser.newContext({
      baseURL: origin,
      ignoreHTTPSErrors: true,
      locale,
    });
    contexts.push(context);
    const person = await context.newPage();
    const device = await addVirtualKey(person);
    await person.goto("/invite");
    const { authorization } = await manage({ action: "invite", name });
    const users = await readOperations(operator, "/api/identity/users");
    const accountId = users.find(
      (u: { displayName: string }) => u.displayName === name,
    ).accountId;
    const invite = "/api/identity/user-enrollment/invite";
    await tenantPost(
      person.request,
      invite + "/redeem",
      { code: authorization.code },
      200,
    );
    const options = await (
      await tenantPost(person.request, invite + "/options", undefined, 200)
    ).json();
    const credential = await person.evaluate(
      async (options) =>
        (
          (await navigator.credentials.create({
            publicKey:
              PublicKeyCredential.parseCreationOptionsFromJSON(options),
          })) as PublicKeyCredential
        ).toJSON(),
      options,
    );
    await tenantPost(person.request, invite + "/register", credential);
    const { requestId, fingerprint } = await readOperations(
      person,
      invite + "/progress",
    );
    await manage({
      action: "approve",
      target: accountId,
      requestId,
      fingerprint,
    });
    const login = await (await write(person.request, "login/options")).json();
    expect(
      (
        await write(
          person.request,
          "login/verify",
          await fixtureAssertion(person, login),
        )
      ).status(),
    ).toBe(204);
    await post("/memberships", { accountId });
    const path = await selectOperationsTenant(person, legalName);
    const member = path.split("/").at(-1)!;
    // Leave room to end the assigned period on the current business date.
    const startsOn = new Date(
      Date.parse(businessDate + "T00:00:00Z") - 86400000,
    )
      .toISOString()
      .slice(0, 10);
    const employee = await create("/personnel", {
      employee: { reference: name, givenName: name, familyName: "Example" },
      establishmentId: unit,
      placementStartsOn: startsOn,
    });
    await post("/personnel/" + employee + "/membership", {
      membershipId: member,
    });
    const employmentPeriodId = await create(
      "/personnel/" + employee + "/employment",
      {
        startsOn,
        terms: {
          effectiveOn: startsOn,
          position: "Guard",
          workingTimeBasis: "variable",
        },
      },
    );
    expect((await readOperations(person, path + "/effective")).sites).toEqual(
      [],
    );
    const validUntil = new Date(Date.now() + 3600000).toISOString();
    if (locale === "en-US") {
      await page.goto("/work/" + membershipId);
      await page.getByRole("tab", { name: "Zugriffszuweisungen" }).click();
      await page.locator('select[name="membershipId"]').selectOption(member);
      await page.locator('select[name="roleId"]').selectOption(roleId);
      const scope = page.locator('select[name="scope"]');
      const period = page.locator('select[name="employmentPeriodId"]');
      for (const choice of [scope, period]) {
        await expect(choice).toHaveValue("");
        await expect(choice).toHaveJSProperty("required", true);
      }
      await scope.selectOption("site:" + site);
      await period.selectOption(employmentPeriodId);
      await page
        .locator('input[name="validUntil"]')
        .fill(validUntil.slice(0, 16));
      const saved = page.waitForResponse(
        (r) =>
          r.request().method() === "POST" &&
          r.url().endsWith(work + "/assignments"),
      );
      await page.getByRole("button", { name: "Zugriff zuweisen" }).click();
      expect((await saved).status()).toBe(204);
      expect((await saved).request().postDataJSON()).toMatchObject({
        membershipId: member,
        roleId,
        siteId: site,
        employmentPeriodId,
      });
    } else {
      await post("/assignments", {
        membershipId: member,
        roleId,
        siteId: site,
        employmentPeriodId,
        validUntil,
      });
    }
    expect(
      (
        await person.request.get(path + "/sites/" + other + "/guard-log/setup")
      ).status(),
    ).toBe(404);
    await person.goto("/work/" + member);
    await expect(
      person.getByRole("tab", {
        name: locale === "de-DE" ? "Dienst übernehmen" : "Take over duty",
        exact: true,
      }),
    ).toBeVisible();
    const send = (action: string, data: object, status = 200) =>
      tenantPost(person.request, path + root + "/" + action, data, status);
    return { member, send, device };
  }
  const first = await worker("Morning", "de-DE");
  const next = await worker("Evening", "en-US");
  await post("/sites/" + site + "/responsibility", {
    targetId: first.member,
    startsOn: businessDate,
  });
  async function takeOver({ member, send }: typeof first) {
    const { revision } = await (await send("duty-view", { book })).json();
    const statement = {
      book,
      revision,
      requestId: requestId(),
      decision: "accepted",
      confirmed: true,
      checks: [{ point, state: "ok" }],
    };
    const receipt = await (await send("duty", statement)).json();
    expect(receipt.membership).toBe(member);
    expect(await (await send("duty", statement)).json()).toEqual(receipt);
  }
  await takeOver(first);
  const instant = new Date().toISOString();
  const entry = {
    requestId: requestId(),
    bookId: book,
    categoryId: template.categoryId,
    templateVersion: template.version,
    occurredAt: instant,
    capturedAt: instant,
    content: { title: "Delivery gate open", answers: {} },
    confidential: false,
    openMatter: false,
  };
  const recorded = await (await first.send("entries", entry, 201)).json();
  expect(await (await first.send("entries", entry)).json()).toEqual(recorded);
  async function movement(kind: string, fields: object) {
    const view = await stock();
    const item = view.items.find((i) => i.id === key.id)!;
    const id = randomUUID();
    await first.send("equipment", {
      id,
      item: key.id,
      policy: view.revision,
      revision: item.revision,
      previous: item.current.last,
      confirmed: true,
      identity: true,
      kind,
      ...fields,
    });
    expect(
      (await stock()).items.find((i) => i.id === key.id)!.current.last,
    ).toBe(id);
  }
  const returned = { place: home, condition: "good", usable: true };
  await movement("verify", returned);
  await movement("issue", { visitor: "Synthetic courier" });
  await movement("return", returned);
  expect(
    (await stock()).items.find((i) => i.id === key.id)!.current.status,
  ).toBe("stored");
  await takeOver(next);
  await post("/memberships/" + first.member, { state: "suspended" });
  await first.send("duty-view", { book }, 403);
  await next.send("duty-view", { book });
  for (const [label, device] of [
    ["installation", admin.device],
    ["company", lead.device],
    ["worker", next.device],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: device.authenticatorId },
    );
    saveCredential("field-" + label, credentials);
  }
  for (const context of contexts) await context.close();
});

// Continue after an application restart with fresh sessions. No SQL grants:
// only the fixture's virtual hardware evidence substitutes for attestation.
test("field approval binds the sponsor, employment and tenant across sessions", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" ||
      process.env.SECPAL_TEST_DATABASE !== "secpal_recovery",
    "Requires the isolated first duty",
  );
  test.setTimeout(150_000);
  const admin = await signedInOperationsFixture(
    browser,
    "field-installation",
    true,
  );
  const otherAdmin = await signedInOperationsFixture(
    browser,
    "field-second-key",
  );
  const lead = await signedInOperationsFixture(browser, "field-company");
  const worker = await signedInOperationsFixture(browser, "field-worker");
  const company = "First Duty GmbH";
  const personal = "/api/identity/tenants";
  const approvals = "/api/identity/tenant-establishment/approval";
  const approval = approvals + "/recovery";
  const work = await selectOperationsTenant(lead.page, company);
  const staff = await selectOperationsTenant(worker.page, company);
  const member = staff.split("/").at(-1)!;
  const owner = work.split("/").at(-1)!;
  const read = (suffix: string) => readOperations(lead.page, work + suffix);
  const post = (suffix: string, data?: unknown, status = 204) =>
    tenantPost(lead.page.request, work + suffix, data, status);
  const effective = () => readOperations(worker.page, staff + "/effective");
  const directory = async (): Promise<ApiModels.TenantAssignmentDirectory> =>
    read("/assignments");
  const account = await readOperations(worker.page, "/api/identity/account");
  const first = await fixtureTenantKey(
    worker.page,
    account.accountId,
    "Evening",
    "hardware",
  );
  const second = await fixtureTenantKey(
    worker.page,
    account.accountId,
    "Evening",
    "hardware",
  );
  const staged = await (
    await tenantPost(
      worker.page.request,
      personal + "/hardware/set",
      { first, second, independenceConfirmed: true },
      200,
    )
  ).json();
  await tenantApproval(otherAdmin.page, approvals + "/hardware", staged);
  await proveOperationsHardware(lead.page);
  const operations = (await directory()).roles.find(
    (r) => r.permissions === 16777215,
  )!;
  const sponsor = { membershipId: member, roleId: operations.id };
  const activeSponsor = async () =>
    (await directory()).assignments.find(
      (a) =>
        a.membershipId === member &&
        a.roleId === operations.id &&
        a.status === "active",
    )!;
  const before = await effective();
  expect(before).toMatchObject({
    permissions: 0,
    dutyPermissions: 0,
    sites: [{ name: "North gate", dutyPermissions: 3 }],
  });
  await post("/assignments", sponsor);
  const original = await activeSponsor();
  expect(original).toMatchObject({
    siteId: null,
    employmentPeriodId: null,
    validUntil: null,
  });
  const masks = {
    fieldPermissions: 2 ** 26 + 2 ** 40,
    dutyPermissions: 2 ** 2 + 2 ** 11,
  };
  const propose = async (
    actor: Page,
    membershipId: string,
    rights: FieldMasks,
  ): Promise<ApiModels.TenantRecoveryRequest> => {
    const request = { membershipId, ...rights };
    const options = await (
      await tenantPost(
        actor.request,
        personal + "/recovery/options",
        request,
        200,
      )
    ).json();
    return (
      await tenantPost(
        actor.request,
        personal + "/recovery/request",
        { request, assertion: await fixtureAssertion(actor, options) },
        200,
      )
    ).json();
  };
  const prepare = async (
    actor: Page,
    proposal: AuthorityEvidence,
    rights: FieldMasks,
  ) => {
    const request = fieldApproval(proposal, rights);
    const options = await (
      await tenantPost(actor.request, approval + "/options", request, 200)
    ).json();
    return { request, assertion: await fixtureAssertion(actor, options) };
  };

  await test.step("a revoked sponsor cannot be replaced under an outstanding request", async () => {
    const pending = await propose(worker.page, member, masks);
    const roles = await read("/roles");
    await post("/assignments/" + original.id + "/revoke");
    expect(await effective()).toMatchObject({
      permissions: 0,
      dutyPermissions: 0,
      sites: before.sites,
    });
    const denied = async () =>
      tenantPost(
        admin.page.request,
        approval + "/verify",
        await prepare(admin.page, pending, masks),
        403,
      );
    await denied();
    await post("/assignments", sponsor);
    expect((await activeSponsor()).id).not.toBe(original.id);
    await denied();
    expect(await read("/roles")).toEqual(roles);
    expect(await effective()).toMatchObject({
      permissions: 16777215,
      dutyPermissions: 0,
      sites: before.sites,
    });
  });

  await test.step("EN request and DE approval retain only the employment-independent authority", async () => {
    const pending = await requestFieldInBrowser(
      worker.page,
      "en",
      masks,
      member,
      account.accountId,
    );
    const { employees, businessDate }: ApiModels.PersonnelDirectory =
      await read("/personnel?search=Evening");
    expect(employees).toHaveLength(1);
    const employee = "/personnel/" + employees[0]!.id;
    const old = (await directory()).assignments.find(
      (a) => a.membershipId === member && a.siteId === before.sites[0].id,
    )!;
    expect(old.status).toBe("active");
    const employment = employee + "/employment";
    await post(employment + "/" + old.employmentPeriodId + "/end", {
      endsBefore: businessDate,
    });
    const replacement = await (
      await post(
        employment,
        {
          startsOn: businessDate,
          terms: {
            effectiveOn: businessDate,
            position: "New shift",
            workingTimeBasis: "variable",
          },
        },
        201,
      )
    ).json();
    expect(replacement.id).not.toBe(old.employmentPeriodId);
    expect((await read(employee)).employment).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: old.employmentPeriodId,
          state: "completed",
        }),
        expect.objectContaining({ id: replacement.id, state: "current" }),
      ]),
    );
    expect(await effective()).toMatchObject({
      permissions: 16777215,
      dutyPermissions: 0,
      sites: [],
    });
    await approveFieldInBrowser(admin.page, "de", pending, masks);
    expect(await effective()).toMatchObject({
      permissions: 16777215 + masks.fieldPermissions,
      dutyPermissions: masks.dutyPermissions,
      sites: [],
    });
    const { assignments } = await directory();
    expect(assignments.find((a) => a.id === old.id)?.status).toBe("employment");
    expect(
      assignments.filter(
        (a) => a.membershipId === member && a.roleName === pending.roleName,
      ),
    ).toEqual([
      expect.objectContaining({
        status: "active",
        siteId: null,
        employmentPeriodId: null,
      }),
    ]);
    expect(
      assignments.some((a) => a.employmentPeriodId === replacement.id),
    ).toBe(false);
  });

  await test.step("parallel independent proofs apply once to the requested company, not the current selection", async () => {
    const prior = await read("/effective");
    const extra = { fieldPermissions: 2 ** 32, dutyPermissions: 2 ** 13 };
    const pending = await propose(lead.page, owner, extra);
    const other = await selectOperationsTenant(lead.page, "Elbe Security GmbH");
    const elsewhere = await readOperations(lead.page, other + "/effective");
    await readOperations(lead.page, work + "/effective", 403);
    const actors = [admin.page, otherAdmin.page];
    const proofs = await Promise.all(
      actors.map((actor) => prepare(actor, pending, extra)),
    );
    const replies = await Promise.all(
      actors.map((actor, i) =>
        tenantPost(actor.request, approval + "/verify", proofs[i], [204, 403]),
      ),
    );
    expect(replies.map((r) => r.status()).sort()).toEqual([204, 403]);
    expect(await readOperations(lead.page, other + "/effective")).toEqual(
      elsewhere,
    );
    await readOperations(lead.page, work + "/effective", 403);
    expect(await selectOperationsTenant(lead.page, company)).toBe(work);
    expect(await read("/effective")).toMatchObject({
      permissions: prior.permissions + extra.fieldPermissions,
      dutyPermissions: prior.dutyPermissions + extra.dutyPermissions,
    });
    await proveOperationsHardware(lead.page);
    const { assignments } = await directory();
    expect(assignments.filter((a) => a.roleName === pending.roleName)).toEqual([
      expect.objectContaining({
        membershipId: owner,
        status: "active",
        employmentPeriodId: null,
        siteId: null,
      }),
    ]);
    expect(
      sql(`SELECT count(*) FROM secpal.tenant_recovery_event
      WHERE tenant_id='${pending.tenantId}' AND id='${pending.requestId}' AND membership_id='${owner}'`),
    ).toBe("1");
    expect(await effective()).toMatchObject({
      permissions: 16777215 + masks.fieldPermissions,
      dutyPermissions: masks.dutyPermissions,
      sites: [],
    });
  });
  for (const actor of [admin, otherAdmin, lead, worker])
    await actor.context.close();
});

test("Android OAuth continuation and shared browser guard provisioning", async ({}, info) => {
  const socketPath = process.env.SECPAL_TEST_ANDROID_OAUTH_SOCKET;
  test.skip(
    info.project.name !== "desktop" || !socketPath,
    "Uses the isolated Android qualification fixture",
  );
  test.setTimeout(220_000);

  const scratch = process.env.SECPAL_TEST_FIXTURE!;
  const host = new URL(origin).hostname;
  const certificate = (name: string) => ({
    cert: readFileSync(join(scratch, `${name}.crt`)),
    key: readFileSync(join(scratch, `${name}.key`)),
  });
  const sha256 = (data: Buffer | string) => createHash("sha256").update(data);
  const endpointCert = certificate("endpoint");
  const parsed = new X509Certificate(endpointCert.cert);
  const certHash = sha256(parsed.raw).digest("hex");
  const endpointKeyHash = sha256(
    parsed.publicKey.export({ type: "spki", format: "der" }),
  ).digest("hex");
  const account = randomUUID();
  const administrator = randomUUID();
  const participant = "Android OAuth fixture";

  sql(`UPDATE secpal.installation SET identity_setup_required = false;
    INSERT INTO secpal.installation_identity_continuity
      SELECT id, '${origin}', (SELECT oid FROM pg_database WHERE datname = current_database()) FROM secpal.installation;
    INSERT INTO secpal.identity_account (id, kind, activated_at)
      VALUES ('${account}', 'user', now()), ('${administrator}', 'administrator', now());
    INSERT INTO secpal.installation_identity_authority (installation_id, account_id)
      SELECT id, '${administrator}' FROM secpal.installation;
    INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
      SELECT '${account}', id, '${participant}', 'active' FROM secpal.installation;`);
  const serials = Array.from(
    { length: 3 },
    () => `'${randomBytes(16).toString("hex")}'`,
  ).join(", ");
  const endpoint =
    sql(`SELECT secpal.register_work_endpoint(id, origin, decode('${endpointKeyHash}', 'hex'),
      decode('${certHash}', 'hex'), decode(repeat('11', 32), 'hex'), 2026120803,
      decode('21f1b58b82167db4494530f9403191e74c6ed214454f44e6a00f7d0405274cff', 'hex'),
      170000, 202611, 20261105, 20261105, ARRAY[${serials}],
      now() + interval '1 hour', 'io.secpal', 'TRUSTED_ENVIRONMENT', 'TRUSTED_ENVIRONMENT', 'GENERATED', 'VERIFIED', true)
    FROM secpal.live_installation_identity;`);
  expect(endpoint).toMatch(/^[a-f0-9-]{36}$/);

  // The fixture uses a real TLS handshake and an isolated Unix listener. Only
  // the peer certificate from that handshake is forwarded over the socket.
  const proxy = createServer(
    {
      ...certificate("identity"),
      requestCert: true,
      rejectUnauthorized: false,
    },
    (incoming, outgoing) => {
      const headers = { ...incoming.headers };
      delete headers["secpal-work-client-cert"];
      const peer = (incoming.socket as TLSSocket).getPeerCertificate().raw;
      if (peer) headers["secpal-work-client-cert"] = peer.toString("base64");
      const upstream = httpRequest(
        { socketPath, path: incoming.url, method: incoming.method, headers },
        (response) => {
          outgoing.writeHead(response.statusCode!, response.headers);
          response.pipe(outgoing);
        },
      );
      upstream.on("error", () => outgoing.writeHead(502).end());
      incoming.pipe(upstream);
    },
  );
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const address = proxy.address();
  if (!address || typeof address === "string")
    throw new Error("Missing test proxy address");
  const { port } = address;

  const browser = await chromium.launch({
    args: [
      `--host-resolver-rules=MAP ${host} 127.0.0.1:${port}`,
      "--no-proxy-server",
    ],
  });
  try {
    const guardContext = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await guardContext.newPage();
    const signInButton = page.getByRole("button", {
      name: "Sign in with a passkey",
      exact: true,
    });
    const continuation = page.getByRole("link", {
      name: "Continue to SecPal WORK",
    });
    const browserAccount = async () => {
      const accountTab = await guardContext.newPage();
      try {
        const response = await accountTab.goto(
          `${origin}/api/identity/account`,
        );
        return response?.ok()
          ? ((await response.json()).accountId as string)
          : null;
      } finally {
        await accountTab.close();
      }
    };
    await page.goto(origin);
    const participantKey = await addVirtualKey(page);
    await fixtureTenantKey(page, account, participant, "passkey");
    await signInButton.click();
    await expect.poll(browserAccount).toBe(account);
    const callback = `${origin}/work/android/callback`;
    const newRequest = () => {
      const verifier = randomBytes(32).toString("base64url");
      const state = randomBytes(16).toString("base64url");
      const hint = `oauth-log-probe-${randomUUID()}`;
      const challenge = sha256(verifier).digest("base64url");
      const query = new URLSearchParams({
        client_id: "secpal-android",
        redirect_uri: callback,
        response_type: "code",
        scope: "work.android",
        state,
        endpoint,
        code_challenge_method: "S256",
        code_challenge: challenge,
        login_hint: hint,
      });
      return {
        verifier,
        state,
        hint,
        challenge,
        url: `${origin}/work/oauth/authorize?${query}`,
      };
    };
    const authorizeResponse = () =>
      page.waitForResponse(
        (response) =>
          response.request().isNavigationRequest() &&
          new URL(response.url()).pathname === "/work/oauth/authorize",
      );
    const first = newRequest();
    const signInRedirect = authorizeResponse();
    await page.goto(first.url);
    const signInResponse = await signInRedirect;
    expect(signInResponse.status()).toBe(302);
    const signIn = new URL(
      (await signInResponse.headerValue("location"))!,
      origin,
    );
    expect(signIn.pathname).toBe("/work/sign-in");
    const forwarded = new URLSearchParams(signIn.searchParams.get("request")!);
    expect(
      forwarded.get("state") === first.state &&
        forwarded.get("login_hint") === first.hint &&
        forwarded.get("code_challenge") === first.challenge,
    ).toBe(true);
    await signInButton.click();
    await expect(continuation).toBeVisible();
    expect(new URL(page.url()).pathname).toBe("/work/sign-in");
    expect(sql("SELECT count(*) FROM secpal.work_session")).toBe("0");
    const otherTransaction = await page.context().newPage();
    await otherTransaction.goto(newRequest().url);
    expect(new URL(otherTransaction.url()).pathname).toBe("/work/sign-in");
    const callbackRedirect = authorizeResponse();
    await continuation.click();

    const responseCode = async (
      redirect: Awaited<ReturnType<typeof authorizeResponse>>,
      state: string,
    ) => {
      expect(redirect.status()).toBe(302);
      const location = new URL(
        (await redirect.headerValue("location"))!,
        origin,
      );
      expect(`${location.origin}${location.pathname}`).toBe(callback);
      const landed = new URL(page.url());
      expect(`${landed.origin}${landed.pathname}`).toBe(callback);
      const code = landed.searchParams.get("code");
      expect(
        Boolean(code) &&
          location.searchParams.get("code") === code &&
          location.searchParams.get("state") === state &&
          landed.searchParams.get("state") === state,
      ).toBe(true);
      return code!;
    };
    const code = await responseCode(await callbackRedirect, first.state);
    await otherTransaction.goto(first.url);
    expect(new URL(otherTransaction.url()).pathname).toBe("/work/sign-in");
    await otherTransaction.close();
    expect(await browserAccount()).toBe(account);
    const openApp = page.getByRole("link", { name: "Return to SecPal WORK" });
    const intent = await openApp.getAttribute("href");
    const expected = new URL(page.url());
    const encoded = intent?.replace(/^intent:/, "https:").split("#Intent;")[0];
    const actual = new URL(encoded!);
    expect(actual.origin).toBe(expected.origin);
    expect(actual.pathname).toBe(expected.pathname);
    expect(
      actual.searchParams.get("code") === code &&
        actual.searchParams.get("state") === first.state,
    ).toBe(true);
    expect(
      intent?.endsWith(
        "#Intent;scheme=https;package=io.secpal;action=android.intent.action.VIEW;end",
      ),
    ).toBe(true);

    // Desktop Chromium exercises the trusted gesture. Android dispatch is
    // tested separately and still needs the two physical browsers.
    await openApp.evaluate((element) => {
      element.addEventListener(
        "click",
        (event) => {
          event.preventDefault();
          element.setAttribute("data-test-gesture", String(event.isTrusted));
        },
        { once: true },
      );
    });
    await openApp.click();
    await expect(openApp).toHaveAttribute("data-test-gesture", "true");

    const waiting = newRequest();
    await page.goto(waiting.url);
    expect(new URL(page.url()).pathname).toBe("/work/sign-in");
    await signInButton.click();
    await expect(continuation).toBeVisible();
    const expiringRedirect = authorizeResponse();
    await continuation.click();
    const expiredCode = await responseCode(
      await expiringRedirect,
      waiting.state,
    );
    const expires = performance.now() + 121_000;

    const send = (
      path: string,
      key?: ReturnType<typeof certificate>,
      form?: URLSearchParams | Record<string, unknown>,
      token?: string,
      method = form ? "POST" : "GET",
    ) =>
      new Promise<{ status: number; accessToken?: string; body: string }>(
        (resolve, reject) => {
          const headers: Record<string, string> = { Host: host };
          if (form)
            headers["Content-Type"] =
              form instanceof URLSearchParams
                ? "application/x-www-form-urlencoded"
                : "application/json";
          if (token) headers.Authorization = `Bearer ${token}`;
          const request = httpsRequest(
            {
              host: "127.0.0.1",
              servername: host,
              port,
              path,
              method,
              headers,
              rejectUnauthorized: false,
              ...key,
              agent: false,
            },
            (response) => {
              const status = response.statusCode!;
              let body = "";
              response.setEncoding("utf8").on("data", (chunk: string) => {
                body += chunk;
              });
              response.on("end", () =>
                resolve({
                  status,
                  body,
                  accessToken:
                    status === 200 && form instanceof URLSearchParams
                      ? JSON.parse(body).access_token
                      : undefined,
                }),
              );
            },
          );
          request.on("error", reject);
          request.end(
            form instanceof URLSearchParams
              ? form.toString()
              : form
                ? JSON.stringify(form)
                : undefined,
          );
        },
      );
    const form = (value: string, verifier: string, redirect = callback) =>
      new URLSearchParams({
        grant_type: "authorization_code",
        client_id: "secpal-android",
        redirect_uri: redirect,
        code: value,
        code_verifier: verifier,
      });
    const exchange = (
      key?: ReturnType<typeof certificate>,
      body = form(code, first.verifier),
    ) => send("/work/oauth/token", key, body);

    expect((await exchange()).status).toBe(400);
    expect((await exchange(certificate("wrong-endpoint"))).status).toBe(400);
    expect(
      (await exchange(endpointCert, form(code, waiting.verifier))).status,
    ).toBe(400);
    expect(
      (
        await exchange(
          endpointCert,
          form(code, first.verifier, "https://invalid.example/callback"),
        )
      ).status,
    ).toBe(400);
    const redeemed = await exchange(endpointCert);
    expect(redeemed.status).toBe(200);
    expect(Boolean(redeemed.accessToken)).toBe(true);
    expect((await exchange(endpointCert)).status).toBe(400);
    const nativeStatus = (key?: ReturnType<typeof certificate>) =>
      send("/api/work/android/status", key, undefined, redeemed.accessToken);
    expect((await nativeStatus(endpointCert)).status).toBe(200);
    expect((await nativeStatus()).status).toBe(401);
    expect((await nativeStatus(certificate("wrong-endpoint"))).status).toBe(
      401,
    );
    expect(sql("SELECT count(*) FROM secpal.work_session")).toBe("1");

    const tenant = randomUUID();
    const member = randomUUID();
    const operator = randomUUID();
    const operatorMember = randomUUID();
    const alternate = randomUUID();
    const alternateMember = randomUUID();
    const otherTenant = randomUUID();
    const otherMember = randomUUID();
    const customer = randomUUID();
    const site = randomUUID();
    const otherSite = randomUUID();
    const role = randomUUID();
    sql(`INSERT INTO secpal.identity_account (id, kind, activated_at)
      VALUES ('${operator}', 'user', now()), ('${alternate}', 'user', now());
      INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
      SELECT u.id, i.id, u.label, 'active' FROM secpal.installation i CROSS JOIN
        (VALUES ('${operator}'::uuid, 'Guard operator'), ('${alternate}'::uuid, 'Alternate recipient')) u(id, label);
      INSERT INTO secpal.tenant (id, installation_id, legal_name, legal_form, street, postal_code, city, country)
      SELECT t.id, i.id, t.label, 'GmbH', 'Test 1', '12345', 'Berlin', 'DE' FROM secpal.installation i CROSS JOIN
        (VALUES ('${tenant}'::uuid, 'Synthetic Android'), ('${otherTenant}'::uuid, 'Other tenant')) t(id, label);
      INSERT INTO secpal.tenant_continuity VALUES ('${tenant}'), ('${otherTenant}');
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.tenant_membership (installation_id, tenant_id, id, account_id, tenant_epoch)
      SELECT t.installation_id, t.id, m.id, m.account, t.authority_epoch FROM secpal.tenant t JOIN
        (VALUES ('${tenant}'::uuid, '${member}'::uuid, '${account}'::uuid),
          ('${tenant}', '${operatorMember}', '${operator}'), ('${tenant}', '${alternateMember}', '${alternate}'),
          ('${otherTenant}', '${otherMember}', '${alternate}')) m(tenant, id, account) ON m.tenant = t.id;
      INSERT INTO secpal.customer (tenant_id, id, reference, legal_name, street, postal_code, city, country)
      VALUES ('${tenant}', '${customer}', 'C', 'Synthetic client', 'Test 1', '12345', 'Berlin', 'DE');
      INSERT INTO secpal.customer_site (tenant_id, id, customer_id, reference, name, street, postal_code, city, country)
      VALUES ('${tenant}', '${site}', '${customer}', 'S', 'Synthetic gate', 'Test 1', '12345', 'Berlin', 'DE'),
        ('${tenant}', '${otherSite}', '${customer}', 'O', 'Other gate', 'Test 1', '12345', 'Berlin', 'DE');
      INSERT INTO secpal.tenant_role (tenant_id, id, name, permissions)
      VALUES ('${tenant}', '${role}', 'Synthetic guard delegation', 549755813887);
      INSERT INTO secpal.tenant_assignment
        (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
      SELECT t.id, '${operatorMember}', '${role}', t.id, u.authority_epoch, t.authority_epoch, now()
      FROM secpal.tenant t CROSS JOIN secpal.user_identity u WHERE t.id = '${tenant}' AND u.account_id = '${operator}';
      INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
      SELECT installation_id, id, '${member}', '${endpoint}', 'approved', '${administrator}' FROM secpal.tenant WHERE id = '${tenant}';`);

    const adminPage = await browser.newPage({ ignoreHTTPSErrors: true });
    const browserWork = `/api/work/tenants/${operatorMember}`;
    const browserGuard = `${browserWork}/sites/${site}/guard-log`;
    const personal = "/api/identity/tenants";
    // Chromium uses the real qualification origin through the local TLS proxy.
    // APIRequestContext would resolve the actual remote hostname instead.
    const browserRequest = (
      path: string,
      options?: { data?: unknown; csrf?: boolean },
    ) =>
      adminPage.evaluate(
        async ({ path, options }) => {
          const headers = new Headers();
          if (options && options.csrf !== false) {
            const response = await fetch("/api/identity/csrf");
            headers.set("X-CSRF-Token", (await response.json()).token);
          }
          if (options?.data !== undefined)
            headers.set("Content-Type", "application/json");
          const response = await fetch(path, {
            method: options ? "POST" : "GET",
            headers,
            body: JSON.stringify(options?.data),
          });
          return { status: response.status, body: await response.text() };
        },
        { path, options },
      );
    const provision = async (path: string, data?: unknown, status = 204) => {
      const response = await browserRequest(path, { data });
      expect(response.status, `${path}: ${response.body}`).toBe(status);
      return response.body;
    };
    await adminPage.goto(origin);
    expect((await browserRequest(`${browserWork}/effective`)).status).toBe(401);
    await addVirtualKey(adminPage);
    await fixtureTenantKey(adminPage, operator, "Guard operator", "passkey");
    await adminPage
      .getByRole("button", { name: "Sign in with a passkey" })
      .click();
    await expect
      .poll(async () => (await browserRequest("/api/identity/account")).status)
      .toBe(200);
    await provision(`${personal}/select`, { membershipId: operatorMember });
    const effective = await browserRequest(`${browserWork}/effective`);
    expect(effective.status, effective.body).toBe(200);
    expect(
      (await browserRequest(`/api/work/tenants/${otherMember}/effective`))
        .status,
    ).toBe(403);

    const retention = { categoryId: null, days: 30 };
    const routes = { primary: member, alternate: alternateMember };
    expect(
      JSON.parse(await provision(`${browserGuard}/retention`, retention, 403)),
    ).toEqual({ reason: "hardware" });
    expect(
      JSON.parse(await provision(`${browserGuard}/routes`, routes, 403)),
    ).toEqual({ reason: "hardware" });

    // Seed only synthetic authenticator eligibility. The proof itself is a
    // fresh, signed WebAuthn assertion accepted by the qualification server.
    const model = randomUUID();
    sql(`SELECT secpal.accept_fido_metadata(1, 'fixture', decode(repeat('00', 32), 'hex'),
      current_date + 1, ARRAY['${model}'::uuid], '[]', 'accepted')`);
    const firstKey = await fixtureTenantKey(
      adminPage,
      operator,
      "Operator hardware A",
      "hardware",
    );
    const secondKey = await fixtureTenantKey(
      adminPage,
      operator,
      "Operator hardware B",
      "hardware",
    );
    sql(`INSERT INTO secpal.tenant_hardware_set (account_id, id, first_key, second_key)
      SELECT '${operator}', gen_random_uuid(), a.id, b.id FROM secpal.identity_credential a, secpal.identity_credential b
      WHERE a.reference = '${firstKey}' AND b.reference = '${secondKey}'`);
    const proofOptions = `${personal}/hardware/proof/options`;
    const proofVerify = `${personal}/hardware/proof/verify`;
    const invalidProof = await fixtureAssertion(
      adminPage,
      JSON.parse(await provision(proofOptions, undefined, 200)),
    );
    await provision(
      proofVerify,
      {
        ...invalidProof,
        response: { ...invalidProof.response, signature: "AA" },
      },
      403,
    );
    await provision(`${browserGuard}/retention`, retention, 403);
    const assertion = await fixtureAssertion(
      adminPage,
      JSON.parse(await provision(proofOptions, undefined, 200)),
    );
    await provision(proofVerify, assertion);
    const offlineApproval = {
      endpointId: endpoint,
      fingerprint: endpointKeyHash,
      actorMembershipId: operatorMember,
      siteId: site,
      seconds: 86400,
    };
    const offlineAuthority = `${personal}/work-endpoints/offline`;
    const offlineOptions = JSON.parse(
      await provision(`${offlineAuthority}/options`, offlineApproval, 200),
    );
    expect(sql("SELECT count(*) FROM secpal.work_offline_site_approval")).toBe(
      "0",
    );
    const offlineProof = {
      request: offlineApproval,
      assertion: await fixtureAssertion(adminPage, offlineOptions),
    };
    await provision(`${offlineAuthority}/verify`, offlineProof);
    expect(
      sql(`SELECT tenant_id, site_id, endpoint_id, decided_by, method, seconds
        FROM secpal.work_offline_site_approval WHERE endpoint_id = '${endpoint}'`),
    ).toBe(`${tenant}|${site}|${endpoint}|${operatorMember}|fido2-uv|86400`);
    await provision(`${offlineAuthority}/verify`, offlineProof, 403);
    expect(
      (
        await browserRequest(`${browserGuard}/retention`, {
          data: retention,
          csrf: false,
        })
      ).status,
    ).toBe(403);

    const readSites = 2 ** 18;
    const readGuard = 2 ** 24;
    const worker =
      readSites +
      readGuard +
      2 ** 25 +
      2 ** 31 +
      2 ** 33 +
      2 ** 35 +
      2 ** 37 +
      2 ** 38;
    const recipient = readSites + readGuard + 2 ** 32;
    const exporter = 2 ** 36;
    for (const [name, permissions] of [
      ["Guard worker", worker],
      ["Guard recipient", recipient],
      ["Guard exporter", exporter],
    ] as const) {
      await provision(`${browserWork}/roles`, { name, permissions });
    }
    const roles = JSON.parse(
      (await browserRequest(`${browserWork}/roles`)).body,
    ) as ApiModels.TenantRole[];
    const roleId = (name: string) =>
      roles.find((item) => item.name === name)!.id;
    for (const [membershipId, name] of [
      [member, "Guard worker"],
      [member, "Guard recipient"],
      [member, "Guard exporter"],
      [alternateMember, "Guard recipient"],
    ] as const) {
      await provision(`${browserWork}/assignments`, {
        membershipId,
        roleId: roleId(name),
        siteId: site,
      });
    }
    const directory = JSON.parse(
      (await browserRequest(`${browserWork}/assignments`)).body,
    ) as ApiModels.TenantAssignmentDirectory;
    const revoke = (name: string) => {
      const grant = directory.assignments.find(
        (item) => item.membershipId === member && item.roleId === roleId(name),
      )!;
      return provision(`${browserWork}/assignments/${grant.id}/revoke`);
    };
    const scope = `/api/work/android/tenants/${member}`;
    const guard = `${scope}/sites/${site}/guard-log`;
    const work = (
      path: string,
      value?: Record<string, unknown>,
      method?: string,
    ) => send(path, endpointCert, value, redeemed.accessToken, method);
    expect(
      (await send(`${guard}/setup`, undefined, undefined, redeemed.accessToken))
        .status,
    ).toBe(401);
    expect(
      (
        await send(
          `${guard}/setup`,
          certificate("wrong-endpoint"),
          undefined,
          redeemed.accessToken,
        )
      ).status,
    ).toBe(401);
    expect((await work(`${scope}/select`, undefined, "POST")).status).toBe(204);
    expect(
      (
        await work(
          `/api/work/android/tenants/${otherMember}/select`,
          undefined,
          "POST",
        )
      ).status,
    ).toBe(403);
    expect(
      (await work(`${scope}/sites/${otherSite}/guard-log/setup`)).status,
    ).toBe(404);
    expect((await work(`${guard}/books`, { name: null })).status).toBe(204);
    expect((await work(`${guard}/retention`, retention)).status).toBe(403);
    expect((await work(`${guard}/routes`, routes)).status).toBe(403);
    const setup = JSON.parse(
      (await work(`${guard}/setup`)).body,
    ) as ApiModels.GuardSetup;
    const category = setup.templates.find(
      (item) => item.form.label.en === "Information",
    )!;
    const event = {
      requestId: requestId(),
      bookId: setup.books[0]?.id,
      categoryId: category.categoryId,
      templateVersion: category.version,
      occurredAt: "2026-12-01T04:05:06.123456Z",
      content: { title: "Android synthetic operation", answers: {} },
      confidential: false,
    };
    const missingPolicy = await work(`${guard}/entries`, event);
    expect(missingPolicy.status).toBe(409);
    expect(JSON.parse(missingPolicy.body)).toEqual({
      reason: "guard_retention",
    });
    expect(
      sql(
        `SELECT count(*) FROM secpal.guard_evidence WHERE tenant_id = '${tenant}'`,
      ),
    ).toBe("0");
    await adminPage.goto(`${origin}/work/${operatorMember}`);
    await adminPage.getByRole("tab", { name: "Guard logbook" }).click();
    await adminPage.getByLabel("Site", { exact: true }).selectOption(site);
    await adminPage.getByRole("tab", { name: "Record an event" }).click();
    await adminPage
      .getByLabel("Event category")
      .selectOption(category.categoryId);
    await adminPage.getByRole("button", { name: "Use current time" }).click();
    const draft = adminPage.getByLabel("Short description");
    await draft.fill("Browser draft without retention");
    await adminPage
      .getByRole("radio", {
        name: "Colleagues authorized for the site logbook",
      })
      .check();
    await adminPage.getByRole("button", { name: "Save", exact: true }).click();
    await expect(
      adminPage.getByRole("alert").filter({
        hasText: "No effective retention policy is configured for this entry.",
      }),
    ).toBeVisible();
    await expect(draft).toHaveValue("Browser draft without retention");
    await expect(
      adminPage.getByText("The server confirmed the save."),
    ).toHaveCount(0);

    await provision(`${browserWork}/guard-log/retention`, retention);
    await provision(`${browserGuard}/routes`, routes);
    expect(
      JSON.parse((await browserRequest(`${browserGuard}/routes`)).body).routes,
    ).toEqual([
      expect.objectContaining({ route: "primary", membershipId: member }),
      expect.objectContaining({
        route: "alternate",
        membershipId: alternateMember,
      }),
    ]);
    expect(JSON.parse((await work(`${guard}/routes`)).body).routes).toEqual([
      expect.objectContaining({
        route: "alternate",
        membershipId: alternateMember,
      }),
    ]);

    const originals = await browser.newPage();
    await originals.setContent("<p>Synthetic Android guard attachment</p>");
    const pdf = (await originals.pdf()).toString("base64");
    const photo = await originals.evaluate(() => {
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 24;
      const context = canvas.getContext("2d", { colorSpace: "srgb" })!;
      context.fillStyle = "#55aadd";
      context.fillRect(0, 0, canvas.width, canvas.height);
      return canvas.toDataURL("image/jpeg").split(",")[1]!;
    });
    await originals.close();
    const accepted = await work(`${guard}/entries-with-attachments`, {
      record: event,
      attachments: [
        { source: "captured", capturedAt: event.occurredAt, bytes: photo },
        { source: "imported", bytes: pdf },
      ],
    });
    expect(accepted.status, accepted.body).toBe(201);
    const changedProfile = Buffer.from(photo, "base64");
    const profile = changedProfile.indexOf("ICC_PROFILE\0");
    expect(profile).toBeGreaterThan(0);
    changedProfile[profile + 14] = changedProfile[profile + 14]! ^ 1;
    const rejected = await work(`${guard}/entries-with-attachments`, {
      record: { ...event, requestId: requestId() },
      attachments: [
        {
          source: "captured",
          capturedAt: event.occurredAt,
          bytes: changedProfile.toString("base64"),
        },
      ],
    });
    expect(rejected.status, rejected.body).toBe(422);
    expect(JSON.parse(rejected.body)).toEqual({
      reason: "guard_attachment_invalid",
    });
    const entryId = JSON.parse(accepted.body).entryId;
    expect(
      sql(
        `SELECT (document->>10) || '|' || (document->>11) FROM secpal.guard_evidence WHERE entry_id = '${entryId}'`,
      ),
    ).toBe(`${endpoint}|android-work`);
    const version = JSON.parse(accepted.body).version as string;
    const history = await work(`${guard}/history`, { entryId });
    expect(history.status).toBe(200);
    const [imageOriginal, pdfOriginal] = (
      JSON.parse(history.body) as ApiModels.GuardHistoryPage
    ).changes[0]!.attachments!;
    expect(imageOriginal?.source).toBe("captured");
    expect(pdfOriginal?.source).toBe("imported");
    for (const [original, bytes] of [
      [imageOriginal!, photo],
      [pdfOriginal!, pdf],
    ] as const) {
      const download = await work(`${guard}/attachment`, {
        entryId,
        version,
        attachmentId: original.id,
      });
      expect(download.status).toBe(200);
      expect(JSON.parse(download.body)).toEqual({ type: original.type, bytes });
    }

    const held = await work(`${guard}/change`, {
      entryId,
      change: {
        requestId: requestId(),
        expectedVersion: version,
        kind: "held",
        reason: "Synthetic evidence preservation",
      },
    });
    expect(held.status).toBe(200);
    expect(
      (
        await work(`${guard}/change`, {
          entryId,
          change: {
            requestId: requestId(),
            expectedVersion: JSON.parse(held.body).version,
            kind: "released",
            reason: "Synthetic release",
          },
        })
      ).status,
    ).toBe(403);
    await provision(
      `${browserGuard}/change`,
      {
        entryId,
        change: {
          requestId: requestId(),
          expectedVersion: JSON.parse(held.body).version,
          kind: "released",
          reason: "Hardware-authorized release",
        },
      },
      200,
    );
    expect(
      (await work(`${guard}/proof-access`, { entryId, version })).status,
    ).toBe(204);
    expect((await work(`${guard}/proof`, { entryId, version })).status).toBe(
      200,
    );
    const confidential = JSON.parse(
      await provision(
        `${browserGuard}/entries`,
        {
          ...event,
          requestId: requestId(),
          confidential: true,
          route: "primary",
          expectedRecipient: member,
        },
        201,
      ),
    );
    const proofTarget = {
      entryId: confidential.entryId,
      version: confidential.version,
    };
    expect((await work(`${guard}/proof-access`, proofTarget)).status).toBe(204);
    await revoke("Guard recipient");
    expect((await work(`${guard}/proof-access`, proofTarget)).status).toBe(404);
    expect(
      (await work(`${guard}/proof-access`, { entryId, version })).status,
    ).toBe(204);
    await revoke("Guard exporter");
    expect(
      (await work(`${guard}/proof-access`, { entryId, version })).status,
    ).toBe(404);
    expect((await work(`${guard}/history`, { entryId })).status).toBe(200);
    await revoke("Guard worker");
    expect((await work(`${guard}/history`, { entryId })).status).toBe(404);
    sql(
      `UPDATE secpal.work_endpoint_approval SET state = 'revoked' WHERE membership_id = '${member}'`,
    );
    expect((await work(`${guard}/history`, { entryId })).status).toBe(403);
    expect((await work(`${guard}/proof`, { entryId, version })).status).toBe(
      403,
    );
    expect(
      (await work(`${guard}/proof-access`, { entryId, version })).status,
    ).toBe(403);
    expect((await work(`${guard}/entries`, event)).status).toBe(403);

    expect(
      (
        await send(
          "/api/work/android/logout",
          endpointCert,
          {},
          redeemed.accessToken,
        )
      ).status,
    ).toBe(204);
    expect((await nativeStatus(endpointCert)).status).toBe(401);
    expect(await browserAccount()).toBe(account);

    await participantKey.connection.send(
      "WebAuthn.removeVirtualAuthenticator",
      {
        authenticatorId: participantKey.authenticatorId,
      },
    );
    await addVirtualKey(page);
    await fixtureTenantKey(page, operator, "Incoming guard", "passkey");
    sql(`INSERT INTO secpal.work_endpoint_approval (installation_id, tenant_id, membership_id, endpoint_id, state, actor_id)
      SELECT installation_id, id, '${operatorMember}', '${endpoint}', 'approved', '${administrator}'
      FROM secpal.tenant WHERE id = '${tenant}';`);

    const handover = newRequest();
    await page.goto(handover.url);
    expect(new URL(page.url()).pathname).toBe("/work/sign-in");
    await signInButton.click();
    await expect(continuation).toBeVisible();
    const handoverRedirect = authorizeResponse();
    await continuation.click();
    const handoverCode = await responseCode(
      await handoverRedirect,
      handover.state,
    );
    const incoming = await exchange(
      endpointCert,
      form(handoverCode, handover.verifier),
    );
    expect(incoming.status).toBe(200);
    const incomingStatus = await send(
      "/api/work/android/status",
      endpointCert,
      undefined,
      incoming.accessToken,
    );
    expect(incomingStatus.status).toBe(200);
    expect(JSON.parse(incomingStatus.body).tenants).toEqual([
      expect.objectContaining({
        membershipId: operatorMember,
        approval: "approved",
      }),
    ]);
    expect(
      sql(`SELECT count(*) FROM secpal.work_session w
      JOIN secpal.live_user_session s ON s.hash = w.session_hash
      WHERE s.account_id = '${operator}' AND w.endpoint_id = '${endpoint}'
        AND NOT EXISTS (SELECT 1 FROM secpal.tenant_selection t WHERE t.session_hash = w.session_hash)`),
    ).toBe("1");
    expect(
      (
        await send(
          "/api/work/android/status",
          certificate("wrong-endpoint"),
          undefined,
          incoming.accessToken,
        )
      ).status,
    ).toBe(401);
    expect(await browserAccount()).toBe(account);

    await new Promise<void>((resolve) =>
      setTimeout(resolve, Math.max(0, expires - performance.now())),
    );
    expect(
      (await exchange(endpointCert, form(expiredCode, waiting.verifier)))
        .status,
    ).toBe(400);
    expect(sql("SELECT count(*) FROM secpal.work_oauth_code_use")).toBe("2");
    // Wait for the console logger to drain the earlier token request entries.
    const applicationLog = () =>
      readFileSync(join(scratch, "server.log"), "utf8");
    expect((await send("/health/ready")).status).toBe(204);
    await expect
      .poll(() =>
        applicationLog().includes(
          "Executed endpoint 'HTTP: GET /health/ready'",
        ),
      )
      .toBe(true);
    const log = applicationLog();
    expect(
      [
        first.state,
        first.hint,
        first.challenge,
        waiting.state,
        waiting.hint,
        waiting.challenge,
        handover.state,
        handover.hint,
        handover.challenge,
        code,
        expiredCode,
        handoverCode,
        first.verifier,
        waiting.verifier,
        handover.verifier,
        redeemed.accessToken!,
        incoming.accessToken!,
      ].some((value) => log.includes(value)),
      "OAuth redirect parameters, codes, PKCE verifiers and tokens must stay out of application logs",
    ).toBe(false);
  } finally {
    await browser.close();
    proxy.close();
  }
});

function directoryForDuty(tenant: string) {
  const directory = mkdtempSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "duty-reference-"),
  );
  const file = join(directory, "snapshot.json");
  const snapshot = () =>
    JSON.parse(sql(`SELECT secpal.guard_custody_snapshot('${tenant}')`));
  const check = (data: unknown, operation: string) => {
    writeFileSync(file, JSON.stringify(data));
    return run(resolve("../scripts/verify-guard-evidence"), [
      operation,
      file,
      directory,
      ...(operation === "initialize" ? [tenant] : []),
    ]);
  };
  const created = check(snapshot(), "initialize");
  expect(created.status, created.stderr).toBe(0);
  return { directory, snapshot, check };
}

function dutyLeaf(id: string) {
  return sql(
    `SELECT encode(secpal.duty_leaf(nonce,document),'hex') FROM secpal.duty_event WHERE id='${id}'`,
  );
}

test("personal duty declarations are independent and repeatable in WORK", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(75000);
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
    true,
  );
  a.page.setDefaultTimeout(9000);
  b.page.setDefaultTimeout(9000);
  const workA = await selectOperationsTenant(a.page, "Elbe Security GmbH");
  const workB = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberA = workA.split("/").at(-1)!;
  const memberB = workB.split("/").at(-1)!;
  const sites = (await readOperations(a.page, workA + "/sites"))
    .sites as ApiModels.SiteSummary[];
  const site = sites.find((s) => s.name === "Same-day access review")!.id;
  const other = sites.find((s) => s.id !== site)!.id;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberA}'`,
  );
  const root = (work: string, id = site) => `${work}/sites/${id}/guard-log`;
  const context = { book: null };
  await tenantPost(a.page.request, root(workA) + "/duty-view", context, 404);
  const role = randomUUID();
  const planner = randomUUID();
  sql(`SET ROLE secpal_migration;
    INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
    INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions)
      VALUES ('${tenant}','${planner}','Synthetic duty planner ${planner}',(8::bigint << 53));
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from)
    SELECT t.id,m.id,'${planner}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberA}';
    INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions)
      VALUES ('${tenant}','${role}','Synthetic duty workers ${role}',(119::bigint << 53) + 16777216 + 262144);
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
    SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id IN ('${memberA}','${memberB}')`);
  try {
    await tenantPost(
      a.page.request,
      root(workA, other) + "/duty-view",
      context,
      404,
    );
    const declare = async (page: Page, work: string, de: boolean) => {
      await page.goto("/work/" + work.split("/").at(-1));
      await page
        .getByRole("tab", {
          name: de ? "Dienst übernehmen" : "Take over duty",
          exact: true,
        })
        .click();
      await page
        .getByLabel(de ? "Objekt" : "Site", { exact: true })
        .selectOption(site);
      await page
        .getByRole("radio", {
          name: de ? /Ich übernehme/ : /I take operational/,
        })
        .check();
      await page
        .getByRole("button", {
          name: de ? "Erklärung prüfen" : "Review declaration",
        })
        .click();
      const saved = page.waitForResponse(
        (r) => new URL(r.url()).pathname === root(work) + "/duty",
      );
      await page
        .getByRole("button", {
          name: de ? "Verbindlich bestätigen" : "Confirm declaration",
        })
        .click();
      const response = await saved;
      expect(response.status(), await response.text()).toBe(200);
      await expect(
        page.getByText(de ? "Server bestätigt" : "Confirmed by server", {
          exact: true,
        }),
      ).toBeVisible();
      const receipt = page.getByRole("status", {
        name: de ? "Server bestätigt" : "Confirmed by server",
      });
      await expect(receipt).toBeFocused();
      await expect(receipt.locator("time")).toHaveText(
        de ? /\d{2}\.\d{2}\.\d{4}/ : /[A-Za-z]{3} \d+, \d{4}/,
      );
      await expect(receipt.getByText(/^UTC[+-]\d{2}:\d{2}$/)).toBeVisible();
      await expect(
        page.getByText(
          /zusätzliche Bestätigung mit einem Hardware|Only privileged actions/,
        ),
      ).toHaveCount(0);
      if (de)
        await expect(
          page.getByRole("heading", { level: 1, name: "Arbeitsbereich" }),
        ).toBeVisible();
      const doc = (await response.json()) as ApiModels.DutyDocument;
      await receipt.locator("summary").click();
      await expect(
        receipt.getByText(doc.localTime, { exact: true }),
      ).toBeVisible();
      return doc;
    };
    const first = await declare(a.page, workA, false);
    const second = await declare(b.page, workB, true);
    expect(first.membership).toBe(memberA);
    expect(second.membership).toBe(memberB);
    expect(first.id).not.toBe(second.id);
    const replay = await tenantPost(
      a.page.request,
      root(workA) + "/duty",
      first.statement,
      200,
    );
    expect(await replay.json()).toEqual(first);
    await tenantPost(
      a.page.request,
      root(workA) + "/duty",
      { ...first.statement, note: "Changed" },
      409,
    );
    expect(
      sql(
        `SELECT count(*) FROM secpal.duty_event WHERE site_id='${site}' AND kind='accepted'`,
      ),
    ).toBe("2");
    expect(
      sql(
        `SELECT count(*) FROM secpal.equipment_event WHERE site_id='${site}'`,
      ),
    ).toBe("0");
    expect(
      sql("SET ROLE secpal_runtime; SELECT count(*) FROM secpal.duty_event")
        .split("\n")
        .at(-1),
    ).toBe("0");
    const mine = await tenantPost(
      b.page.request,
      root(workB) + "/duty-view",
      context,
      200,
    );
    expect((await mine.json()).history).toEqual([second]);
    const view = async (page: Page, work: string) =>
      (await (
        await tenantPost(page.request, root(work) + "/duty-view", context, 200)
      ).json()) as ApiModels.DutyView;
    const record = async (
      fields: Partial<ApiModels.DutyInput>,
      status = 200,
    ) => {
      const data = {
        ...first.statement,
        requestId: requestId(),
        revision: (await view(a.page, workA)).revision,
        ...fields,
      };
      const response = await tenantPost(
        a.page.request,
        root(workA) + "/duty",
        data,
        status,
      );
      if (status === 200)
        return (await response.json()) as ApiModels.DutyDocument;
    };
    await a.page.getByRole("button", { name: "Create notice" }).click();
    await a.page
      .getByLabel("Shared notice for this duty area")
      .fill("Use gate two");
    await a.page.getByLabel("Minutes valid after confirmation").fill("15");
    await a.page.getByRole("button", { name: "Review notice" }).click();
    await a.page.getByRole("button", { name: "Confirm notice change" }).click();
    await expect(
      a.page.getByRole("button", { name: "Correct notice" }),
    ).toBeVisible();
    const published = (await view(a.page, workA)).history[0];
    const active = (await view(b.page, workB)).brief.notices!;
    expect(active.map((n) => n.text)).toEqual(["Use gate two"]);
    expect(
      Date.parse(active[0]!.until!) - Date.parse(active[0]!.published),
    ).toBe(900000);
    await record({ revision: first.statement.revision }, 409);
    const replacement = await record({
      decision: "notice",
      target: published!.id,
      note: "Use gate three",
      reason: "Gate changed",
    });
    expect(
      (await view(b.page, workB)).brief.notices?.map((n) => n.text),
    ).toEqual(["Use gate three"]);
    await record({
      decision: "withdrawn",
      target: replacement!.id,
      reason: "Gate open",
    });
    expect((await view(b.page, workB)).brief.notices).toEqual([]);
    await record(
      {
        decision: "corrected",
        target: second.id,
        reason: "Wrong author",
        note: "Correction",
      },
      404,
    );
    await record({
      decision: "corrected",
      target: first.id,
      reason: "Updated count",
      note: "Two keys",
    });
    const history = (await view(a.page, workA)).history;
    expect(history[0]?.statement.target).toBe(first.id);
    expect(history.at(-1)).toEqual(first);
    const proofPath = root(workA) + "/duty-proof";
    await tenantPost(a.page.request, proofPath, { id: first.id }, 403);
    await proveOperationsHardware(a.page);
    const proof = await (
      await tenantPost(a.page.request, proofPath, { id: first.id }, 200)
    ).json();
    const reference = dutyLeaf(first.id);
    const file = join(process.env.SECPAL_TEST_FIXTURE!, "duty.json");
    const verify = (value: unknown) => {
      writeFileSync(file, JSON.stringify(value));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        reference,
      ]);
    };
    const valid = verify(proof);
    expect(valid.status, valid.stderr).toBe(0);
    expect(proof.format).toBe("secpal-duty-proof-v4");
    expect(JSON.parse(proof.document)).toEqual(first);
    expect(JSON.stringify(proof)).not.toContain(second.id);
    for (const key of [
      "events",
      "position",
      "predecessor",
      "checkpoint",
      "leaf",
    ])
      expect(proof).not.toHaveProperty(key);
    const route = await record({ decision: "notice", note: "Use west gate" });
    const corrected = run("dotnet", [
      fixture,
      "exercise-duty-notice",
      route!.id,
    ]);
    expect(corrected.status, corrected.stderr).toBe(0);
    const noticeId = corrected.stdout.trim();
    const seen = await view(b.page, workB);
    expect(seen.brief.notices).toMatchObject([
      { id: noticeId, text: "Use east gate" },
    ]);
    expect(JSON.stringify(seen)).not.toContain("Private route correction");
    const noticeProof = await (
      await tenantPost(a.page.request, proofPath, { id: noticeId }, 200)
    ).json();
    const personal = JSON.parse(noticeProof.document);
    expect(personal.statement).toMatchObject({
      decision: "notice",
      target: route!.id,
      reason: "Private route correction",
    });
    expect(Date.parse(seen.brief.notices![0]!.until!)).toBe(
      Date.parse(personal.capture.earliest) + 300000,
    );
    const verifyNotice = (value: unknown) => {
      writeFileSync(file, JSON.stringify(value));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        dutyLeaf(noticeId),
      ]);
    };
    expect(verifyNotice(noticeProof).status).toBe(0);
    expect(
      verifyNotice({
        ...noticeProof,
        document: noticeProof.document.replace(
          "Private route correction",
          "Edited",
        ),
      }).status,
    ).not.toBe(0);
    await record({
      decision: "withdrawn",
      target: noticeId,
      reason: "Route cleared",
    });
    expect((await view(b.page, workB)).brief.notices).toEqual([]);
    expect(verify({ ...proof, position: "1" }).status).not.toBe(0);
    expect(verify({ ...proof, nonce: "00".repeat(32) }).status).not.toBe(0);
    expect(
      verify({
        ...proof,
        document: proof.document.replace("accepted", "refused"),
      }).status,
    ).not.toBe(0);
    expect(verify(proof).status).toBe(0);
    const independent = directoryForDuty(tenant);
    const custodyReference = (id: string) =>
      run(resolve("../scripts/verify-guard-evidence"), [
        "duty-reference",
        independent.directory,
        site,
        id,
      ]);
    expect(custodyReference(first.id).stdout.trim()).toBe(reference);
    expect(custodyReference(second.id).stdout.trim()).not.toBe(reference);
    expect(custodyReference(randomUUID()).status).not.toBe(0);
    const currentSnapshot = independent.snapshot();
    expect(currentSnapshot.duty.length).toBeGreaterThan(2);
    expect(JSON.stringify(currentSnapshot.duty)).not.toMatch(
      /"document"|"nonce"|"note"|"membership"/,
    );
    const rows = currentSnapshot.duty;
    for (const altered of [
      rows.slice(0, -1),
      rows.slice(1),
      rows.toReversed(),
      [{ ...rows[0], leaf: "f".repeat(64) }, ...rows.slice(1)],
    ]) {
      expect(
        independent.check({ ...currentSnapshot, duty: altered }, "advance")
          .status,
      ).not.toBe(0);
    }
    expect(independent.check(currentSnapshot, "snapshot").status).toBe(0);

    // The original site-wide receipt remains reachable after the first book
    // opens and a full page of newer declarations has accumulated.
    const book = randomUUID();
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_book(tenant_id, site_id, id, name, general)
      VALUES ('${tenant}','${site}','${book}','General',true)`);
    const current = (await (
      await tenantPost(
        a.page.request,
        root(workA) + "/duty-view",
        { book },
        200,
      )
    ).json()) as ApiModels.DutyView;
    expect(current.history.at(-1)).toEqual(first);
    const bScope = (await (
      await tenantPost(
        b.page.request,
        root(workB) + "/duty-view",
        { book },
        200,
      )
    ).json()) as ApiModels.DutyView;
    expect(bScope.history).toEqual([second]);
    for (let i = 1; i <= 50; i++) {
      await tenantPost(
        b.page.request,
        root(workB) + "/duty",
        {
          ...second.statement,
          book,
          revision: bScope.revision,
          requestId: requestId(),
          note: "Round " + i,
        },
        200,
      );
    }
    await b.page.goto("/work/" + memberB);
    await b.page
      .getByRole("tab", { name: "Dienst übernehmen", exact: true })
      .click();
    await b.page.getByLabel("Objekt", { exact: true }).selectOption(site);
    await expect(b.page.getByText("Round 50", { exact: true })).toBeVisible();
    await b.page
      .getByRole("button", { name: "Nächste Seite", exact: true })
      .click();
    await expect(b.page.getByText("Round 50", { exact: true })).toHaveCount(0);
    await b.page
      .locator("summary")
      .filter({ hasText: /^Beleg$/ })
      .first()
      .click();
    await expect(b.page.getByText(second.id, { exact: true })).toBeVisible();
    await b.page
      .getByRole("button", { name: "Vorherige Seite", exact: true })
      .click();
    await expect(b.page.getByText("Round 50", { exact: true })).toBeVisible();
    await a.page.goto("/work/" + memberA);
    await a.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await a.page.getByLabel("Site", { exact: true }).selectOption(site);
    const amendOriginal = async (
      target: ApiModels.DutyDocument,
      area: string,
    ) => {
      const wrong = {
        ...first.statement,
        requestId: requestId(),
        book,
        revision: current.revision,
        decision: "corrected",
        target: target.id,
        reason: "Updated details",
        note: "Outer gate",
      };
      await tenantPost(a.page.request, root(workA) + "/duty", wrong, 409);
      await tenantPost(
        a.page.request,
        root(workA) + "/duty",
        { ...wrong, book: target.statement.book },
        409,
      );
      await a.page
        .getByRole("button", { name: "Amend receipt", exact: true })
        .first()
        .click();
      await a.page
        .getByLabel("My observations and discrepancies")
        .fill("Outer gate");
      await a.page.getByLabel("Reason").fill("Updated details");
      await a.page.getByRole("button", { name: "Review declaration" }).click();
      const original = a.page
        .getByRole("heading", { name: "Original declaration", exact: true })
        .locator("..");
      await expect(
        original.getByText(area, { exact: false }).first(),
      ).toBeVisible();
      const saved = a.page.waitForResponse(
        (r) => new URL(r.url()).pathname === root(workA) + "/duty",
      );
      await a.page.getByRole("button", { name: "Confirm declaration" }).click();
      const response = await saved;
      expect(response.status(), await response.text()).toBe(200);
      const change = (await response.json()) as ApiModels.DutyDocument;
      expect(change.statement.book).toEqual(target.statement.book);
      expect(change.statement.revision).toEqual(target.statement.revision);
      expect(change.statement.target).toEqual(target.id);
      expect(change.origin).toEqual({
        localTime: target.localTime,
        decision: target.statement.decision,
      });
      expect(change.brief).toEqual(target.brief);
      expect(
        sql(
          `SELECT coalesce(book_id::text,'site') FROM secpal.duty_event WHERE id='${change.id}'`,
        ),
      ).toBe(target.statement.book ?? "site");
      const receipt = a.page.getByRole("status", {
        name: "Confirmed by server",
      });
      await expect(
        receipt.getByText(area, { exact: false }).first(),
      ).toBeVisible();
      await expect(receipt.locator("time")).toHaveCount(2);
      await expect(receipt.locator("time").last()).toHaveAttribute(
        "datetime",
        target.localTime,
      );
    };
    await amendOriginal(first, "Entire site");
    const archived = randomUUID();
    sql(`SET ROLE secpal_migration; INSERT INTO secpal.guard_book(tenant_id, site_id, id, name, general)
      VALUES ('${tenant}','${site}','${archived}','Side entrance',false)`);
    const scope = await (
      await tenantPost(
        a.page.request,
        root(workA) + "/duty-view",
        { book: archived },
        200,
      )
    ).json();
    const historical = await (
      await tenantPost(
        a.page.request,
        root(workA) + "/duty",
        {
          ...first.statement,
          requestId: requestId(),
          book: archived,
          revision: scope.revision,
        },
        200,
      )
    ).json();
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.guard_book SET archived_at=statement_timestamp() WHERE id='${archived}'`,
    );
    await a.page.goto("/work/" + memberA);
    await a.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await a.page.getByLabel("Site", { exact: true }).selectOption(site);
    await amendOriginal(historical, "Side entrance");

    // Insert a synthetic device-signed capture through the post-verification
    // booking boundary. This fixture has no personal assertion or device grant.
    const original = run("dotnet", [
      fixture,
      "exercise-duty-recovery",
      first.id,
    ]);
    expect(original.status, original.stderr).toBe(0);
    const offlineId = original.stdout.trim();
    const exported = await (
      await tenantPost(a.page.request, proofPath, { id: offlineId }, 200)
    ).json();
    const trusted = dutyLeaf(offlineId);
    const newer = independent.snapshot();
    expect(independent.check(newer, "snapshot").status).not.toBe(0);
    expect(independent.check(newer, "advance").status).toBe(0);
    expect(independent.check(currentSnapshot, "advance").status).not.toBe(0);
    expect(custodyReference(first.id).stdout.trim()).toBe(reference);
    expect(custodyReference(offlineId).stdout.trim()).toBe(trusted);
    expect(
      await (
        await tenantPost(a.page.request, proofPath, { id: first.id }, 200)
      ).json(),
    ).toEqual(proof);
    const checkOriginal = (data: unknown) => {
      writeFileSync(file, JSON.stringify(data));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        trusted,
      ]);
    };
    expect(exported.format).toBe("secpal-duty-proof-v4");
    expect(checkOriginal(exported).status).toBe(0);
    expect(JSON.stringify(exported)).not.toMatch(
      /credentialFingerprint|assertionSignature|personalPublicKey|clientDataJson/,
    );
    expect(checkOriginal({ ...exported, offline: null }).status).not.toBe(0);
    expect(
      checkOriginal({ ...exported, offline: exported.offline + " " }).status,
    ).not.toBe(0);
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-proof",
      { id: offlineId },
      403,
    );
    await proveOperationsHardware(b.page);
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-proof",
      { id: offlineId },
      404,
    );

    // Author one standard, review a local exception and change the rule while
    // the employee is deciding. Only unchanged checks retain their answers.
    const button = (name: string) =>
      a.page.getByRole("button", { name, exact: true });
    const planPath = root(workA) + "/duty-plans";
    const configure = async (company: boolean) => {
      await a.page.getByText("Configure checklist", { exact: true }).click();
      await button(
        company ? "Company default" : "Override for this duty area",
      ).click();
    };
    const apply = async () => {
      const saved = a.page.waitForResponse(
        (r) => new URL(r.url()).pathname === planPath,
      );
      await button("Apply version").click();
      const response = await saved;
      expect(response.status(), await response.text()).toBe(200);
      await expect(button("Apply version")).toHaveCount(0);
    };
    await configure(true);
    for (const [i, name] of ["Gate", "Keys", "Office", "Documents"].entries()) {
      await button("Add check").click();
      await a.page.getByLabel("Check " + (i + 1)).fill(name);
      await a.page.getByLabel("Required check", { exact: true }).nth(i).check();
      if (i < 2)
        await a.page.getByLabel("Allow group confirmation").nth(i).check();
      if (i === 2)
        await a.page.getByLabel("Allow not applicable").nth(i).check();
    }
    await apply();
    await configure(false);
    await a.page.getByLabel("Require photo for discrepancies").first().check();
    await a.page
      .getByLabel("Action for a discrepancy")
      .first()
      .fill("Call the control room");
    await apply();
    const resultFor = (name: string) => a.page.getByLabel("Result for " + name);
    await resultFor("Gate").selectOption("exception");
    const photoSummary = a.page
      .locator("summary")
      .filter({ hasText: /Photo evidence/ });
    await photoSummary.click();
    const [chooser] = await Promise.all([
      a.page.waitForEvent("filechooser"),
      button("Choose files").click(),
    ]);
    const originals = await a.page.evaluate(() =>
      ["red", "blue"].map((color) => {
        const canvas = document.createElement("canvas");
        const ctx = canvas.getContext("2d")!;
        ctx.fillStyle = color;
        ctx.fillRect(0, 0, 100, 100);
        return canvas.toDataURL("image/jpeg").split(",")[1]!;
      }),
    );
    await chooser.setFiles(
      originals.map((bytes, i) => ({
        name: "gate-" + i + ".jpg",
        mimeType: "image/jpeg",
        buffer: Buffer.from(bytes, "base64"),
      })),
    );
    const assignment = a.page.getByLabel("Assign photo");
    await assignment.selectOption("2");
    await button("Remove attachment 1").click();
    await expect(assignment).toHaveValue("1");
    await expect(a.page.getByText("gate-1.jpg", { exact: true })).toBeVisible();
    await button("Discard draft").click();
    await expect(photoSummary).toHaveText("Photo evidence (0)");
    await expect(assignment).toHaveCount(0);
    await expect(resultFor("Gate")).toHaveValue("pending");
    await resultFor("Gate").selectOption("exception");
    await a.page
      .getByLabel("Observation or reason for Gate")
      .fill("Hinge cracked");
    await expect(
      a.page.getByText("Call the control room", { exact: true }),
    ).toBeVisible();
    await expect(a.page.locator("#duty-batch-scope")).toHaveText("Keys");
    await button("Confirm group").click();
    await expect(resultFor("Gate")).toHaveValue("exception");
    await expect(resultFor("Keys")).toHaveValue("ok");
    await resultFor("Office").selectOption("na");
    await a.page.getByRole("radio", { name: /I take operational/ }).check();
    await button("Review declaration").click();
    const config = (await (
      await tenantPost(
        a.page.request,
        root(workA) + "/duty-view",
        { book },
        200,
      )
    ).json()) as ApiModels.DutyView;
    const direct = config.plans!.direct!;
    const change = {
      book,
      company: false,
      standard: config.plans!.standard!.version,
      previous: direct.version,
      inherit: false,
      points: direct.points.map((p) =>
        p.label === "Documents"
          ? { ...p, label: "Visitor book" }
          : p.label === "Gate"
            ? { ...p, action: "Inform reception" }
            : p,
      ),
    };
    await tenantPost(b.page.request, root(workB) + "/duty-plans", change, 404);
    await tenantPost(a.page.request, planPath, change, 200);
    await tenantPost(a.page.request, planPath, change, 409);
    await button("Confirm declaration").click();
    await expect(resultFor("Visitor book")).toHaveValue("pending");
    await expect(
      a.page.getByText("Checklist · Gate · Visitor book", { exact: true }),
    ).toBeVisible();
    await expect(
      a.page.getByText("Hinge cracked", { exact: true }),
    ).toBeVisible();
    await expect(
      a.page.getByText("Inform reception", { exact: true }),
    ).toBeVisible();
    await expect(button("Review declaration")).toBeDisabled();
    await expect(button("Confirm group")).toHaveCount(0);
    await expect(resultFor("Keys")).toHaveValue("ok");
    await button("Continue editing observation for Gate").click();
    await expect(
      a.page.getByLabel("Observation or reason for Gate"),
    ).toHaveValue("Hinge cracked");
    await button("Review declaration").click();
    const overview = a.page.getByRole("region", {
      name: "Declaration overview",
    });
    await expect(overview).toContainText(
      "Checklist · Points 4 · Required points open 1 / 4 · Optional points unchecked 0 · Missing required photos 1 · Discrepancies 1",
    );
    await expect(overview).not.toContainText("Planned");
    await expect(a.page.getByText(/Required photo missing/)).toBeVisible();
    await expect(a.page.getByText("Inspection incomplete")).toBeVisible();
    const submitted = a.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root(workA) + "/duty",
    );
    await button("Confirm declaration").click();
    const recorded = await submitted;
    expect(recorded.status(), await recorded.text()).toBe(200);
    const checked = (await recorded.json()) as ApiModels.DutyDocument;
    expect(checked.statement.checks?.map((c) => c.state)).toEqual([
      "exception",
      "ok",
      "na",
      "pending",
    ]);
    expect(checked.statement.checks?.[1]?.collective).toBe(true);
    expect(checked.statement.checks?.[0]?.observation).toBe("Hinge cracked");
    expect(checked.brief.plan?.points[0]?.action).toBe("Inform reception");
    await configure(false);
    await a.page.getByLabel("Restore the current company default").check();
    await apply();
    await expect(resultFor("Documents")).toHaveValue("pending");
    await configure(true);
    for (let i = 0; i < 4; i++) await button("Remove check").first().click();
    await apply();
    await expect(resultFor("Documents")).toHaveCount(0);
    const after = await (
      await tenantPost(
        a.page.request,
        root(workA) + "/duty-view",
        { book },
        200,
      )
    ).json();
    expect(after.history[0]).toEqual(checked);
    const checklistProof: ApiModels.DutyProof = await (
      await tenantPost(a.page.request, proofPath, { id: checked.id }, 200)
    ).json();
    const archivedPlan = checklistProof;
    expect(JSON.parse(archivedPlan.document!)).toEqual(checked);
    const planCheckpoint = dutyLeaf(checked.id);
    const verifyPlan = (proof: ApiModels.DutyProof) => {
      writeFileSync(file, JSON.stringify(proof));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        planCheckpoint,
      ]);
    };
    expect(verifyPlan(checklistProof).status).toBe(0);
    archivedPlan.document = archivedPlan.document!.replace(
      "Hinge cracked",
      "Repaired",
    );
    expect(verifyPlan(checklistProof).status).not.toBe(0);

    // Independent high-order duty actions never become legacy permissions.
    // Use real tenant delegation and scope projection after hardware proof.
    const actionRole = {
      name: "Synthetic duty follow-up",
      permissions: 2 ** 52,
      dutyPermissions: 32767,
    };
    const rolesPath = workA + "/roles";
    const assignmentsPath = workA + "/assignments";
    const workerSetup = () => readOperations(b.page, root(workB) + "/setup");
    expect((await workerSetup()).dutyPermissions).toBe(119);
    await tenantPost(
      a.page.request,
      rolesPath,
      { ...actionRole, dutyPermissions: 32768 },
      400,
    );
    await tenantPost(
      a.page.request,
      rolesPath,
      { ...actionRole, permissions: 31, dutyPermissions: 512 },
      400,
    );
    await tenantPost(
      a.page.request,
      rolesPath,
      { ...actionRole, permissions: 0, dutyPermissions: 512 },
      403,
    );
    const cover = (actions: number) =>
      sql(`SET ROLE secpal_migration;
      UPDATE secpal.tenant_role SET permissions=(511::bigint << 53) + (1::bigint << 52) + 24, duty_actions=${actions}
      WHERE id='${planner}'`);
    cover(63);
    await tenantPost(a.page.request, rolesPath, actionRole);
    await tenantPost(a.page.request, rolesPath, {
      name: "Only receive duty reports",
      permissions: 0,
      dutyPermissions: 512,
    });
    const defined: ApiModels.TenantRole[] = await readOperations(
      a.page,
      rolesPath,
    );
    expect(defined).toContainEqual(
      expect.objectContaining({ permissions: 0, dutyPermissions: 512 }),
    );
    const added = defined.find((item) => item.name === actionRole.name)!;
    expect(added).toMatchObject(actionRole);
    const actionAssignment = {
      membershipId: memberB,
      roleId: added.id,
      siteId: site,
    };
    const directory = async (): Promise<ApiModels.TenantAssignmentDirectory> =>
      readOperations(a.page, assignmentsPath);
    // Without routing authority even an otherwise covering grant is insufficient.
    cover(31);
    await tenantPost(a.page.request, assignmentsPath, actionAssignment, 403);
    await tenantPost(
      a.page.request,
      rolesPath + "/" + added.id,
      { name: "Routing test" },
      403,
    );
    expect((await directory()).roles.some((item) => item.id === added.id)).toBe(
      false,
    );
    cover(63);
    await tenantPost(a.page.request, assignmentsPath, actionAssignment);
    const grant = (await directory()).assignments.find(
      (entry) => entry.roleId === added.id,
    )!;
    expect(grant).toMatchObject(actionAssignment);
    const effective: ApiModels.EffectiveTenantPermission = await readOperations(
      b.page,
      workB + "/effective",
    );
    expect(effective.dutyPermissions).toBe(0);
    expect(effective.sites.find((s) => s.id === site)?.dutyPermissions).toBe(
      32767,
    );
    expect(
      effective.sites
        .filter((s) => s.id !== site)
        .every((s) => Number(s.dutyPermissions) === 0),
    ).toBe(true);
    expect((await workerSetup()).dutyPermissions).toBe(32767);
    expect(
      (await readOperations(b.page, workB + "/sites/" + site)).dutyPermissions,
    ).toBe(32767);
    const revoke = assignmentsPath + "/" + grant.id + "/revoke";
    cover(31);
    expect((await directory()).assignments.some((e) => e.id === grant.id)).toBe(
      false,
    );
    expect(
      await (await tenantPost(a.page.request, revoke, undefined, 403)).json(),
    ).toEqual({ reason: "target" });
    cover(63);
    await tenantPost(a.page.request, revoke);
    expect((await workerSetup()).dutyPermissions).toBe(119);
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id IN ('${role}','${planner}');
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    for (const [file, { device, context }] of [
      ["tenant-operations-A-keys", a],
      ["tenant-operations-B-keys", b],
    ] as const) {
      const { credentials } = await device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: device.authenticatorId },
      );
      saveCredential(file, credentials);
      await context.close();
    }
  }
});

for (const assignment of [false, true])
  test(
    assignment
      ? "duty personal assignment uses its own receipt after a functional check"
      : "duty inventory records physical observations independently of stock movements",
    async ({ browser }, info) => {
      test.skip(
        info.project.name !== "desktop" || !fixture,
        "Uses the isolated synthetic WORK artifact",
      );
      test.setTimeout(75000);
      await exerciseDutyInventory(browser, assignment);
    },
  );

async function exerciseDutyInventory(browser: Browser, assignment: boolean) {
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
    true,
  );
  a.page.setDefaultTimeout(9000);
  b.page.setDefaultTimeout(9000);
  const workA = await selectOperationsTenant(a.page, "Elbe Security GmbH");
  const workB = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberA = workA.split("/").at(-1)!;
  const memberB = workB.split("/").at(-1)!;
  const sites = (await readOperations(a.page, workA + "/sites"))
    .sites as ApiModels.SiteSummary[];

  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberA}'`,
  );
  const root = (work: string, id: string) => `${work}/sites/${id}/guard-log`;
  const button = (name: string) =>
    a.page.getByRole("button", { name, exact: true });
  const role = randomUUID();
  const inventoryRole = randomUUID();
  await proveOperationsHardware(a.page);
  try {
    // Independent stock location, so the first declaration remains bookless
    // and no stock is required at the other duty area.
    const warehouse = sites.find(
      (s) => s.name === "Independent access review",
    )!.id;
    const stockRoot = root(workA, warehouse);
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions)
        VALUES ('${tenant}','${role}','Duty readers ${role}',(99::bigint << 53) + 16777216 + 262144);
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions)
        VALUES ('${tenant}','${inventoryRole}','Duty stock ${inventoryRole}',9005000231485440+128+(8::bigint << 53));
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,role.id,t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),
        CASE WHEN role.id='${role}' THEN '${warehouse}'::uuid END
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id JOIN secpal.tenant_role role ON role.tenant_id=t.id
      WHERE (role.id='${role}' AND m.id IN ('${memberA}','${memberB}'))
        OR (role.id='${inventoryRole}' AND m.id='${memberA}')`);
    const configureStock = (input: unknown) =>
      tenantPost(a.page.request, stockRoot + "/equipment-admin", input, 204);
    const stock = async () =>
      (await readOperations(
        a.page,
        stockRoot + "/equipment",
      )) as ApiModels.EquipmentView;
    async function moveUnit(id: string, kind: string, fields: object) {
      const current = await stock();
      const item = current.items.find((i) => i.id === id)!;
      await tenantPost(
        a.page.request,
        stockRoot + "/equipment",
        {
          id: randomUUID(),
          item: id,
          policy: current.revision,
          revision: item.revision,
          previous: item.current.last,
          confirmed: true,
          kind,
          ...(["verify", "issue", "transfer", "return"].includes(kind) && {
            identity: true,
          }),
          ...fields,
        },
        200,
      );
    }
    const movementCount = () =>
      sql(
        `SELECT count(*) FROM secpal.equipment_event WHERE site_id='${warehouse}'`,
      );
    const scoped = async (
      page: Page,
      work: string,
    ): Promise<ApiModels.DutyView> =>
      (
        await tenantPost(
          page.request,
          root(work, warehouse) + "/duty-view",
          { book: null },
          200,
        )
      ).json();
    const choose = (item: string, place: string) =>
      a.page
        .getByLabel("Inspect stock", { exact: true })
        .selectOption(item + "/" + place);
    const scope = a.page.getByRole("region", {
      name: "Required checks in storage",
    });
    const baseline = a.page.getByRole("region", {
      name: "Recorded stock expectation",
    });
    const observations = a.page.getByRole("region", {
      name: "My stock observations",
    });
    if (assignment) {
      // A personal assignment requires its own identity check and signed
      // receipt. Losing the first response must keep the original request.
      const view = await stock();
      const radio = view.items.find((i) => i.details.name === "F07")!.id;
      const person = view.parties.find((p) => p.kind === "employee")!.id;
      const left = view.places[0]!.id;
      const inspection = (await scoped(a.page, workA)).history[1]!;
      expect(
        inspection.statement.readings!.find((r) => r.item === radio),
      ).toMatchObject({ function: "working", identity: null });
      await configureStock({
        action: "rule",
        id: radio,
        revision: (await stock()).items.find((i) => i.id === radio)!.revision,
        rule: { mode: "any", allowed: [], receipt: "required" },
      });
      await moveUnit(radio, "verify", {
        place: left,
        condition: "good",
        usable: true,
      });
      await configureStock({
        action: "standard",
        policy: {
          days: 30,
          purpose: "Duty inventory fixture",
          receipt: "none",
          checks: ["identity"],
        },
      });
      await a.page.goto("/work/" + memberA);
      await test.step("Equipment history distinguishes concurrent checks and accepted findings in site time", async () => {
        const page = a.page;
        const item = radio;
        const request = { action: "history", id: item, offset: 0 };
        await tenantPost(
          b.page.request,
          root(workB, warehouse) + "/equipment-admin",
          request,
          404,
        );
        await page.getByRole("tab", { name: "Keys and equipment" }).click();
        await page.getByLabel("Site", { exact: true }).selectOption(warehouse);
        await page.getByLabel("Material, item or location").selectOption(item);
        const show = button("Show history");
        await show.click();
        const record = page.getByLabel("Record", { exact: true });
        await expect(record.locator("option")).toHaveCount(2);
        await expect(record.locator("option").last()).toContainText(
          "Initial inspection · Server confirmed",
        );

        // Exercise the repeated hour and a short-reference collision without
        // changing the inventory used by the following handover.
        const check = {
          id: "00000000-0000-4000-8000-000000000123",
          item,
          kind: "verify",
          state: "withheld",
          reason: "concurrent",
          received: "2026-10-25T00:25:00.123456Z",
        };
        const other = { ...check, id: "00000000-0000-4000-8000-000001000123" };
        const finding = {
          id: "00000000-0000-4000-8000-000000000456",
          item,
          kind: "found",
          state: "accepted",
          reason: null,
          received: "2026-10-25T01:25:00.123456Z",
        };
        const older = Array.from({ length: 99 }, (_, i) => ({
          ...check,
          id: "00000000-0000-4000-8000-" + String(i + 1).padStart(12, "0"),
        }));
        const pages = [
          [check, ...older],
          [other, finding],
        ];
        let offset = 0;
        await page.route(
          "**" + stockRoot + "/equipment-admin",
          async (route) => {
            expect(route.request().postDataJSON()).toEqual({
              ...request,
              offset,
            });
            const json = pages.shift()!;
            offset += json.length;
            await route.fulfill({ json });
          },
          { times: 2 },
        );
        await show.click();
        await expect(record.locator("option")).toHaveCount(101);
        await record.selectOption(check.id);
        await button("Older records").click();
        await expect(record.locator("option")).toHaveCount(103);
        await expect(record).toHaveValue(check.id);
        await expect(
          page.getByText("Record · " + check.id, { exact: true }),
        ).toBeVisible();
        for (const de of [false, true]) {
          if (de) {
            await page.setViewportSize({ width: 320, height: 780 });
            await page.getByLabel("Language").selectOption("de");
          }
          const select = page.getByLabel(de ? "Beleg" : "Record", {
            exact: true,
          });
          await expect(select.locator("option")).toHaveCount(103);
          const labels = await select.locator("option").allTextContents();
          const first = labels[1]!,
            second = labels.at(-2)!,
            last = labels.at(-1)!;
          expect(first).toContain(
            de
              ? "Anfangsprüfung · Zurückgehalten · Konkurrierende Bestandsbewegung"
              : "Initial inspection · Withheld · Concurrent stock movement",
          );
          expect(last).toContain(
            de ? "Fund · Serverbestätigt" : "Finding · Server confirmed",
          );
          expect(first).not.toEqual(second);
          for (const [label, entry, offset] of [
            [first, check, "+02:00"],
            [second, other, "+02:00"],
            [last, finding, "+01:00"],
          ] as const) {
            expect(label).toContain(de ? "25.10.2026" : "10/25/2026");
            expect(label).toContain("2:25:00");
            expect(label).toContain("UTC" + offset + " · Europe/Berlin");
            expect(label).not.toMatch(
              /concurrent|withheld|accepted|verify|found|T0[01]:25/,
            );
            await select.selectOption({ label });
            await expect(select).toHaveValue(entry.id);
            await expect(
              page.getByText((de ? "Beleg" : "Record") + " · " + entry.id, {
                exact: true,
              }),
            ).toBeVisible();
            await expect(
              page.locator(`time[datetime="${entry.received}"]`),
            ).toContainText("UTC" + offset);
            expect(
              await page.evaluate(
                () => document.documentElement.scrollWidth <= innerWidth,
              ),
            ).toBe(true);
          }
        }
      });
      await a.page.setViewportSize({ width: 1280, height: 900 });
      await a.page.getByLabel("Sprache").selectOption("en");
      await a.page
        .getByRole("tab", { name: "Take over duty", exact: true })
        .click();
      await a.page.getByLabel("Site", { exact: true }).selectOption(warehouse);
      await choose(radio, left);
      await expect(scope.first()).toContainText(
        "Individual identity · Open 1 / 1 · F07",
      );
      await expect(scope.first()).not.toContainText("Batteries");
      await expect(baseline.first()).toContainText(
        "Cabinet A · Shared · Expected 1",
      );
      await expect(observations.last()).toContainText("Function · Working");
      await expect(scope.first()).not.toContainText("Function");
      const unchanged = await stock();
      const planPath = stockRoot + "/duty-plans";
      const applyFunction = async (required: boolean) => {
        await a.page.getByText("Configure checklist", { exact: true }).click();
        await button("Override for this duty area").click();
        await a.page.getByLabel("Radios", { exact: true }).setChecked(required);
        const saved = a.page.waitForResponse(
          (r) => new URL(r.url()).pathname === planPath,
        );
        await button("Apply version").click();
        const response = await saved;
        expect(response.status(), await response.text()).toBe(200);
        await expect(button("Apply version")).toHaveCount(0);
      };
      await applyFunction(true);
      await choose(radio, left);
      await expect(scope.first()).toContainText("Function · Open 1 / 1 · F07");
      await expect(scope.first()).toContainText("Duty area rule · Version 1");
      await expect(observations.first()).toContainText(
        "Function check required",
      );
      const samePolicy = await stock();
      expect(samePolicy.permissions).toBe(unchanged.permissions);
      expect(samePolicy.revision).toBe(unchanged.revision);
      expect(samePolicy.policy).toEqual(unchanged.policy);
      await a.page
        .getByLabel("Individual identity", { exact: true })
        .selectOption("seen");
      await expect(scope.first()).toContainText(
        "Individual identity · Open 0 / 1",
      );
      await expect(scope.first()).toContainText("Function · Open 1 / 1 · F07");
      await a.page.getByRole("radio", { name: /I take operational/ }).check();
      await button("Review declaration").click();
      await expect(scope.first()).toContainText("Function · Open 1 / 1 · F07");
      await button("Back to editing").click();
      await choose(radio, left);
      await a.page
        .getByLabel("Function", { exact: true })
        .selectOption("working");
      await expect(scope.first()).toContainText("Function · Open 0 / 1");
      const beforeFunction = movementCount();
      await button("Review declaration").click();
      const dutySaved = a.page.waitForResponse(
        (r) => new URL(r.url()).pathname === stockRoot + "/duty",
      );
      await button("Confirm declaration").click();
      const declaration = await dutySaved;
      expect(declaration.status(), await declaration.text()).toBe(200);
      const functional: ApiModels.DutyDocument = await declaration.json();
      expect(functional.brief.plan?.functionKinds).toEqual(["radio"]);
      expect(functional.statement.readings).toMatchObject([
        { item: radio, identity: "seen", function: "working" },
      ]);
      expect(movementCount()).toBe(beforeFunction);
      await expect(scope.first()).toContainText("Function · Open 0 / 1");
      await applyFunction(false);
      expect((await scoped(a.page, workA)).history[0]).toEqual(functional);
      await a.page.goto("/work/" + memberA);
      await a.page
        .getByRole("tab", { name: "Take over duty", exact: true })
        .click();
      await a.page.getByLabel("Site", { exact: true }).selectOption(warehouse);
      await choose(radio, left);
      await expect(scope.first()).not.toContainText("Function");
      await expect(scope.nth(1)).toContainText("Function · Open 0 / 1");
      // The next inspection, personal assignment and return all take place
      // in one unconfirmed draft. The prior receipt must stay unchanged.
      const identity = a.page.getByLabel("Individual identity", {
        exact: true,
      });
      const condition = a.page.getByLabel("Condition", { exact: true });
      const operation = a.page.getByLabel("Function", { exact: true });
      const inspect = a.page.getByLabel("Inspect stock", { exact: true });
      const recheck = a.page.getByText(/Expectation changed. Recheck/);
      const reviewObservation = button("Confirm rechecked observation");
      await identity.selectOption("seen");
      await condition.selectOption("good");
      await operation.selectOption("working");
      await a.page.getByRole("radio", { name: /I take operational/ }).check();
      await button("Review declaration").click();
      await expect(observations.first()).toContainText("Function · Working");
      await button("Back to editing").click();
      await choose(radio, left);
      expect(movementCount()).toBe(beforeFunction);
      await button("Open separate stock movement").click();
      const booking = a.page.getByRole("region", {
        name: "Separate stock movement",
      });
      const press = (name: string) =>
        booking.getByRole("button", { name, exact: true });
      const prepare = async () => {
        await press("Issue").click();
        await booking.getByLabel("Personal assignment").check();
        await booking
          .getByLabel("Recipient", { exact: true })
          .selectOption(person);
        await expect(press("Record")).toBeDisabled();
        await booking
          .getByLabel("Individual identity verified in person")
          .check();
        await expect(
          booking.getByText(/Obtain a signature before issue/),
        ).toBeVisible();
        await expect(press("Record")).toBeDisabled();
      };
      const beforeLoan = movementCount();
      await prepare();
      await booking
        .getByLabel("Receipt", { exact: true })
        .selectOption("unavailable");
      await expect(press("Record")).toBeDisabled();
      await press("Cancel").click();
      expect(movementCount()).toBe(beforeLoan);
      await prepare();
      const canvas = booking.locator("canvas");
      await canvas.scrollIntoViewIfNeeded();
      const box = (await canvas.boundingBox())!;
      await a.page.mouse.move(box.x + 10, box.y + 10);
      await a.page.mouse.down();
      await a.page.mouse.move(box.x + 100, box.y + 45, { steps: 10 });
      await a.page.mouse.up();
      await booking
        .getByLabel("I confirm the actual action or observation.")
        .check();
      const submitted: string[] = [];
      const route = "**" + stockRoot + "/equipment";
      await a.page.route(route, async (r) => {
        if (r.request().method() !== "POST") return r.continue();
        submitted.push(r.request().postDataJSON().id);
        if (submitted.length > 1) return r.continue();
        const saved = await r.fetch();
        expect(saved.status()).toBe(200);
        await r.abort();
      });
      await press("Record").click();
      await expect(booking.getByText(/Retry unchanged/)).toBeVisible();
      await press("Record").evaluate((b: HTMLButtonElement) => {
        b.click();
        b.click();
      });
      await expect(
        booking.getByText(`F07 · ${radio.slice(-6)} · Server confirmed`, {
          exact: true,
        }),
      ).toBeVisible();
      await a.page.unroute(route);
      expect(submitted).toEqual([submitted[0], submitted[0]]);
      expect(movementCount()).toBe(String(Number(beforeLoan) + 1));
      expect(
        (await stock()).items.find((i) => i.id === radio)!.current,
      ).toMatchObject({ personal: true, loan: submitted[0] });
      await button("Back to inspection").click();
      const checkRadio = async (place: string) => {
        await expect(recheck).toBeVisible();
        await expect(button("Review declaration")).toBeDisabled();
        await choose(radio, place);
        await expect(inspect).toHaveValue(radio + "/" + place);
        await expect(identity).toHaveValue("seen");
        await expect(condition).toHaveValue("good");
        await expect(operation).toHaveValue("working");
        await operation.selectOption("failed");
        await operation.selectOption("working");
        await expect(button("Review declaration")).toBeDisabled();
        await reviewObservation.click();
        await expect(recheck).toHaveCount(0);
        await expect(button("Review declaration")).toBeEnabled();
      };
      await checkRadio("");
      expect(movementCount()).toBe(String(Number(beforeLoan) + 1));
      await expect(scope.first()).toContainText(
        "No applicable required checks",
      );
      await expect(scope.first()).not.toContainText("F07");
      await expect(baseline.first()).toContainText(
        "Cabinet A · Shared · Expected 0",
      );
      await expect(baseline.first()).toContainText("On personal loan · F07");
      await expect(observations.last()).toContainText("Function · Working");
      await expect(scope.last()).toContainText(
        "Individual identity · Open 1 / 4 · K03",
      );
      const batteries = view.items.find((i) => i.details.kind === "material")!;
      const other = view.places[1]!.id;
      await choose(batteries.id, left);
      const count = a.page.getByLabel("Counted amount · pcs");
      await count.fill("17");
      await choose(batteries.id, other);
      await count.fill("1");
      // Two online declarations did not know about the late consumption.
      // A sealed local declaration used the same predecessor for A only.
      const material = batteries.id;
      const historical = await scoped(a.page, workA);
      const pending = historical.history[1]!.id;
      await moveUnit(batteries.id, "consume", {
        late: true,
        occurred: Date.parse(inspection.received) - 1000,
        reason: "Delayed consumption",
        stock: {
          material: batteries.id,
          place: left,
          amount: "1",
          previous: batteries.current.last,
        },
      });
      await a.page.evaluate(() => window.dispatchEvent(new Event("pageshow")));
      await expect(
        a.page.getByText("Batteries · 16 pcs", { exact: true }),
      ).toBeVisible();
      await choose(batteries.id, other);
      await expect(count).toHaveValue("1");
      await expect(reviewObservation).toHaveCount(0);
      await expect(recheck).toContainText("Batteries · Cabinet A");
      await choose(batteries.id, left);
      await expect(count).toHaveValue("17");
      await count.fill("16");
      await reviewObservation.click();
      await expect(recheck).toHaveCount(0);
      const history = (await scoped(a.page, workA)).history;
      expect(history[0]).toEqual(functional);
      expect(history[2]).toEqual(inspection);
      await moveUnit(radio, "return", {
        place: other,
        condition: "good",
        usable: true,
        identity: true,
      });
      await a.page.evaluate(() => window.dispatchEvent(new Event("pageshow")));
      await expect(scope.first()).toContainText(
        "Individual identity · Open 1 / 1 · F07",
      );
      await checkRadio(other);
      await expect(scope.first()).toContainText(
        "Individual identity · Open 0 / 1",
      );
      await choose(batteries.id, left);
      await expect(count).toHaveValue("16");
      await choose(batteries.id, other);
      await expect(count).toHaveValue("1");
      await button("Review declaration").click();
      await expect(observations.first()).toContainText("Function · Working");
      await expect(observations.first()).toContainText("Stored · Cabinet B");
      await button("Discard draft").click();
      expect(movementCount()).toBe(String(Number(beforeLoan) + 3));
      await moveUnit(radio, "retire", { source: other });
      await configureStock({
        action: "standard",
        policy: {
          days: 30,
          purpose: "Duty inventory fixture",
          receipt: "none",
        },
      });
      const reassessed = await scoped(a.page, workA);
      expect(reassessed.history).toEqual(historical.history);
      expect(reassessed.linkedStock).toEqual([]);
      expect(
        reassessed.stockReviews.filter((r) => r.declaration === inspection.id),
      ).toEqual([
        {
          declaration: inspection.id,
          item: material,
          place: left,
          reason: "earlier",
        },
      ]);
      expect(
        reassessed.stockReviews.filter(
          (r) => r.declaration === pending && r.item === material,
        ),
      ).toEqual([
        {
          declaration: pending,
          item: material,
          place: left,
          reason: "competing",
        },
      ]);
      expect(
        reassessed.brief.stock!.units.find(
          (u) => u.item === material && u.place === left,
        )?.balance,
      ).toBe("16");
      await a.page.evaluate(() => window.dispatchEvent(new Event("pageshow")));
      await expect(
        a.page.getByText(
          "Batteries · Cabinet A · Earlier movement recorded later",
          { exact: true },
        ),
      ).toHaveCount(2);
      await expect(
        a.page.getByText(
          "Batteries · Cabinet A · Competing movement from the same starting point",
          { exact: true },
        ),
      ).toBeVisible();
      await expect(
        a.page.getByText(/Movement sequence unresolved/),
      ).toBeVisible();
      expect((await scoped(b.page, workB)).stockReviews).toEqual([]);
      sql(
        `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions & ~(1::bigint << 49) WHERE id='${inventoryRole}'`,
      );
      const noHistory = await scoped(a.page, workA);
      expect(noHistory.history).toEqual(historical.history);
      expect(noHistory.stockReviews).toEqual([]);
      expect(noHistory.stockHistory).toBe(false);
      await a.page.evaluate(() => window.dispatchEvent(new Event("pageshow")));
      await expect(
        a.page.getByText(
          "Reassessment from equipment history is unavailable in this view.",
        ),
      ).toBeVisible();
      await expect(
        a.page.getByText("Reassess stock", { exact: true }),
      ).toHaveCount(0);
      return;
    }
    await configureStock({
      action: "standard",
      policy: {
        days: 30,
        purpose: "Duty inventory fixture",
        receipt: "none",
        checks: ["identity"],
      },
    });
    for (const name of ["Cabinet A", "Cabinet B"])
      await configureStock({
        action: "place",
        place: { name, id: randomUUID(), control: "shared" },
      });
    const [left, right] = (await stock()).places.map((p) => p.id) as [
      string,
      string,
    ];
    const employee = (
      await readOperations(a.page, workA + "/personnel?search=SITE-STAFF")
    ).employees[0];
    await configureStock({
      action: "party",
      party: {
        id: randomUUID(),
        kind: "employee",
        name: "Fixture",
        employee: employee.id,
      },
    });
    const person = (await stock()).parties.find(
      (p) => p.kind === "employee",
    )!.id;
    const ids: string[] = [];
    for (const name of ["K01", "K02", "K03", "K04", "K05", "K06", "F07"]) {
      await configureStock({
        action: "item",
        item: { kind: name === "F07" ? "radio" : "key", name, home: left },
      });
      const item = (await stock()).items.find((i) => i.details.name === name)!;
      ids.push(item.id);
      if (name === "F07") continue;
      await configureStock({
        action: "rule",
        id: item.id,
        revision: item.revision,
        rule: { mode: "any", allowed: [] },
      });
      await moveUnit(item.id, "verify", {
        place: left,
        condition: "good",
        usable: true,
      });
    }
    await moveUnit(ids[0]!, "issue", { person, personal: true });
    await moveUnit(ids[1]!, "issue", { visitor: "Synthetic courier" });
    await moveUnit(ids[2]!, "transfer", {
      source: left,
      place: right,
      condition: "good",
      usable: true,
    });
    await moveUnit(left, "seal", {
      seal: { action: "apply", number: "0017" },
    });
    await configureStock({
      action: "item",
      item: {
        kind: "material",
        name: "Batteries",
        home: left,
        unit: "pcs",
      },
    });
    const material = (await stock()).items.find(
      (i) => i.details.kind === "material",
    )!.id;
    for (const [place, amount] of [
      [left, "17"],
      [right, "1"],
    ] as const) {
      const previous = (await stock()).items.find((i) => i.id === material)!
        .current.last;
      await moveUnit(material, "supply", {
        stock: { material, place, amount, previous },
      });
    }
    writeFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "duty-stock.json"),
      JSON.stringify({
        tenant,
        site: warehouse,
        member: memberA,
        view: await stock(),
        material,
        a: left,
        b: right,
      }),
    );
    const links = run("dotnet", [fixture, "exercise-duty-stock"]);
    expect(links.status, links.stderr).toBe(0);
    const beforeInspection = movementCount();
    expect((await scoped(b.page, workB)).brief.stock).toBeUndefined();
    const expected = (await scoped(a.page, workA)).brief.stock!;
    expect(JSON.stringify(expected)).not.toContain("Synthetic courier");
    expect(JSON.stringify(expected)).not.toContain(employee.familyName);
    expect(
      expected.units
        .filter((u) => u.status === "stored" && u.place === left)
        .map((u) => u.name),
    ).toEqual(["K04", "K05", "K06"]);
    expect(
      expected.units
        .filter((u) => u.status === "stored" && u.place === right)
        .map((u) => u.name),
    ).toEqual(["K03"]);
    expect(
      expected.units.filter((u) => u.status === "personal").map((u) => u.name),
    ).toEqual(["K01"]);
    expect(
      expected.units.filter((u) => u.status === "issued").map((u) => u.name),
    ).toEqual(["K02"]);

    await a.page.goto("/work/" + memberA);
    await a.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await a.page.getByLabel("Site", { exact: true }).selectOption(warehouse);
    await expect(
      a.page.getByText("Cabinet A · Shared · Expected 3"),
    ).toBeVisible();
    await expect(scope).toContainText("Individual identity · Open 4 / 4");
    await expect(scope).not.toContainText(/K01|K02|F07|Batteries|Quantity/);
    await expect(baseline).toContainText("On personal loan · K01");
    await expect(baseline).toContainText("Issued · K02");
    const selectReading = (name: string, value: string) =>
      a.page.getByLabel(name, { exact: true }).selectOption(value);
    for (const id of ids.slice(3, 6)) {
      await choose(id, left);
      await selectReading(
        "Individual identity",
        id === ids[5] ? "different" : "seen",
      );
      await selectReading("Actual location", left);
    }
    await a.page.getByLabel("Observed identity").fill("K17");
    await choose(left, left);
    await selectReading("Seal integrity", "broken");
    await a.page.getByLabel("Observed seal number").fill("17");
    await expect(a.page.getByText(/0017 ≠ 17/)).toBeVisible();
    await choose(ids[6]!, "");
    await selectReading("Function", "working");
    await a.page.getByRole("radio", { name: /I take operational/ }).check();
    await button("Review declaration").click();
    await expect(a.page.getByText("K17", { exact: true })).toBeVisible();
    await expect(scope).toContainText("Individual identity · Open 1 / 4 · K03");
    await expect(scope).not.toContainText(/K01|K02|K06|F07|Batteries/);
    await expect(observations).toContainText("Function · Working");
    await expect(observations).toContainText("Different item");
    const accepted = a.page.waitForResponse(
      (r) => new URL(r.url()).pathname === stockRoot + "/duty",
    );
    await button("Confirm declaration").click();
    const response = await accepted;
    expect(response.status(), await response.text()).toBe(200);
    const inspection: ApiModels.DutyDocument = await response.json();
    expect(inspection.brief.stock).toEqual(expected);
    expect(inspection.statement.readings).toHaveLength(5);
    expect(
      inspection.statement.readings!.find((r) => r.item === ids[6]),
    ).toMatchObject({ function: "working", identity: null });
    expect(movementCount()).toBe(beforeInspection);
    for (const id of ids.slice(0, 2))
      await moveUnit(id, "return", {
        place: left,
        condition: "good",
        usable: true,
      });
    for (const id of ids.slice(0, 6))
      await moveUnit(id, "retire", {
        source: id === ids[2] ? right : left,
      });
    const later = await scoped(a.page, workA);
    expect(later.brief.stock?.units.some((u) => u.kind === "key")).toBe(false);
    expect(later.history[0]).toEqual(inspection);
    expect(later.stockReviews).toEqual([]);
    const original = run("dotnet", [
      fixture,
      "exercise-duty-pending",
      inspection.id,
    ]);
    expect(original.status, original.stderr).toBe(0);
    const pending = original.stdout.trim();
    const historical = await scoped(a.page, workA);
    expect(historical.linkedStock).toEqual([]);
    const recorded = historical.history[0]!;
    expect(recorded.id).toBe(pending);
    const target = recorded.brief.notices![0]!.id;
    expect(recorded.capture?.provisional).toMatchObject([
      { action: "notice", target, text: "Local gate correction" },
      { action: "withdrawn", target, text: "" },
    ]);
    expect(historical.brief.notices?.some((n) => n.id === target)).toBe(false);
    const rows = recorded.brief.stock!.units.filter((u) => u.item === material);
    expect(rows.find((u) => u.place === left)).toMatchObject({
      opening: "17",
      balance: "15",
      pending: true,
      uncertain: true,
    });
    expect(rows.find((u) => u.place === right)).toEqual(
      expected.units.find((u) => u.item === material && u.place === right),
    );
    expect(recorded.statement.readings![0]?.quantity).toBe("14");
    const proof: ApiModels.DutyProof = await (
      await tenantPost(
        a.page.request,
        stockRoot + "/duty-proof",
        { id: pending },
        200,
      )
    ).json();
    const file = join(process.env.SECPAL_TEST_FIXTURE!, "pending-proof.json");
    const checkpoint = dutyLeaf(pending);
    const disclosed = proof;
    expect(JSON.parse(disclosed.document!)).toEqual(recorded);
    const verify = () => {
      writeFileSync(file, JSON.stringify(proof));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        checkpoint,
      ]);
    };
    expect(verify().status).toBe(0);
    const intact = disclosed.document;
    disclosed.document = disclosed.document!.replace(
      "Local gate correction",
      "Other correction",
    );
    expect(verify().status).not.toBe(0);
    disclosed.document = intact;
    expect(verify().status).toBe(0);
    disclosed.document = disclosed.document!.replace(
      '"uncertain":true',
      '"uncertain":false',
    );
    expect(verify().status).not.toBe(0);
    await a.page.evaluate(() => window.dispatchEvent(new Event("pageshow")));
    await expect(
      a.page.getByText("Uncertain expected stock", { exact: true }),
    ).toBeVisible();
    await expect(
      a.page.getByText(/Movement sequence unresolved/),
    ).toBeVisible();
    await expect(
      a.page.getByText("Batteries · 15 pcs", { exact: true }),
    ).toBeVisible();
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${inventoryRole}'`,
    );
    const limited = await scoped(a.page, workA);
    expect(limited.history).toEqual([]);
    expect(limited.brief.stock).toBeUndefined();
    expect(limited.stockAccess).toBe(false);
    expect(limited.stockHistory).toBe(false);
    await tenantPost(
      a.page.request,
      stockRoot + "/duty-proof",
      { id: inspection.id },
      404,
    );
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id IN ('${role}','${inventoryRole}');
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    for (const [file, { device, context }] of [
      ["tenant-operations-A-keys", a],
      ["tenant-operations-B-keys", b],
    ] as const) {
      const { credentials } = await device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: device.authenticatorId },
      );
      saveCredential(file, credentials);
      await context.close();
    }
  }
}

// Database policies scope ordinary journal rows to the admitted tenant.
// WORK separately checks the caller's grant and the requested site.
function assertJournalRows(
  tenant: string,
  staff: string,
  visible: { site: string; id: string }[],
  attachments: number,
) {
  const [session, processId] =
    sql(`SELECT encode(s.hash, 'hex') || '|' || replace(s.process_id::text, '-', '')
    FROM secpal.identity_session s JOIN secpal.tenant_selection selected ON selected.session_hash = s.hash
    WHERE selected.membership_id = '${staff}' ORDER BY s.expires_at DESC LIMIT 1`).split(
      "|",
    );
  const checked = sql(`BEGIN; SET LOCAL ROLE secpal_runtime;
    SET LOCAL secpal.session TO '${session}';
    SET LOCAL secpal.process TO '${processId}';
    SET LOCAL secpal.origin TO '${origin}';
    SET LOCAL secpal.tenant TO '${tenant}';
    SELECT json_build_array(coalesce(json_agg(json_build_object('site',site_id,'id',id) ORDER BY id),'[]'),
      (SELECT count(*) FROM secpal.guard_attachment)) FROM secpal.guard_entry;
    SET LOCAL secpal.tenant TO '${randomUUID()}';
    SELECT json_build_array((SELECT count(*) FROM secpal.guard_entry),(SELECT count(*) FROM secpal.guard_attachment));
    ROLLBACK;`);
  const result = checked
    .split("\n")
    .filter((line) => line.startsWith("["))
    .map((line) => JSON.parse(line));
  expect(result).toEqual([
    [visible.toSorted((a, b) => a.id.localeCompare(b.id)), attachments],
    [0, 0],
  ]);
}

type Warehouse = { site: string; book: string; entries: string[] };
async function assertWarehouseOutsideWork(
  page: Page,
  work: string,
  site: string,
  warehouse: Warehouse,
) {
  expect(warehouse.site).not.toBe(site);
  const own = work + "/sites/" + site + "/guard-log";
  const outside = work + "/sites/" + warehouse.site + "/guard-log";
  expect((await page.request.get(outside + "/setup")).status()).toBe(404);
  await tenantPost(page.request, outside + "/query", {}, 404);
  await tenantPost(
    page.request,
    outside + "/duty-view",
    { book: warehouse.book },
    404,
  );
  for (const body of [
    { bookId: warehouse.book },
    { search: "Door does not latch" },
    { matterId: warehouse.entries[0] },
  ]) {
    const empty = await (
      await tenantPost(page.request, own + "/query", body, 200)
    ).json();
    expect(empty.entries).toEqual([]);
    expect(empty.next).toBeNull();
  }
  for (const entryId of warehouse.entries) {
    await tenantPost(page.request, own + "/history", { entryId }, 404);
    await tenantPost(page.request, outside + "/history", { entryId }, 404);
  }
}

test("duty known matters follow the check across independent declarations", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(75000);
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  a.page.setDefaultTimeout(9000);
  b.page.setDefaultTimeout(9000);
  const workA = await selectOperationsTenant(a.page, "Elbe Security GmbH");
  const workB = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberA = workA.split("/").at(-1)!;
  const memberB = workB.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberA}'`,
  );
  const sites = (await readOperations(a.page, workA + "/sites"))
    .sites as ApiModels.SiteSummary[];
  const site = sites.find((s) => s.name === "Independent access review")!.id;
  const role = randomUUID(),
    planner = randomUUID(),
    book = randomUUID(),
    category = randomUUID(),
    template = randomUUID(),
    point = randomUUID();
  const root = (work: string) => work + "/sites/" + site + "/guard-log";
  try {
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.guard_book(tenant_id,site_id,id,name,general) VALUES ('${tenant}','${site}','${book}','Warehouse',true);
      INSERT INTO secpal.guard_category VALUES ('${tenant}','${category}','${site}');
      INSERT INTO secpal.guard_template VALUES ('${tenant}','${category}','${site}','${template}',NULL,
        '{"label":{"original":"Warehouse observation"},"fields":[]}',true,false);
      INSERT INTO secpal.guard_retention_policy VALUES ('${tenant}','${site}','${category}',30);
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
        ('${tenant}','${role}','Warehouse read ${role}', (3::bigint << 53) + 16777216 + 262144),
        ('${tenant}','${planner}','Warehouse manage ${planner}', (8::bigint << 53) + 33554432 + 1073741824);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,r.id,t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id JOIN secpal.tenant_role r ON r.tenant_id=t.id
      WHERE (r.id='${role}' AND m.id IN ('${memberA}','${memberB}')) OR (r.id='${planner}' AND m.id='${memberA}')`);
    const get = async (page: Page, work: string): Promise<ApiModels.DutyView> =>
      (
        await tenantPost(page.request, root(work) + "/duty-view", { book }, 200)
      ).json();
    const before = await get(a.page, workA);
    const plan = {
      book,
      company: false,
      previous: null,
      standard: before.plans!.standard?.version ?? null,
      inherit: false,
      points: [
        {
          id: point,
          label: "Door hinge",
          required: true,
          collective: true,
          allowNa: false,
          photo: false,
          action: null,
        },
      ],
      functionKinds: [],
    };
    await tenantPost(b.page.request, root(workB) + "/duty-plans", plan, 404);
    const routing = {
      ...plan,
      reportRules: true,
      points: plan.points.map((p) => ({
        ...p,
        report: { purpose: "Repair", urgent: true, required: false },
      })),
    };
    await tenantPost(a.page.request, root(workA) + "/duty-plans", routing, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=34 WHERE id='${planner}'`,
    );
    await tenantPost(a.page.request, root(workA) + "/duty-plans", routing, 200);
    const matter: ApiModels.GuardReceipt = await (
      await tenantPost(
        a.page.request,
        root(workA) + "/entries",
        {
          requestId: requestId(),
          bookId: book,
          categoryId: category,
          templateVersion: template,
          occurredAt: "2026-10-25T02:25:00+02:00",
          content: { title: "Door does not latch", answers: {} },
          confidential: false,
          openMatter: true,
        },
        201,
      )
    ).json();
    const initial = await get(a.page, workA);
    expect(initial.brief.sources[0]?.knownFor).toBeUndefined();
    const confirm = {
      requestId: requestId(),
      book,
      revision: initial.revision,
      decision: "accepted",
      confirmed: true,
      note: "First worker private note",
      checks: [
        {
          point,
          state: "exception",
          observation: "Side hinge worn",
          source: matter.entryId,
          collective: false,
        },
      ],
    };
    await tenantPost(a.page.request, root(workA) + "/duty", confirm, 200);
    await tenantPost(a.page.request, root(workA) + "/duty", confirm, 200);
    const next = await get(b.page, workB);
    expect(next.brief.sources[0]).toMatchObject({
      entry: matter.entryId,
      knownFor: [point],
    });
    expect(JSON.stringify(next)).not.toMatch(
      /First worker private note|Side hinge worn/,
    );
    await b.page.goto("/work/" + memberB);
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    const button = (name: string) =>
      b.page.getByRole("button", { name, exact: true });
    await expect(
      b.page.getByText("Previously reported here and still open"),
    ).toBeVisible();
    await checkDutyAlerts(
      b.page,
      "appearance",
      "Previously reported here and still open",
    );
    await expect(button("Confirm group")).toHaveCount(0);
    await button("Record continuing issue").click();
    await expect(b.page.getByLabel("Known open matter")).toHaveValue(
      matter.entryId,
    );
    await b.page
      .getByLabel("Observation or reason for Door hinge")
      .fill("Still open at inspection");
    await b.page.getByRole("radio", { name: /I take operational/ }).check();
    await button("Review declaration").click();
    const saved = b.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root(workB) + "/duty",
    );
    await button("Confirm declaration").click();
    const response = await saved;
    expect(response.status(), await response.text()).toBe(200);
    const recorded: ApiModels.DutyDocument = await response.json();
    expect(recorded.statement.checks![0]).toMatchObject({
      source: matter.entryId,
      observation: "Still open at inspection",
    });
    expect(
      sql(`SELECT count(*) FROM secpal.guard_entry WHERE book_id='${book}'`),
    ).toBe("1");
    const change = async (
      kind: string,
      expectedVersion: string,
    ): Promise<ApiModels.GuardReceipt> =>
      (
        await tenantPost(
          a.page.request,
          root(workA) + "/change",
          {
            entryId: matter.entryId,
            change: {
              requestId: requestId(),
              expectedVersion,
              kind,
              reason: "Warehouse follow-up",
            },
          },
          200,
        )
      ).json();
    const closed = await change("closed", matter.version);
    const later = await get(b.page, workB);
    expect(later.brief.sources).toEqual([]);
    expect(later.history[0]).toEqual(recorded);
    await change("reopened", closed.version);
    const reopened = await get(b.page, workB);
    expect(reopened.brief.sources[0]).toMatchObject({
      entry: matter.entryId,
      knownFor: [point],
    });
    expect(reopened.history[0]).toEqual(recorded);

    // Check exactly one shared row before creating any additional entries.
    const staff = await signedInOperationsFixture(
      browser,
      "tenant-Tenant A only-key",
      true,
    );
    const staffWork = await selectOperationsTenant(
      staff.page,
      "Elbe Security GmbH",
    );
    const staffId = staffWork.split("/").at(-1)!;
    const allowed = sites.find((s) => s.name === "Same-day access review")!.id;
    const staffRole = randomUUID();
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
        ('${tenant}','${staffRole}','Scoped duty reader ${staffRole}',(1::bigint << 53) + 16777216 + 262144 + 34359738368);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${staffRole}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${allowed}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${staffId}'`);
    try {
      assertJournalRows(tenant, staffId, [{ site, id: matter.entryId }], 0);
      await assertWarehouseOutsideWork(staff.page, staffWork, allowed, {
        site,
        book,
        entries: [matter.entryId],
      });
      await tenantPost(
        staff.page.request,
        root(staffWork) + "/duty-source",
        {
          book,
          entry: matter.entryId,
          version: reopened.brief.sources[0]!.version,
        },
        404,
      );
      const own = staffWork + "/sites/" + allowed + "/guard-log";
      const setup: ApiModels.GuardSetup = await readOperations(
        staff.page,
        own + "/setup",
      );
      const ownBook = setup.books.find((b) => !b.archived)?.id ?? null;
      const view: ApiModels.DutyView = await (
        await tenantPost(
          staff.page.request,
          own + "/duty-view",
          { book: ownBook },
          200,
        )
      ).json();
      expect(view.brief.sources).toEqual([]);
      for (const value of [
        matter.entryId,
        book,
        "Door does not latch",
        "Warehouse",
      ])
        expect(JSON.stringify(view)).not.toContain(value);
      expect(
        (
          await (
            await tenantPost(staff.page.request, own + "/query", {}, 200)
          ).json()
        ).entries,
      ).toEqual([]);
      await tenantPost(staff.page.request, own + "/duty-view", { book }, 404);
    } finally {
      sql(
        `SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${staffRole}'`,
      );
      const { credentials } = await staff.device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: staff.device.authenticatorId },
      );
      saveCredential("tenant-Tenant A only-key", credentials);
      await staff.context.close();
    }

    // Configure the ordinary logbook target in the actual plan editor.
    await a.page.goto("/work/" + memberA);
    await a.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await a.page.getByLabel("Site", { exact: true }).selectOption(site);
    const act = (name: string) =>
      a.page.getByRole("button", { name, exact: true });
    const result = a.page.getByLabel("Result for Door hinge");
    const observation = a.page.getByLabel(
      "Observation or reason for Door hinge",
    );
    await result.selectOption("exception");
    await observation.fill("Initial observation");
    const proposal = a.page.getByRole("checkbox", {
      name: "Create a report for Door hinge",
    });
    await expect(proposal).not.toBeChecked();
    await proposal.check();
    await proposal.uncheck();
    await a.page
      .getByRole("radio", { name: /I refuse to take over duty/ })
      .check();
    await a.page.getByText("Configure checklist", { exact: true }).click();
    await act("Override for this duty area").click();
    await a.page
      .getByLabel("Logbook action for a new discrepancy at point 1")
      .selectOption({
        label: "Logbook entry with open matter · Warehouse observation",
      });
    await a.page
      .getByLabel("Duty report for a new discrepancy at point 1")
      .selectOption("required");
    const applied = a.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root(workA) + "/duty-plans",
    );
    let releaseView!: () => void;
    const delayed = new Promise<void>((resolve) => {
      releaseView = resolve;
    });
    const viewPattern = "**" + root(workA) + "/duty-view";
    await a.page.route(
      viewPattern,
      async (route) => {
        await delayed;
        await route.continue();
      },
      { times: 1 },
    );
    const note = a.page.getByLabel("My observations and discrepancies");
    try {
      await act("Apply version").click();
      expect((await applied).status()).toBe(200);
      await expect(
        a.page.getByText(/Checking the latest information/),
      ).toBeVisible();
      await expect(result).toHaveCount(0);
      await expect(act("Review declaration")).toBeDisabled();
      await note.fill("Private while reloading");
    } finally {
      releaseView();
    }
    await expect(
      a.page.getByText("Override for this duty area · Version 2", {
        exact: true,
      }),
    ).toBeVisible();
    await expect(result).toHaveCount(0);
    await expect(act("Review declaration")).toBeDisabled();
    await expect(
      a.page.getByText("Initial observation", { exact: true }),
    ).toBeVisible();
    await expect(a.page.getByText(/Mandatory report · Repair/)).toBeVisible();
    await expect(
      a.page.getByText(
        /Logbook entry with open matter · Warehouse observation/,
      ),
    ).toBeVisible();
    await checkDutyAlerts(
      a.page,
      "appearance",
      "Check changed. Review your previous answer.",
    );
    await act("Continue editing observation for Door hinge").click();
    await expect(result).toHaveValue("exception");
    await expect(observation).toHaveValue("Initial observation");
    await expect(note).toHaveValue("Private while reloading");
    await observation.fill("New crack in upper hinge");
    const heading = a.page.getByRole("heading", {
      name: "Declaration summary",
    });
    for (const width of [320, 1280]) {
      await a.page.setViewportSize({ width, height: 780 });
      await act("Review declaration").click();
      await expect(heading).toBeFocused();
      await expect(
        a.page
          .getByText(/Door does not latch/)
          .filter({ has: a.page.locator("time") })
          .first(),
      ).toContainText("UTC+02:00 · Europe/Berlin");
      const overview = a.page.getByRole("region", {
        name: "Declaration overview",
      });
      await expect(overview).toContainText("Warehouse");
      await expect(overview).toContainText("I refuse to take over duty.");
      await expect(overview).toContainText(
        "Checklist · Points 1 · Required points open 0 / 1 · Optional points unchecked 0 · Missing required photos 0 · Discrepancies 1",
      );
      await expect(overview).toContainText(
        "New entries 0 · New matters 1 · Reports 1",
      );
      await expect(overview).toContainText("Private while reloading");
      await expect(overview).toContainText("Time-critical");
      await expect(a.page.getByText(/Recorded on confirmation/)).toBeVisible();
      await expect(a.page.getByText(/No assigned handler/)).toHaveCount(0);
      await expect(
        a.page.getByText(/No authorized recipient assigned/),
      ).toBeVisible();
      await expect(
        a.page.getByText(/Use the immediate operational channel/),
      ).toBeVisible();
      await checkDutyAlerts(
        a.page,
        "appearance",
        "Discrepancies",
        "Mandatory report",
      );
      await act("Back to editing").click();
      await expect(act("Review declaration")).toBeFocused();
      await expect(observation).toHaveValue("New crack in upper hinge");
    }
    await act("Review declaration").click();
    await expect(heading).toBeFocused();
    const sent = a.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root(workA) + "/duty",
    );
    await act("Confirm declaration").click();
    const sentResponse = await sent;
    expect(sentResponse.status(), await sentResponse.text()).toBe(200);
    const posted: ApiModels.DutyDocument = await sentResponse.json();
    expect(posted.statement.decision).toBe("refused");
    expect(posted.statement.note).toBe("Private while reloading");
    expect(posted.statement.checks?.[0]?.report).toBe(true);
    expect(posted.journal).toHaveLength(1);
    const link = posted.journal![0]!;
    expect(link).toMatchObject({ declaration: posted.id, point });
    await expect(
      a.page.getByText("Recorded in the logbook on confirmation.").first(),
    ).toBeVisible();
    await checkDutyAlerts(a.page, "appearance", "Confirmed by server");
    expect(
      await (
        await tenantPost(
          a.page.request,
          root(workA) + "/duty",
          posted.statement,
          200,
        )
      ).json(),
    ).toEqual(posted);
    expect(
      sql(
        `SELECT document->21->>'notes' FROM secpal.guard_evidence WHERE entry_id='${link.entry}'`,
      ),
    ).toBe("New crack in upper hinge");
    expect(
      sql(`SELECT count(*) FROM secpal.guard_entry WHERE book_id='${book}'`),
    ).toBe("2");
    const outbox = a.page.getByRole("region", { name: "Pending duty reports" });
    await expect(outbox.getByText("Repair", { exact: true })).toBeVisible();
    await expect(outbox.getByText("New crack in upper hinge")).toHaveCount(0);
    const path = root(workA) + "/duty-report";
    const turn = async (page: Page, button: Locator) => {
      const expected = page.waitForResponse((response) =>
        response.url().endsWith("/duty-report"),
      );
      await button.click();
      const response = await expected;
      expect(response.status(), await response.text()).toBe(200);
      return {
        receipt: await response.json(),
        command: response.request().postDataJSON(),
      };
    };
    const send = outbox.getByRole("button", { name: "Send to site inbox" });
    const failed = await turn(a.page, send);
    expect(failed.receipt).toMatchObject({
      declaration: posted.id,
      point,
      state: "failed",
    });
    await expect(outbox.getByText(/Transmission failed/)).toBeVisible();
    const receiving = randomUUID();
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions,duty_actions) VALUES
        ('${tenant}','${receiving}','Warehouse inbox ${receiving}',0,1)`);
    const otherBook = randomUUID();
    sql(`SET ROLE secpal_migration; INSERT INTO secpal.guard_book(tenant_id,site_id,id,name,general)
          VALUES ('${tenant}','${site}','${otherBook}','Second warehouse',false)`);
    const differentArea = async (
      page: Page,
      work: string,
    ): Promise<ApiModels.DutyView> =>
      (
        await tenantPost(
          page.request,
          root(work) + "/duty-view",
          { book: otherBook },
          200,
        )
      ).json();
    expect((await differentArea(a.page, workA)).reports.outgoing).toEqual([]);
    const setRecipient = (eligible: boolean) =>
      sql(
        `SET ROLE secpal_migration; ` +
          (eligible
            ? `
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${receiving}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberB}'`
            : `UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${receiving}' AND revoked_at IS NULL`),
      );
    setRecipient(true);
    expect(
      await (
        await tenantPost(a.page.request, path, failed.command, 200)
      ).json(),
    ).toEqual(failed.receipt);
    expect((await get(b.page, workB)).reports.incoming).toEqual([]);
    const success = await turn(a.page, send);
    expect(success.receipt).toMatchObject({
      declaration: posted.id,
      point,
      state: "delivered",
    });
    await expect(outbox).toHaveCount(0);
    expect(
      await (
        await tenantPost(a.page.request, path, success.command, 200)
      ).json(),
    ).toEqual(success.receipt);
    await tenantPost(
      a.page.request,
      path,
      { ...success.command, point: randomUUID() },
      409,
    );
    expect((await get(a.page, workA)).reports.incoming).toEqual([]);
    const cancelOriginal = async (
      page: Page,
      work: string,
      document: ApiModels.DutyDocument,
    ) => {
      await tenantPost(
        page.request,
        root(work) + "/duty",
        {
          book,
          revision: document.statement.revision,
          requestId: requestId(),
          confirmed: true,
          decision: "cancelled",
          target: document.id,
          reason: "Independent cancellation",
        },
        200,
      );
    };
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | (16::bigint << 53) WHERE id IN ('${planner}','${role}')`,
    );
    await cancelOriginal(a.page, workA, posted);
    const transmitted = await get(a.page, workA);
    expect(transmitted.cancelled).toContain(posted.id);
    expect(transmitted.reports.personal).toEqual([success.receipt]);
    expect(transmitted.reports.receipts).toEqual([
      failed.receipt,
      success.receipt,
    ]);
    expect(transmitted.posted).toContainEqual(link);
    const otherInbox = await differentArea(b.page, workB);
    expect(otherInbox.reports.incoming).toEqual([]);
    expect(JSON.stringify(otherInbox)).not.toContain(
      "New crack in upper hinge",
    );
    const deliveredReport = (await get(b.page, workB)).reports;
    expect(deliveredReport.incoming).toHaveLength(1);
    expect(deliveredReport.incoming[0]).toMatchObject({
      cancelled: true,
      observation: "New crack in upper hinge",
      status: success.receipt,
    });
    expect(JSON.stringify(deliveredReport)).not.toContain(
      "Private while reloading",
    );
    setRecipient(false);
    expect((await get(b.page, workB)).reports.incoming).toEqual([]);
    const receive = root(workB) + "/duty-report";
    await tenantPost(
      b.page.request,
      receive,
      { ...success.command, requestId: requestId(), acknowledge: true },
      404,
    );
    setRecipient(true);
    await b.page.goto("/work/" + memberB);
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    const inbox = b.page.getByRole("region", { name: "Duty report inbox" });
    await expect(inbox.getByText("New crack in upper hinge")).toBeVisible();
    await expect(inbox.getByText(/Declaration cancelled/)).toBeVisible();
    const acknowledged = await turn(
      b.page,
      inbox.getByRole("button", { name: "Acknowledge receipt" }),
    );
    expect(acknowledged.receipt).toMatchObject({
      state: "acknowledged",
      declaration: posted.id,
      point,
    });
    expect(
      await (
        await tenantPost(b.page.request, receive, acknowledged.command, 200)
      ).json(),
    ).toEqual(acknowledged.receipt);
    await expect(inbox).toHaveCount(0);
    expect((await get(a.page, workA)).reports.personal).toEqual([
      acknowledged.receipt,
    ]);
    expect(
      sql(
        `SELECT count(*) FROM secpal.duty_report WHERE declaration='${posted.id}'`,
      ),
    ).toBe("3");
    setRecipient(false);
    const updated = await get(b.page, workB);
    expect(
      updated.brief.sources.find((s) => s.entry === link.entry)?.knownFor,
    ).toEqual([point]);
    expect(updated.brief.journalReady).toEqual([]);
    const command = { declaration: posted.id, point };
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-journal",
      command,
      404,
    );
    expect(
      await (
        await tenantPost(
          a.page.request,
          root(workA) + "/duty-journal",
          command,
          200,
        )
      ).json(),
    ).toEqual(link);
    const secondNote = "Second worker private note";
    const finding = {
      book,
      confirmed: true,
      decision: "accepted",
      note: secondNote,
      requestId: requestId(),
      revision: updated.revision,
      checks: [
        {
          point,
          state: "exception",
          observation: "Further crack on lower hinge",
          report: true,
          collective: false,
          journal: "matter",
        },
      ],
    };
    await tenantPost(
      b.page.request,
      root(workB) + "/duty",
      { ...finding, checks: [{ ...finding.checks[0], report: false }] },
      400,
    );
    await tenantPost(
      b.page.request,
      root(workB) + "/duty",
      { ...finding, checks: [{ ...finding.checks[0], journal: null }] },
      400,
    );
    const pending: ApiModels.DutyDocument = await (
      await tenantPost(b.page.request, root(workB) + "/duty", finding, 200)
    ).json();
    expect(pending.journal).toBeUndefined();
    expect(pending.statement.note).toBe(secondNote);
    const pendingTarget = { declaration: pending.id, point };
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-journal",
      pendingTarget,
      404,
    );
    await tenantPost(
      a.page.request,
      root(workA) + "/duty-journal",
      pendingTarget,
      404,
    );
    expect(
      sql(`SELECT count(*) FROM secpal.guard_entry WHERE book_id='${book}'`),
    ).toBe("2");
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | 33554432 | 1073741824 WHERE tenant_id='${tenant}' AND id='${role}'`,
    );
    const laterPost = async () =>
      (
        await tenantPost(
          b.page.request,
          root(workB) + "/duty-journal",
          pendingTarget,
          200,
        )
      ).json();
    const [first, again] = await Promise.all([laterPost(), laterPost()]);
    expect(first).toEqual(again);
    const final = await get(b.page, workB);
    expect(final.history[0]).toEqual(pending);
    expect(final.posted).toEqual([first]);
    expect(final.journalQueue).toEqual({
      unstaffed: false,
      entries: false,
      matters: false,
      movements: false,
      tasks: [],
    });
    // This declaration is cancelled after acknowledgement. Neither the
    // transmission nor the separately authorized posting is undone.
    setRecipient(true);
    const forB = {
      ...pendingTarget,
      requestId: requestId(),
      acknowledge: false,
    };
    const checkNotes = async () => {
      const firstView = await get(a.page, workA);
      const secondView = await get(b.page, workB);
      expect(firstView.history.map((d) => d.statement.note)).toEqual(
        expect.arrayContaining([confirm.note, posted.statement.note]),
      );
      expect(
        secondView.history.find((d) => d.id === pending.id)?.statement.note,
      ).toBe(secondNote);
      expect(JSON.stringify(firstView)).not.toContain(secondNote);
      expect(JSON.stringify(secondView)).not.toContain(confirm.note);
      expect(JSON.stringify(secondView)).not.toContain(posted.statement.note!);
      for (const view of [firstView, secondView]) {
        const shared = JSON.stringify([
          view.reports,
          view.journalQueue,
          view.brief,
        ]);
        for (const marker of [confirm.note, posted.statement.note!, secondNote])
          expect(shared).not.toContain(marker);
      }
    };
    await checkNotes();
    const sentForB = await (
      await tenantPost(a.page.request, path, forB, 200)
    ).json();
    await checkNotes();
    const seenByB = await (
      await tenantPost(
        b.page.request,
        receive,
        { ...forB, requestId: requestId(), acknowledge: true },
        200,
      )
    ).json();
    await cancelOriginal(b.page, workB, pending);
    const cancelledB = await get(b.page, workB);
    expect(cancelledB.reports.personal).toEqual([seenByB]);
    expect(cancelledB.reports.receipts).toEqual([sentForB, seenByB]);
    expect(cancelledB.posted).toContainEqual(first);
    expect(cancelledB.cancelled).toContain(pending.id);
    expect(
      cancelledB.history.find((d) => d.id === pending.id)?.statement.note,
    ).toBe(secondNote);
    expect(JSON.stringify(cancelledB)).not.toContain(confirm.note);
    setRecipient(false);
    // A's assignment has ended before deferred delivery. The fixture
    // exercises the booking boundary after historical verification.
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET valid_until=statement_timestamp() WHERE membership_id='${memberA}' AND role_id IN ('${planner}','${role}')`,
    );
    const captured = run("dotnet", [
      fixture,
      "exercise-duty-recovery",
      posted.id,
    ]);
    expect(captured.status, captured.stderr).toBe(0);
    const offline = captured.stdout.trim();
    const deferred = { declaration: offline, point };
    await tenantPost(
      a.page.request,
      root(workA) + "/duty-journal",
      deferred,
      404,
    );
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-journal",
      deferred,
      404,
    );
    // A second active book must not disclose workload or content from the
    // first. B retains personal historical receipts independently of scope.
    sql(`SET ROLE secpal_migration;
          UPDATE secpal.tenant_role SET permissions=(1::bigint << 53) + 16777216 + 262144 WHERE id='${role}'`);
    const otherView = () => differentArea(b.page, workB);
    const isolated = (value: ApiModels.DutyView) => {
      expect(value.journalQueue.unstaffed).toBe(false);
      expect(value.journalQueue.tasks).toEqual([]);
      expect(value.reports.unstaffed).toBe(false);
      expect(value.reports.outgoing).toEqual([]);
      expect(value.reports.incoming).toEqual([]);
      expect(JSON.stringify(value)).not.toContain(offline);
      expect(JSON.stringify(value)).not.toContain(
        "New damage during offline inspection",
      );
    };
    isolated(await otherView());
    isolated(await get(b.page, workB));
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=(11::bigint << 53) + 16777216 + 262144 + 33554432 + 1073741824 WHERE id='${role}'`,
    );
    isolated(await otherView());
    const unassigned = await get(b.page, workB);
    expect(unassigned.reports.unstaffed).toBe(true);
    expect(unassigned.reports.outgoing).toEqual([]);
    expect(unassigned.journalQueue).toEqual({
      unstaffed: true,
      entries: false,
      matters: false,
      movements: false,
      tasks: [],
    });
    expect(JSON.stringify(unassigned)).not.toContain(
      "New damage during offline inspection",
    );
    const openTasks = async () => {
      await b.page.goto("/work/" + memberB);
      await b.page
        .getByRole("tab", { name: "Take over duty", exact: true })
        .click();
      await b.page.getByLabel("Site", { exact: true }).selectOption(site);
      await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    };
    await openTasks();
    await expect(b.page.getByText(/No assigned handler/).first()).toBeVisible();
    const evidence = b.page.locator("details").filter({
      has: b.page
        .locator("summary")
        .filter({ hasText: "Transmission and receipt history" }),
    });
    await evidence.locator("summary").click();
    await expect(evidence.getByText(/In the site inbox/)).toBeVisible();
    await expect(evidence.getByText(/Receipt acknowledged/)).toBeVisible();
    await expect(b.page.getByText(/Declaration cancelled/)).toBeVisible();
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | (256::bigint << 53),duty_actions=2 WHERE tenant_id='${tenant}' AND id='${role}'`,
    );
    isolated(await otherView());
    const assigned = await get(b.page, workB);
    expect(assigned.reports.unstaffed).toBe(false);
    expect(
      assigned.reports.outgoing.map((item) => item.status.declaration),
    ).toEqual([offline]);
    expect(
      assigned.reports.outgoing.every(
        (item) => item.status.state === "pending" && !item.observation,
      ),
    ).toBe(true);
    expect(assigned.journalQueue).toMatchObject({
      unstaffed: false,
      entries: true,
      matters: true,
      movements: false,
      tasks: [
        {
          target: deferred,
          matchMovement: false,
          ready: true,
          label: "Door hinge",
          observation: "New damage during offline inspection",
        },
      ],
    });
    expect(JSON.stringify(assigned.journalQueue)).not.toMatch(
      /Synthetic offline recovery|First worker private note|Side hinge worn|membership|account|signature/i,
    );
    await openTasks();
    const queue = b.page.getByRole("region", {
      name: "Pending logbook actions at this site",
    });
    await expect(
      queue.getByText("New damage during offline inspection"),
    ).toBeVisible();
    const responsePromise = b.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root(workB) + "/duty-journal",
    );
    await queue.getByRole("button", { name: /Record in logbook/ }).click();
    const queuedResponse = await responsePromise;
    expect(queuedResponse.status(), await queuedResponse.text()).toBe(200);
    const delivered: ApiModels.DutyPosting = await queuedResponse.json();
    expect(delivered).toMatchObject(deferred);
    expect(
      await (
        await tenantPost(
          b.page.request,
          root(workB) + "/duty-journal",
          deferred,
          200,
        )
      ).json(),
    ).toEqual(delivered);
    await expect(queue).toHaveCount(0);
    expect(
      sql(`SELECT count(*) FROM secpal.duty_journal j
      JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.id)=(j.tenant_id,j.site_id,j.declaration)
      JOIN secpal.guard_entry e ON (e.tenant_id,e.site_id,e.id)=(j.tenant_id,j.site_id,j.entry_id)
      WHERE d.id='${offline}' AND d.membership_id='${memberA}' AND j.membership_id='${memberB}' AND e.creator_membership='${memberB}'`),
    ).toBe("1");
    expect(
      (await get(b.page, workB)).history.some((d) => d.id === offline),
    ).toBe(false);
    writeFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "duty-warehouse.json"),
      JSON.stringify({
        site,
        book,
        otherBook,
        basis: posted.id,
        entries: [matter.entryId, link.entry, first.entry, delivered.entry],
      }),
    );
    expect(
      sql(`SELECT count(*) FROM secpal.guard_entry WHERE book_id='${book}'`),
    ).toBe("4");
    expect(
      sql(`SELECT count(*) FROM secpal.duty_journal WHERE site_id='${site}'`),
    ).toBe("3");
    const priorQuery = { book: otherBook, priorTasks: { book } };
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-view",
      priorQuery,
      404,
    );
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.guard_book SET archived_at=statement_timestamp() WHERE id='${book}'`,
    );
    try {
      isolated(await otherView());
      const prior = await (
        await tenantPost(
          b.page.request,
          root(workB) + "/duty-view",
          priorQuery,
          200,
        )
      ).json();
      expect(prior.brief.book).toBe("Second warehouse");
      expect(
        prior.reports.outgoing.map(
          (item: ApiModels.DutyReportTask) => item.status.declaration,
        ),
      ).toEqual([offline]);
      expect(prior.reports.outgoing[0].book).toBe("Warehouse");
      expect(prior.reports.outgoing[0].observation).toBe("");
      await b.page.goto("/work/" + memberB);
      await b.page
        .getByRole("tab", { name: "Take over duty", exact: true })
        .click();
      await b.page.getByLabel("Site", { exact: true }).selectOption(site);
      const tasks = b.page.getByLabel("Duty area for outstanding actions");
      await expect(tasks).toBeVisible();
      const outgoing = b.page.getByRole("region", {
        name: "Pending duty reports",
      });
      await expect(outgoing).toHaveCount(0);
      await tasks.selectOption(book);
      await expect(outgoing.getByText("Warehouse · Door hinge")).toBeVisible();
      await tasks.selectOption("");
      await expect(outgoing).toHaveCount(0);
    } finally {
      sql(
        `SET ROLE secpal_migration; UPDATE secpal.guard_book SET archived_at=NULL WHERE id='${book}'`,
      );
    }
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions - 33554432 - 1073741824 WHERE tenant_id='${tenant}' AND id='${role}'`,
    );
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-journal",
      pendingTarget,
      404,
    );
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id IN ('${role}','${planner}');
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    for (const [file, { device, context }] of [
      ["tenant-operations-A-keys", a],
      ["tenant-operations-B-keys", b],
    ] as const) {
      const { credentials } = await device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: device.authenticatorId },
      );
      saveCredential(file, credentials);
      await context.close();
    }
  }
});

test("duty custody keeps a reviewed original separate from accepted declarations", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(75000);
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  a.page.setDefaultTimeout(9000);
  b.page.setDefaultTimeout(9000);
  const workA = await selectOperationsTenant(a.page, "Elbe Security GmbH");
  const workB = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberA = workA.split("/").at(-1)!;
  const memberB = workB.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberA}'`,
  );
  const { site, book, otherBook, basis } = JSON.parse(
    readFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "duty-warehouse.json"),
      "utf8",
    ),
  ) as Warehouse & { otherBook: string; basis: string };
  const role = randomUUID();
  const root = (work: string) => work + "/sites/" + site + "/guard-log";
  try {
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
        ('${tenant}','${role}','Review ${role}', (1::bigint << 53) + 16777216 + 262144);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id
      WHERE m.id IN ('${memberA}','${memberB}')`);
    // A held upload is neither a declaration nor an instruction to post.
    const heldUpload = run("dotnet", [fixture, "exercise-duty-held", basis]);
    expect(heldUpload.status, heldUpload.stderr).toBe(0);
    const heldId = heldUpload.stdout.trim();
    const custody = directoryForDuty(tenant);
    const beforeReview = custody.snapshot();
    const binding = sql(
      `SELECT encode(sha256(uuid_send(tenant_id)||uuid_send(site_id)||
        uuid_send(membership_id)||uuid_send(request_id)),'hex')
        FROM secpal.duty_capture WHERE request_id='${heldId}'`,
    );
    type Sealed = { binding: string; capture: string; review?: string };
    const sealed = (rows: Sealed[]) => rows.find((v) => v.binding === binding)!;
    const original = sealed(beforeReview.dutyHeld);
    expect(Object.keys(original).sort()).toEqual(["binding", "capture"]);
    expect(original.capture).toMatch(/^[a-f0-9]{64}$/);
    const heldPath = root(workB) + "/duty-held";
    const reviewPath = root(workB) + "/duty-review";
    await tenantPost(b.page.request, heldPath, { book }, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=4 WHERE id='${role}'`,
    );
    await tenantPost(b.page.request, heldPath, { book }, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | (32::bigint << 53) WHERE id='${role}'`,
    );
    await proveOperationsHardware(b.page);
    await proveOperationsHardware(a.page);
    expect(
      await (
        await tenantPost(
          a.page.request,
          root(workA) + "/duty-held",
          { book },
          200,
        )
      ).json(),
    ).toEqual([]);
    expect(
      await (
        await tenantPost(b.page.request, heldPath, { book: otherBook }, 200)
      ).json(),
    ).toEqual([]);
    const heldCases = async (): Promise<ApiModels.DutyHeld[]> =>
      (await tenantPost(b.page.request, heldPath, { book }, 200)).json();
    const held = await heldCases();
    expect(held).toHaveLength(1);
    expect(held[0]!).toMatchObject({
      book,
      cause: "authority-changed",
      decision: "accepted",
      resolution: null,
    });
    expect(Object.keys(held[0]!).sort()).toEqual([
      "book",
      "cause",
      "decision",
      "digest",
      "earliest",
      "expires",
      "latest",
      "received",
      "resolution",
      "zone",
    ]);
    const scope = root(workB) + "/duty-schedule";
    const custodyGroups = async (): Promise<ApiModels.DutyGroup[]> =>
      (
        await (await tenantPost(b.page.request, scope, { book }, 200)).json()
      ).groups.filter((g: ApiModels.DutyGroup) => g.withheld);
    await tenantPost(b.page.request, scope, { book }, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=28 WHERE id='${role}'`,
    );
    const protectedCase = (await custodyGroups())[0]!;
    expect(protectedCase).toMatchObject({
      latest: null,
      disposal: null,
      holds: [],
    });
    expect(JSON.stringify(protectedCase)).not.toContain(heldId);
    await tenantPost(
      b.page.request,
      root(workB) + "/duty-erasure",
      {
        requestId: requestId(),
        book,
        original: protectedCase.original,
        withheld: true,
        revision: "0".repeat(64),
        confirmed: true,
      },
      409,
    );
    const caseData = {
      requestId: requestId(),
      digest: held[0]!.digest,
      book,
      outcome: "recheck",
      reason: "Verify the hinge in person",
    };
    await tenantPost(
      a.page.request,
      root(workA) + "/duty-review",
      caseData,
      404,
    );
    await tenantPost(
      b.page.request,
      reviewPath,
      { ...caseData, book: otherBook },
      404,
    );
    await tenantPost(
      b.page.request,
      reviewPath,
      { ...caseData, reason: "" },
      400,
    );
    await b.page.goto("/work/" + memberB);
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    const heldPanel = b.page.locator("details").filter({
      has: b.page
        .locator("summary")
        .filter({ hasText: "Review withheld offline declarations" }),
    });
    await heldPanel.locator("summary").first().click();
    await expect(
      heldPanel.getByText(/Authority can no longer be established/),
    ).toBeVisible();
    await heldPanel.getByLabel("New inspection required on site").check();
    await heldPanel.getByLabel("Reason").fill(caseData.reason);
    for (const width of [320, 1280]) {
      await b.page.setViewportSize({ width, height: 880 });
      const area = b.page.getByLabel("Duty area", { exact: true });
      await expect(area.locator("option:checked")).toHaveText("Warehouse");
      await expect(
        heldPanel.getByText("Original worker decision · Accepted duty"),
      ).toBeVisible();
      await expect(
        heldPanel.getByText(/Not accepted by the server/),
      ).toBeVisible();
      await expect(heldPanel.getByLabel("Reason")).toHaveValue(caseData.reason);
      const choices = heldPanel.getByRole("radio");
      await expect(choices).toHaveCount(2);
      const boxes = await choices.evaluateAll((nodes) =>
        nodes.map((node) => {
          const bounds = (
            node as HTMLInputElement
          ).labels![0]!.getBoundingClientRect();
          return {
            height: bounds.height,
            top: bounds.top,
            bottom: bounds.bottom,
            width: bounds.width,
          };
        }),
      );
      for (const box of boxes) {
        expect(box.height).toBeGreaterThanOrEqual(44);
        expect(box.width).toBeGreaterThanOrEqual(44);
      }
      expect(boxes[1]!.top - boxes[0]!.bottom).toBeGreaterThanOrEqual(8);
      expect(
        await b.page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(width);
      expect(
        (
          await new AxeBuilder({ page: b.page })
            .withRules(["target-size"])
            .analyze()
        ).violations,
      ).toEqual([]);
    }
    const reviewResponse = b.page.waitForResponse((r) =>
      r.url().endsWith("/duty-review"),
    );
    await heldPanel
      .getByRole("button", { name: "Record review decision" })
      .click();
    const reviewed = await reviewResponse;
    expect(reviewed.status()).toBe(200);
    const review = reviewed.request().postDataJSON();
    const resolution = await reviewed.json();
    await expect(heldPanel.getByRole("status")).toContainText(caseData.reason);
    await checkDutyAlerts(
      b.page,
      "appearance",
      "New inspection required on site",
    );
    expect((await heldCases())[0]!.resolution).toEqual(resolution);
    const resolvedCase = (await custodyGroups())[0]!;
    expect(new Date(resolvedCase.latest!).getTime()).toBe(
      new Date(resolution.recorded).getTime(),
    );
    expect(resolvedCase.disposal?.revision).toBeNull();
    expect(
      await (await tenantPost(b.page.request, reviewPath, review, 200)).json(),
    ).toEqual(resolution);
    await tenantPost(
      b.page.request,
      reviewPath,
      { ...review, reason: "Changed" },
      409,
    );
    await tenantPost(
      b.page.request,
      reviewPath,
      { ...review, requestId: requestId() },
      409,
    );
    const afterReview = custody.snapshot();
    expect(afterReview.duty).toEqual(beforeReview.duty);
    const resolved = sealed(afterReview.dutyHeld);
    expect(resolved).toEqual({
      ...original,
      review: expect.stringMatching(/^[a-f0-9]{64}$/),
    });
    expect(custody.check(afterReview, "advance").status).toBe(0);
    expect(custody.check(beforeReview, "advance").status).not.toBe(0);
    for (const replacement of [
      [],
      [{ ...resolved, capture: "0".repeat(64) }],
      [{ ...resolved, review: "0".repeat(64) }],
    ]) {
      const dutyHeld = afterReview.dutyHeld.flatMap((v: Sealed) =>
        v.binding === binding ? replacement : [v],
      );
      expect(
        custody.check({ ...afterReview, dutyHeld }, "advance").status,
      ).not.toBe(0);
    }
    expect(custody.check(afterReview, "snapshot").status).toBe(0);
    expect(
      run(resolve("../scripts/verify-guard-evidence"), [
        "duty-reference",
        custody.directory,
        site,
        heldId,
      ]).status,
    ).not.toBe(0);
    expect(
      sql(
        `SELECT count(*) FROM secpal.duty_review WHERE original='${heldId}' AND membership_id='${memberB}' AND author='${memberA}'`,
      ),
    ).toBe("1");
    expect(
      sql(
        `SELECT count(*) FROM secpal.duty_event WHERE request_id='${heldId}'`,
      ),
    ).toBe("0");
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=0 WHERE id='${role}'`,
    );
    await tenantPost(b.page.request, heldPath, { book }, 404);
    await tenantPost(b.page.request, reviewPath, review, 404);
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${role}';
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    for (const [file, { device, context }] of [
      ["tenant-operations-A-keys", a],
      ["tenant-operations-B-keys", b],
    ] as const) {
      const { credentials } = await device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: device.authenticatorId },
      );
      saveCredential(file, credentials);
      await context.close();
    }
  }
});

test("duty retention protects live notices, pending outcomes and holds", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(75000);
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  b.page.setDefaultTimeout(9000);
  const workB = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberB = workB.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberB}'`,
  );
  const { site, book, otherBook, basis } = JSON.parse(
    readFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "duty-warehouse.json"),
      "utf8",
    ),
  ) as Warehouse & { otherBook: string; basis: string };
  const role = randomUUID();
  const retention = randomUUID();
  const root = (work: string) => work + "/sites/" + site + "/guard-log";
  try {
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
        ('${tenant}','${role}','Retention ${role}', (33::bigint << 53) + 16777216 + 262144);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id
      WHERE m.id='${memberB}'`);
    await proveOperationsHardware(b.page);
    const aged = run("dotnet", [fixture, "exercise-duty-aged", basis]);
    expect(aged.status, aged.stderr).toBe(0);
    const expired = aged.stdout.trim();
    const periods = root(workB) + "/duty-period";
    const holds = root(workB) + "/duty-hold";
    const schedule = root(workB) + "/duty-schedule";
    const rules = async (target = book): Promise<ApiModels.DutySchedule> =>
      (
        await tenantPost(b.page.request, schedule, { book: target }, 200)
      ).json();
    const policy = {
      requestId: requestId(),
      company: false,
      purpose: "all",
      days: 10,
      previous: 0,
    };
    await tenantPost(b.page.request, schedule, { book }, 404);
    await tenantPost(b.page.request, periods, policy, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | (128::bigint << 53) WHERE id='${role}'`,
    );
    await tenantPost(
      b.page.request,
      periods,
      { ...policy, company: true },
      404,
    );
    const setPeriod = async (input: ApiModels.DutyPeriodInput) =>
      (await tenantPost(b.page.request, periods, input, 200)).json();
    const siteVersion = await setPeriod(policy);
    expect(await setPeriod(policy)).toEqual(siteVersion);
    await tenantPost(b.page.request, periods, { ...policy, days: 20 }, 409);
    expect((await rules()).groups).toEqual([]);
    const baseHold = {
      requestId: requestId(),
      book,
      original: basis,
      previous: 0,
      reviewDays: 5,
      reason: "Preserve the hinge record",
    };
    await tenantPost(b.page.request, holds, baseHold, 404);
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
        ('${tenant}','${retention}','Periods ${retention}',128::bigint << 53);
      INSERT INTO secpal.tenant_assignment(tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from)
      SELECT t.id,m.id,'${retention}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp()
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberB}';
      UPDATE secpal.tenant_role SET duty_actions=8 WHERE id='${role}'`);
    const special = {
      ...policy,
      company: true,
      purpose: "report",
      days: 15,
      requestId: requestId(),
    };
    await tenantPost(b.page.request, periods, special, 422);
    expect((await rules()).periods).toEqual([siteVersion]);
    const combined = await setPeriod({
      ...special,
      company: false,
      days: 12,
      requestId: requestId(),
    });
    await setPeriod(special);
    await tenantPost(
      b.page.request,
      periods,
      {
        ...special,
        company: false,
        days: null,
        previous: 1,
        requestId: requestId(),
      },
      422,
    );
    const photoRule = {
      ...policy,
      requestId: requestId(),
      purpose: "photo",
      days: 11,
    };
    const impossible = await tenantPost(
      b.page.request,
      periods,
      photoRule,
      422,
    );
    expect(await impossible.json()).toMatchObject({
      reason: "duty_photo_period",
    });
    expect((await rules()).periods.some((p) => p.purpose === "photo")).toBe(
      false,
    );
    await setPeriod({ ...photoRule, requestId: requestId(), days: 2 });
    await tenantPost(
      b.page.request,
      periods,
      { ...policy, requestId: requestId(), purpose: "declaration", days: 1 },
      422,
    );
    expect((await rules(otherBook)).groups).toEqual([]);
    const item = async () =>
      (await rules()).groups.find((g) => g.original === basis)!;
    const retained = await item();
    expect(
      retained.deadlines.find((d) => d.purpose === "report")?.period,
    ).toEqual(combined);
    expect(
      retained.deadlines.find((d) => d.purpose === "declaration")?.period,
    ).toEqual(siteVersion);
    expect(
      new Date(
        retained.deadlines.find((d) => d.purpose === "report")!.until!,
      ).getTime() - new Date(retained.latest!).getTime(),
    ).toBe(12 * 86400000);
    await tenantPost(
      b.page.request,
      holds,
      { ...baseHold, book: otherBook },
      404,
    );
    await tenantPost(b.page.request, holds, { ...baseHold, reason: "" }, 400);
    await b.page.goto("/work/" + memberB);
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    const panel = b.page.locator("details").filter({
      has: b.page
        .locator("summary")
        .filter({ hasText: "Retention and deletion holds" }),
    });
    await panel.locator("summary").first().click();
    const group = panel.getByText(new RegExp(basis.slice(-8))).locator("..");
    await group.getByRole("button", { name: "Place deletion hold" }).click();
    await group.getByLabel(/Review in days/).fill("5");
    await group.getByLabel("Reason").fill(baseHold.reason);
    const holding = b.page.waitForResponse((r) =>
      r.url().endsWith("/duty-hold"),
    );
    await group.getByRole("button", { name: "Confirm deletion hold" }).click();
    const recorded = await holding;
    expect(recorded.status()).toBe(200);
    const placed = await recorded.json();
    await expect(group.getByText(/Deletion hold placed/)).toContainText(
      baseHold.reason,
    );
    expect((await item()).holds).toEqual([placed]);
    expect(
      await (
        await tenantPost(
          b.page.request,
          holds,
          recorded.request().postDataJSON(),
          200,
        )
      ).json(),
    ).toEqual(placed);
    await tenantPost(b.page.request, holds, baseHold, 409);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=16 WHERE id='${role}'`,
    );
    expect((await item()).holds).toEqual([{ ...placed, reason: null }]);
    const release = {
      ...baseHold,
      requestId: requestId(),
      previous: 1,
      reviewDays: null,
      reason: "Evidence check complete",
    };
    await tenantPost(b.page.request, holds, release, 404);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET duty_actions=8 WHERE id='${role}'`,
    );
    await tenantPost(b.page.request, holds, release, 200);
    expect((await item()).holds).toMatchObject([
      placed,
      { ordinal: 2, reason: release.reason, reviewAt: null },
    ]);
    const erasePath = root(workB) + "/duty-erasure";
    const checkAged = async () =>
      (await rules()).groups.find((g) => g.original === expired)!;
    expect((await checkAged()).disposal).toBeNull();
    const erase = {
      book,
      original: expired,
      revision: "0".repeat(64),
      confirmed: true,
      requestId: requestId(),
    };
    await tenantPost(b.page.request, erasePath, erase, 404);
    await tenantPost(
      b.page.request,
      holds,
      { ...baseHold, requestId: requestId(), original: expired },
      200,
    );
    // Keep one explicit, time-limited test grant for the independent
    // retention service. The custody exercise withdraws it after erasure.
    const disposer = randomUUID();
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions,duty_actions) VALUES
        ('${tenant}','${disposer}','Duty disposal ${disposer}',(33::bigint << 53) + 16777216 + 262144,16);
      INSERT INTO secpal.tenant_assignment(tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,valid_until,site_id)
      SELECT t.id,m.id,'${disposer}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),statement_timestamp()+interval '1 hour','${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberB}'`);
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions | (4::bigint << 53) WHERE id='${role}'`,
    );
    const changeNotice = async (
      target?: string,
      minutes?: string,
      withdraw = false,
    ) => {
      const current: ApiModels.DutyView = await (
        await tenantPost(
          b.page.request,
          root(workB) + "/duty-view",
          { book },
          200,
        )
      ).json();
      return (await (
        await tenantPost(
          b.page.request,
          root(workB) + "/duty",
          {
            book,
            revision: current.revision,
            requestId: requestId(),
            confirmed: true,
            decision: withdraw ? "withdrawn" : "notice",
            target,
            minutes,
            reason: target ? "Gate changed" : null,
            note: withdraw
              ? null
              : minutes
                ? "Use entrance one"
                : "Use entrance two",
          },
          200,
        )
      ).json()) as ApiModels.DutyDocument;
    };
    const originalNotice = await changeNotice(undefined, "43200");
    const noticeGroup = async () =>
      (await rules()).groups.find((g) => g.original === originalNotice.id)!;
    const activeNotice = await noticeGroup();
    expect(activeNotice).toMatchObject({
      latest: null,
      notice: { state: "active", count: 1 },
      disposal: { revision: null, pending: true },
    });
    expect(activeNotice.deadlines.every((d) => !d.until)).toBe(true);
    const correctedNotice = await changeNotice(originalNotice.id);
    expect(await noticeGroup()).toMatchObject({
      latest: null,
      notice: { state: "indefinite", count: 2, end: null },
      disposal: { revision: null, pending: true },
    });
    await tenantPost(
      b.page.request,
      erasePath,
      { ...erase, original: originalNotice.id },
      409,
    );
    const revised = await changeNotice(correctedNotice.id, "28800");
    const lastNotice = await noticeGroup();
    expect(lastNotice.notice).toMatchObject({ count: 3, state: "active" });
    expect(
      Date.parse(lastNotice.notice!.end!) - Date.parse(revised.received),
    ).toBe(20 * 86400000);
    await tenantPost(
      b.page.request,
      holds,
      { ...baseHold, requestId: requestId(), original: originalNotice.id },
      200,
    );
    const withdrawn = await changeNotice(revised.id, undefined, true);
    const finished = await noticeGroup();
    expect(finished).toMatchObject({
      notice: { count: 4, state: "withdrawn" },
      disposal: { revision: null, pending: false },
    });
    expect(Date.parse(finished.latest!)).toBe(Date.parse(withdrawn.received));
    expect(finished.holds[0]!.reviewAt).toBeTruthy();
    expect(
      Date.parse(finished.deadlines[0]!.until!) -
        Date.parse(withdrawn.received),
    ).toBe(10 * 86400000);
    expect((await item()).disposal?.revision).toBeNull();
    expect((await checkAged()).disposal?.revision).toBeNull();
    await tenantPost(b.page.request, erasePath, erase, 409);
    await tenantPost(
      b.page.request,
      holds,
      { ...release, original: expired, requestId: requestId() },
      200,
    );
    const eligible = (await checkAged()).disposal!.revision!;
    expect(eligible).toHaveLength(64);
    await tenantPost(
      b.page.request,
      erasePath,
      { ...erase, revision: eligible, confirmed: false },
      400,
    );
    await tenantPost(
      b.page.request,
      erasePath,
      { ...erase, revision: eligible, original: basis },
      409,
    );
    await b.page.reload();
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    await panel.locator("summary").first().click();
    await expect(panel.getByText(/Latest change · Version 4/)).toContainText(
      "Notice withdrawn on",
    );
    await expect(
      panel.getByText(/Deletion hold active for the whole group/),
    ).toHaveCount(1);
    await panel.getByRole("button", { name: "Review erasure" }).click();
    const sendOrder = b.page.waitForResponse((r) =>
      r.url().endsWith("/duty-erasure"),
    );
    await panel
      .getByRole("button", { name: "Request permanent erasure" })
      .click();
    const placedOrder = await sendOrder;
    expect(placedOrder.status()).toBe(200);
    await expect(panel.getByText(/Erasure requested/)).toBeVisible();
    const order = placedOrder.request().postDataJSON();
    expect(order).toMatchObject({ original: expired, revision: eligible });
    expect(
      await (await tenantPost(b.page.request, erasePath, order, 200)).json(),
    ).toEqual(await placedOrder.json());
    await tenantPost(
      b.page.request,
      erasePath,
      { ...order, original: basis },
      409,
    );
    await tenantPost(
      b.page.request,
      erasePath,
      { ...order, requestId: requestId() },
      409,
    );
    expect((await checkAged()).disposal?.ordered).toBe(true);
    // A hold supersedes the order. Releasing it requires a fresh decision.
    await tenantPost(
      b.page.request,
      holds,
      { ...baseHold, requestId: requestId(), original: expired, previous: 2 },
      200,
    );
    expect((await checkAged()).disposal).toMatchObject({
      revision: null,
      ordered: false,
    });
    await tenantPost(
      b.page.request,
      holds,
      { ...release, requestId: requestId(), original: expired, previous: 3 },
      200,
    );
    const changed = (await checkAged()).disposal!;
    expect(changed.revision).not.toBe(eligible);
    expect(changed.ordered).toBe(false);
    await tenantPost(
      b.page.request,
      erasePath,
      { ...order, requestId: requestId() },
      409,
    );
    await tenantPost(
      b.page.request,
      erasePath,
      { ...order, requestId: requestId(), revision: changed.revision },
      200,
    );
    // The same scope granted again is a different authorization. A new
    // decision is required after the original assignment has been withdrawn.
    sql(`SET ROLE secpal_migration;
      UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${disposer}' AND revoked_at IS NULL;
      INSERT INTO secpal.tenant_assignment(tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,valid_until,site_id)
      SELECT t.id,m.id,'${disposer}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),statement_timestamp()+interval '1 hour','${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberB}'`);
    expect((await checkAged()).disposal).toMatchObject({
      ordered: false,
      authorityPending: true,
    });
    await tenantPost(
      b.page.request,
      erasePath,
      { ...order, requestId: requestId(), revision: changed.revision },
      200,
    );
    expect((await checkAged()).disposal).toMatchObject({
      ordered: true,
      authorityPending: false,
    });
    writeFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "duty-erasure.json"),
      JSON.stringify({
        site,
        expired,
        disposer,
        basis,
        book,
        source: originalNotice.id,
      }),
    );
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id IN ('${role}','${retention}');
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    for (const [file, { device, context }] of [
      ["tenant-operations-B-keys", b],
    ] as const) {
      const { credentials } = await device.connection.send(
        "WebAuthn.getCredentials",
        { authenticatorId: device.authenticatorId },
      );
      saveCredential(file, credentials);
      await context.close();
    }
  }
});

test("duty custody erasure requires separate review and explicit release", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  const work = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const memberB = work.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${memberB}'`,
  );
  const file = join(process.env.SECPAL_TEST_FIXTURE!, "duty-erasure.json");
  const data = JSON.parse(readFileSync(file, "utf8"));
  const { site, book, basis } = data;
  const role = randomUUID();
  const path = work + "/sites/" + site + "/guard-log/";
  const holds = path + "duty-hold";
  const erasePath = path + "duty-erasure";
  const rules = async (): Promise<ApiModels.DutySchedule> =>
    (
      await tenantPost(b.page.request, path + "duty-schedule", { book }, 200)
    ).json();
  const order = { book, confirmed: true };
  const baseHold = {
    book,
    previous: 0,
    reviewDays: 5,
    reason: "Preserve pending comparison",
  };
  const release = {
    book,
    previous: 1,
    reviewDays: null,
    reason: "Comparison complete",
  };
  try {
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions,duty_actions)
        VALUES ('${tenant}','${role}','Hold ${role}', (33::bigint << 53) + 16777216 + 262144,8);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
      FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
      JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${memberB}'`);
    await proveOperationsHardware(b.page);
    const older = run("dotnet", [
      fixture,
      "exercise-reviewed-duty",
      basis,
      memberB,
    ]);
    expect(older.status, older.stderr).toBe(0);
    const preserved = async () =>
      (await rules()).groups.find(
        (g) =>
          g.withheld &&
          g.latest &&
          Date.parse(g.latest) < Date.now() - 12 * 86400000,
      )!;
    const ready = await preserved();
    expect(ready.disposal?.revision).toHaveLength(64);
    const retainedOrder = {
      ...order,
      original: ready.original,
      requestId: requestId(),
      withheld: true,
      revision: ready.disposal!.revision,
    };
    await tenantPost(b.page.request, erasePath, retainedOrder, 200);
    await tenantPost(b.page.request, erasePath, retainedOrder, 200);
    const retain = {
      ...baseHold,
      requestId: requestId(),
      original: ready.original,
      withheld: true,
    };
    await tenantPost(b.page.request, holds, retain, 200);
    await tenantPost(b.page.request, holds, retain, 200);
    expect((await preserved()).disposal).toMatchObject({
      ordered: false,
      revision: null,
    });
    await tenantPost(
      b.page.request,
      holds,
      {
        ...release,
        requestId: requestId(),
        original: ready.original,
        withheld: true,
      },
      200,
    );
    const released = await preserved();
    expect(released.disposal?.ordered).toBe(false);
    expect(released.disposal?.revision).not.toEqual(retainedOrder.revision);
    await tenantPost(
      b.page.request,
      erasePath,
      { ...retainedOrder, requestId: requestId() },
      409,
    );
    await tenantPost(
      b.page.request,
      erasePath,
      {
        ...retainedOrder,
        requestId: requestId(),
        revision: released.disposal!.revision,
      },
      200,
    );
    expect((await preserved()).disposal?.ordered).toBe(true);
    writeFileSync(
      file,
      JSON.stringify({ ...data, withheld: older.stdout.trim() }),
    );
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${role}';
    DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`);
    const { credentials } = await b.device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: b.device.authenticatorId },
    );
    saveCredential("tenant-operations-B-keys", credentials);
    await b.context.close();
  }
});

for (const stage of ["before", "after"]) {
  test(
    "duty photo lifetime " + stage + " independent erasure",
    async ({ browser }, info) => {
      test.skip(
        info.project.name !== "desktop" || !fixture,
        "Uses the synthetic evidence and retention services",
      );
      const dir = process.env.SECPAL_TEST_FIXTURE!;
      const { site, book, source, basis, disposer } = JSON.parse(
        readFileSync(join(dir, "duty-erasure.json"), "utf8"),
      );
      const b = await signedInOperationsFixture(
        browser,
        "tenant-operations-B-keys",
      );
      const work = await selectOperationsTenant(b.page, "Elbe Security GmbH");
      const member = work.split("/").at(-1)!;
      const tenant = sql(
        `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${member}'`,
      );
      const role = randomUUID();
      const root = work + "/sites/" + site + "/guard-log/";
      const post = async (path: string, body: unknown, status = 200) => {
        const result = await tenantPost(
          b.page.request,
          root + path,
          body,
          status,
        );
        if (status === 200) return result.json();
      };
      const file = join(dir, "photo-erasure.json");
      const admitted =
        sql(
          `SELECT count(*) FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`,
        ) === "1";
      try {
        sql(`SET ROLE secpal_migration;
        INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}') ON CONFLICT DO NOTHING;
        INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions) VALUES
          ('${tenant}','${role}','Photo proof ${role}', (97::bigint << 53) + 16777216 + 262144);
        INSERT INTO secpal.tenant_assignment
          (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
        SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
        FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
        JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${member}'`);
        await proveOperationsHardware(b.page);
        if (stage === "before") {
          const picture = await b.page.evaluate(() => {
            const canvas = document.createElement("canvas");
            canvas.width = canvas.height = 32;
            return canvas.toDataURL("image/jpeg").split(",")[1]!;
          });
          // A separate withheld original has no accepted receipt. Its sealed
          // JPEG must survive the other worker's authorized photo erasure.
          const withheld = run(
            "dotnet",
            [fixture, "exercise-duty-held", basis],
            picture,
          );
          expect(withheld.status, withheld.stderr).toBe(0);
          const heldId = withheld.stdout.trim();
          expect(
            sql(`SELECT count(*) FROM secpal.duty_photo
            WHERE held_request='${heldId}' AND declaration IS NULL`),
          ).toBe("1");
          await post("duty-proof", { id: heldId }, 404);
          const capture = run(
            "dotnet",
            [fixture, "exercise-duty-photo", source],
            picture,
          );
          expect(capture.status, capture.stderr).toBe(0);
          const id = capture.stdout.trim();
          const proof = await post("duty-proof", { id });
          expect(proof.photos).toEqual([picture]);
          const receipt = JSON.parse(proof.document);
          const photo = receipt.photos[0].id;
          expect(
            await post("duty-photo", { declaration: id, photo }),
          ).toMatchObject({ bytes: picture });
          const list: ApiModels.DutySchedule = await post("duty-schedule", {
            book,
          });
          const group = list.groups.find((g) => g.original === id)!;
          expect(group.disposal).toMatchObject({
            photosOnly: true,
            ordered: false,
            pending: false,
          });
          expect(
            group.deadlines.find((d) => d.purpose === "photo")?.period?.days,
          ).toBe(2);
          expect(
            group.deadlines.find((d) => d.purpose === "declaration")?.period
              ?.days,
          ).toBe(10);
          const order = {
            requestId: requestId(),
            book,
            original: id,
            revision: group.disposal!.revision,
            confirmed: true,
          };
          await post("duty-erasure", order);
          await post("duty-erasure", order);
          const historical = run(
            "dotnet",
            [fixture, "exercise-reviewed-photo", basis, member],
            picture,
          );
          expect(historical.status, historical.stderr).toBe(0);
          const retained: ApiModels.DutySchedule = await post("duty-schedule", {
            book,
          });
          const partial = retained.groups.find(
            (g) => g.withheld && g.disposal?.photosOnly,
          )!;
          await post("duty-erasure", {
            ...order,
            requestId: requestId(),
            withheld: true,
            original: partial.original,
            revision: partial.disposal!.revision,
          });
          writeFileSync(
            file,
            JSON.stringify({
              id,
              photo,
              document: proof.document,
              withheld: partial.original,
            }),
          );
        } else {
          const { id, photo, document, withheld } = JSON.parse(
            readFileSync(file, "utf8"),
          );
          // Independent maintenance withdrew the original erasure authority.
          // Personal photo evidence alone cannot expose the disposal schedule.
          expect(
            sql(`SELECT bool_and(revoked_at IS NOT NULL) FROM secpal.tenant_assignment
              WHERE tenant_id='${tenant}' AND membership_id='${member}' AND site_id='${site}' AND role_id='${disposer}'`),
          ).toBe("t");
          await post("duty-schedule", { book }, 404);
          // Only Delete exposes the disposal decision. Add just this action
          // for one request at this site, then verify the withdrawal again.
          const inspection = randomUUID();
          sql(`SET ROLE secpal_migration;
            INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions,duty_actions)
            VALUES ('${tenant}','${inspection}','Photo disposal ${inspection}',0,16);
            INSERT INTO secpal.tenant_assignment
              (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,valid_until,site_id)
            SELECT tenant_id,membership_id,'${inspection}',scope_tenant_id,identity_epoch,tenant_epoch,
              statement_timestamp(),statement_timestamp()+interval '1 minute',site_id
            FROM secpal.tenant_assignment WHERE tenant_id='${tenant}' AND membership_id='${member}'
              AND site_id='${site}' AND role_id='${role}' AND revoked_at IS NULL`);
          try {
            const retained: ApiModels.DutySchedule = await post(
              "duty-schedule",
              {
                book,
              },
            );
            const preserved = retained.groups.find(
              (g) => g.withheld && g.original === withheld,
            )!;
            expect(preserved.photosErased).toBeTruthy();
            expect(preserved.disposal).toMatchObject({
              revision: null,
              ordered: false,
              photosOnly: false,
            });
          } finally {
            sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp()
              WHERE tenant_id='${tenant}' AND role_id='${inspection}' AND revoked_at IS NULL`);
          }
          await post("duty-schedule", { book }, 404);
          await post("duty-photo", { declaration: id, photo }, 404);
          const view: ApiModels.DutyView = await post("duty-view", { book });
          expect(view.history.find((d) => d.id === id)).toEqual(
            JSON.parse(document),
          );
          const closed = view.photoClosures.find((c) => c.declaration === id)!;
          const proof = await post("duty-proof", { id });
          expect(proof).toMatchObject({
            format: "secpal-duty-proof-v5",
            document,
            photos: [],
          });
          expect(Date.parse(proof.photosErased)).toBe(
            Date.parse(closed.erased),
          );
          const digest = readFileSync(
            join(dir, "photo-closure"),
            "utf8",
          ).trim();
          const verify = (value: unknown, extra: string[]) => {
            const path = join(dir, "photo-proof.json");
            writeFileSync(path, JSON.stringify(value));
            return run(resolve("../scripts/verify-guard-evidence"), [
              "duty",
              path,
              dutyLeaf(id),
              ...extra,
            ]);
          };
          expect(verify(proof, []).status).not.toBe(0);
          const option = ["--photo-closure", digest];
          expect(verify(proof, option).status).toBe(0);
          expect(
            verify({ ...proof, photos: ["YQ=="] }, option).status,
          ).not.toBe(0);
          expect(
            verify(
              { ...proof, photosErased: "2026-01-01T00:00:00.000000Z" },
              option,
            ).status,
          ).not.toBe(0);
        }
      } finally {
        sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${role}';
        ${admitted ? "" : `DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`}`);
        const { credentials } = await b.device.connection.send(
          "WebAuthn.getCredentials",
          { authenticatorId: b.device.authenticatorId },
        );
        saveCredential("tenant-operations-B-keys", credentials);
        await b.context.close();
      }
    },
  );
}

test("duty movement posting keeps the exact source across retry and restore", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(75000);
  const dir = process.env.SECPAL_TEST_FIXTURE!;
  const b = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  const work = await selectOperationsTenant(b.page, "Elbe Security GmbH");
  const member = work.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${member}'`,
  );
  const { site, book, basis } = JSON.parse(
    readFileSync(join(dir, "duty-warehouse.json"), "utf8"),
  ) as Warehouse & { basis: string };
  const role = randomUUID();
  const point = randomUUID();
  const root = work + "/sites/" + site + "/guard-log";
  const category = "5ec00000-0020-0040-0000-000000000000";
  const admitted =
    sql(
      `SELECT count(*) FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`,
    ) === "1";
  const view = async (): Promise<ApiModels.DutyView> =>
    (
      await tenantPost(b.page.request, root + "/duty-view", { book }, 200)
    ).json();
  try {
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}') ON CONFLICT DO NOTHING;
      INSERT INTO secpal.guard_category VALUES('${tenant}','${category}',NULL) ON CONFLICT DO NOTHING;
      INSERT INTO secpal.guard_template
        SELECT '${tenant}','${category}',NULL,'${randomUUID()}',NULL,'{"label":{"original":"Stock entry"},"fields":[]}',true,false
        WHERE NOT EXISTS (SELECT FROM secpal.guard_template WHERE tenant_id='${tenant}' AND category_id='${category}');
      INSERT INTO secpal.guard_retention_policy VALUES('${tenant}','${site}','${category}',30) ON CONFLICT DO NOTHING;
      INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions,duty_actions)
        VALUES ('${tenant}','${role}','Movement matching ${role}', (265::bigint << 53) + 16777216 + 262144 + 33554432 + (1::bigint << 41) + (1::bigint << 42) + (1::bigint << 52),32);
      INSERT INTO secpal.tenant_assignment
        (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
      SELECT t.id,m.id,'${role}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
        FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
        JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id='${member}'`);
    const plans = (await view()).plans!;
    const journal = plans.direct!.points[0]!.journal!;
    await tenantPost(
      b.page.request,
      root + "/duty-plans",
      {
        company: false,
        book,
        previous: plans.direct!.version,
        standard: plans.standard?.version ?? null,
        inherit: false,
        reportRules: true,
        journalRules: true,
        functionKinds: [],
        points: [
          {
            id: point,
            label: "Battery replacement",
            required: true,
            collective: false,
            allowNa: false,
            photo: false,
            action: null,
            journal: { ...journal, kind: "entry" },
          },
        ],
      },
      200,
    );
    const prepared = await view();
    expect(prepared.journalQueue.movements).toBe(true);
    writeFileSync(
      join(dir, "duty-movement.json.stock"),
      JSON.stringify(await readOperations(b.page, root + "/equipment")),
    );
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions - (1::bigint << 42) - (1::bigint << 52)
      WHERE tenant_id='${tenant}' AND id='${role}'`);
    writeFileSync(
      join(dir, "duty-movement.json.plan"),
      JSON.stringify(prepared.brief.plan),
    );
    const count = () =>
      Number(
        sql(
          `SELECT count(*) FROM secpal.guard_entry WHERE tenant_id='${tenant}' AND book_id='${book}'`,
        ),
      );
    const before = count();
    const captured = run("dotnet", [fixture, "exercise-duty-link", basis]);
    expect(captured.status, captured.stderr).toBe(0);
    const declaration = captured.stdout.trim();
    const target = { declaration, point };
    const task = async () =>
      (await view()).journalQueue.tasks.find(
        (t) => t.target.declaration === declaration,
      );
    expect(await task()).toMatchObject({
      target,
      matchMovement: true,
      ready: true,
    });
    const post = async (status: number) =>
      tenantPost(b.page.request, root + "/duty-journal", target, status);
    await post(409);
    expect(count()).toBe(before);
    const arrived = run("dotnet", [
      fixture,
      "exercise-duty-arrival",
      declaration,
    ]);
    expect(arrived.status, arrived.stderr).toBe(0);
    const movement = arrived.stdout.trim();
    expect(count()).toBe(before + 1);
    const access = (enabled: boolean) =>
      sql(
        `SET ROLE secpal_migration; UPDATE secpal.tenant_role SET permissions=permissions ${enabled ? "|" : "& ~"} (1::bigint << 41) WHERE tenant_id='${tenant}' AND id='${role}'`,
      );
    access(false);
    expect(await task()).toBeUndefined();
    expect((await view()).journalQueue.unstaffed).toBe(true);
    await post(404);
    access(true);
    await b.page.goto("/work/" + member);
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    const saved = b.page.waitForResponse(
      (r) => new URL(r.url()).pathname === root + "/duty-journal",
    );
    await b.page
      .getByRole("button", {
        name: "Match movement entry · Battery replacement",
        exact: true,
      })
      .click();
    const response = await saved;
    expect(response.status(), await response.text()).toBe(200);
    const link: ApiModels.DutyPosting = await response.json();
    expect(link).toMatchObject({ declaration, point, movement });
    expect(await (await post(200)).json()).toEqual(link);
    expect(await task()).toBeUndefined();
    expect(count()).toBe(before + 1);
    expect(
      sql(`SELECT count(*) FROM secpal.duty_journal j JOIN secpal.equipment_event e
       ON (e.tenant_id,e.site_id,e.id,e.journal)=(j.tenant_id,j.site_id,j.linked_movement,j.entry_id)
       JOIN secpal.guard_entry g ON (g.tenant_id,g.site_id,g.id,g.last_event)=(j.tenant_id,j.site_id,j.entry_id,j.version)
       WHERE j.declaration='${declaration}' AND j.membership_id='${member}' AND j.point='${point}'
         AND j.linked_movement='${movement}' AND g.book_id='${book}' AND j.version='${link.version}'
         AND j.entry_id='${link.entry}' AND g.creator_membership<>j.membership_id`),
    ).toBe("1");
    writeFileSync(join(dir, "duty-linked.json"), JSON.stringify(link));

    // Two ordinary events can share a title and an instant. Rank only
    // inside their own category, independently of open matter threads.
    const extra = randomUUID(),
      version = randomUUID();
    sql(`SET ROLE secpal_migration;
      INSERT INTO secpal.guard_category VALUES ('${tenant}','${extra}','${site}');
      INSERT INTO secpal.guard_template VALUES ('${tenant}','${extra}','${site}','${version}',NULL,
        '{"label":{"original":"Perimeter rounds"},"fields":[]}',true,false);
      INSERT INTO secpal.guard_retention_policy VALUES ('${tenant}','${site}','${extra}',30);
      UPDATE secpal.tenant_role SET permissions=permissions | 1073741824 WHERE tenant_id='${tenant}' AND id='${role}'`);
    const current = await view();
    const matter = current.brief.sources.find(
      (s) => s.open && s.title === "Door does not latch",
    )!;
    expect(matter.category?.original).toBe("Warehouse observation");
    const add = async (
      second: boolean,
      title: string,
      time: string,
      parent?: string,
    ): Promise<ApiModels.GuardReceipt> =>
      (
        await tenantPost(
          b.page.request,
          root + "/entries",
          {
            bookId: book,
            requestId: requestId(),
            confidential: false,
            occurredAt: time,
            categoryId: second ? extra : journal.category,
            templateVersion: second ? version : journal.version,
            content: {
              title,
              answers: {},
              notes: "Public reading only on demand",
            },
            matterId: parent,
          },
          201,
        )
      ).json();
    const when = new Date(Date.now() - 10000).toISOString();
    const old = await add(true, "Earlier entry", "2026-10-25T02:24:00+02:00");
    const one = await add(true, "Routine check", when);
    const two = await add(false, "Routine check", when);
    const contribution = await add(false, "Door aligned", when, matter.entry);
    await add(true, "Late older entry", "2026-10-25T02:23:00+02:00");
    const latest = await view();
    expect(latest.revision).not.toBe(current.revision);
    const byId = (id: string) =>
      latest.brief.sources.find((s) => s.entry === id);
    expect(byId(one.entryId)).toMatchObject({
      standalone: true,
      category: { original: "Perimeter rounds" },
    });
    expect(byId(two.entryId)).toMatchObject({
      standalone: true,
      category: { original: "Warehouse observation" },
    });
    expect(byId(contribution.entryId)).toMatchObject({
      parent: matter.entry,
      open: false,
    });
    expect(byId(old.entryId)).toBeUndefined();
    expect(JSON.stringify(latest.brief)).not.toContain(
      "Public reading only on demand",
    );
    const read = (item: ApiModels.GuardReceipt, status: number, scope = book) =>
      tenantPost(
        b.page.request,
        root + "/duty-source",
        { book: scope, entry: item.entryId, version: item.version },
        status,
      );
    await read(old, 404);
    await read({ ...one, version: two.version }, 404);
    await read(one, 404, randomUUID());
    await b.page.reload();
    await b.page
      .getByRole("tab", { name: "Take over duty", exact: true })
      .click();
    await b.page.getByLabel("Site", { exact: true }).selectOption(site);
    await b.page.getByLabel("Duty area", { exact: true }).selectOption(book);
    const thread = b.page
      .getByRole("group", { name: "Door does not latch", exact: true })
      .first();
    await expect(thread).toContainText("Contributions to this matter");
    await expect(thread).toContainText("Door aligned");
    await expect(
      b.page.getByText(/Warehouse observation · Routine check/).first(),
    ).toBeVisible();
    const event = b.page.getByText(/Perimeter rounds · Routine check/).first();
    await expect(event).toBeVisible();
    await expect(b.page.getByText(/Late older entry/)).toHaveCount(0);
    const detail = event
      .locator("..")
      .getByRole("button", { name: "Show entry details" });
    const close = event
      .locator("..")
      .getByRole("button", { name: "Hide entry details" });
    const viewport = b.page.viewportSize()!;
    for (const width of [320, 1280]) {
      await b.page.setViewportSize({ width, height: 800 });
      let calls = 0;
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      await b.page.route("**/duty-source", async (route) => {
        if (++calls === 1) {
          await gate;
          await route.continue();
        } else await route.fulfill({ status: 503 });
      });
      await detail.focus();
      await b.page.keyboard.press("Enter");
      try {
        await expect(detail).toHaveAttribute("aria-busy", "true");
        await expect(detail).toBeFocused();
        await b.page.keyboard.press("Space");
        await expect.poll(() => calls).toBe(1);
      } finally {
        release();
      }
      await expect(
        b.page.getByText("Public reading only on demand"),
      ).toBeVisible();
      await expect(close).toBeFocused();
      await b.page.keyboard.press("Space");
      await expect(detail).toBeFocused();
      await b.page.keyboard.press("Space");
      await expect(
        b.page.getByText(/Details for this version are unavailable/),
      ).toBeVisible();
      await expect(detail).toBeFocused();
      await expect(event).toBeVisible();
      await expect(b.page.getByText(/Server data as of/).first()).toBeVisible();
      expect(calls).toBe(2);
      await b.page.unroute("**/duty-source");
    }
    await b.page.setViewportSize(viewport);
    for (const id of [one.entryId, two.entryId, contribution.entryId])
      await expect(b.page.locator("body")).not.toContainText(id);
    sql(`SET ROLE secpal_migration; UPDATE secpal.guard_book SET archived_at=statement_timestamp()
         WHERE tenant_id='${tenant}' AND site_id='${site}' AND id='${book}'`);
    try {
      await read(one, 404);
      const journalBeforeChange = count();
      const change = run("dotnet", [
        fixture,
        "exercise-duty-change",
        declaration,
      ]);
      expect(change.status, change.stderr).toBe(0);
      const amendment = change.stdout.trim();
      expect(
        sql(`SELECT count(*) FROM secpal.duty_event d JOIN secpal.duty_event a
        ON (d.tenant_id,d.site_id,d.membership_id,d.book_id,d.target)=(a.tenant_id,a.site_id,a.membership_id,a.book_id,a.id)
        WHERE d.id='${amendment}' AND a.id='${declaration}' AND d.kind='supplemented'
          AND d.document::jsonb->'brief'=a.document::jsonb->'brief'
          AND d.document::jsonb#>>'{capture,change,head}'=a.id::text`),
      ).toBe("1");
      expect(count()).toBe(journalBeforeChange);
    } finally {
      sql(`SET ROLE secpal_migration; UPDATE secpal.guard_book SET archived_at=NULL
        WHERE tenant_id='${tenant}' AND site_id='${site}' AND id='${book}'`);
    }
  } finally {
    sql(`SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${role}';
    ${admitted ? "" : `DELETE FROM secpal.guard_logbook_admission WHERE tenant_id='${tenant}'`}`);
    const { credentials } = await b.device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: b.device.authenticatorId },
    );
    saveCredential("tenant-operations-B-keys", credentials);
    await b.context.close();
  }
});

test("guard logbook uses scoped WORK, protected recipients and immutable evidence", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the isolated synthetic WORK artifact",
  );
  test.setTimeout(155_000);
  const fixtureDirectory = process.env.SECPAL_TEST_FIXTURE!;
  const company = "Elbe Security GmbH";
  const a = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const alternate = await signedInOperationsFixture(
    browser,
    "tenant-operations-B-keys",
  );
  const primary = await signedInOperationsFixture(browser, "tenant-Dual-key");
  const staff = await signedInOperationsFixture(
    browser,
    "tenant-Tenant A only-key",
    true,
  );
  const aWork = await selectOperationsTenant(a.page, company);
  const primaryWork = await selectOperationsTenant(primary.page, company);
  const alternateWork = await selectOperationsTenant(alternate.page, company);
  const staffWork = await selectOperationsTenant(staff.page, company);
  const aMember = aWork.split("/").at(-1)!;
  const primaryMember = primaryWork.split("/").at(-1)!;
  const alternateMember = alternateWork.split("/").at(-1)!;
  const staffMember = staffWork.split("/").at(-1)!;
  const sites = (await readOperations(a.page, `${aWork}/sites`)).sites as {
    id: string;
    name: string;
  }[];
  const site = sites.find((item) => item.name === "Same-day access review")!.id;
  const other = sites.find(
    (item) => item.name !== "Same-day access review",
  )!.id;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id = '${aMember}'`,
  );
  const root = (work: string, selected = site) =>
    `${work}/sites/${selected}/guard-log`;
  const post = <T>(
    page: Page,
    work: string,
    path: string,
    body: unknown,
    status = 200,
  ) =>
    tenantPost(page.request, `${root(work)}/${path}`, body, status).then(
      async (response) =>
        status === 200 || status === 201
          ? ((await response.json()) as T)
          : (undefined as T),
    );

  const picture = await staff.page.evaluate(() => {
    const canvas = document.createElement("canvas");
    canvas.width = 20;
    canvas.height = 20;
    const context = canvas.getContext("2d")!;
    context.fillStyle = "#55aadd";
    context.fillRect(0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/jpeg").split(",")[1]!;
  });
  const pdfPage = await staff.context.newPage();
  await pdfPage.setContent("<p>Synthetic guard attachment</p>");
  const pdfPath = join(fixtureDirectory, "guard-import.pdf");
  const pdf = (await pdfPage.pdf({ path: pdfPath })).toString("base64");
  await pdfPage.close();
  const pdfCheck = run("/opt/secpal/qpdf/bin/qpdf", [
    "--suppress-recovery",
    "--check",
    pdfPath,
  ]);
  expect(pdfCheck.status, pdfCheck.stderr).toBe(0);

  // The byte fixture exercises transport and authorization. The independent
  // OTS test exercises real proof serialization and the Bitcoin trust policy.
  const anchorProof = Buffer.alloc(96, 42).toString("base64");
  function publishProofFixture(entryId: string) {
    const data = JSON.parse(
      sql(`SELECT jsonb_build_array(
      secpal.guard_custody_authority(tenant_id),
      jsonb_build_array(jsonb_build_array(site_id, entry_id, id, encode(checkpoint, 'hex'),
        repeat('ab', 32), '${anchorProof}')))
      FROM secpal.guard_evidence WHERE tenant_id = '${tenant}' AND entry_id = '${entryId}'
      ORDER BY position DESC LIMIT 1`),
    ) as unknown[];
    expect(
      sql(`SET ROLE secpal_guard_ots_publisher;
      SELECT secpal.guard_publish_ots('${tenant}', '${JSON.stringify(data[0])}', '${JSON.stringify(data[1])}');`)
        .split("\n")
        .at(-1),
    ).toBe("t");
  }

  expect((await a.page.request.get(`${root(aWork)}/setup`)).status()).toBe(404);
  sql(`SET ROLE secpal_migration;
    INSERT INTO secpal.guard_logbook_admission VALUES ('${tenant}');
    WITH role AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES ('${tenant}', 'Synthetic logbook administrator', 1099511627775)
      RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, valid_from)
    SELECT t.id, m.id, role.id, t.id, u.authority_epoch, t.authority_epoch, statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id = m.tenant_id
    JOIN secpal.user_identity u ON u.account_id = m.account_id CROSS JOIN role WHERE m.id = '${aMember}'`);
  const critical = (path: string, value: unknown) =>
    tenantPost(a.page.request, path, value, 403);
  const routesInput = { primary: primaryMember, alternate: alternateMember };
  await critical(`${root(aWork)}/routes`, routesInput);
  const claimedProof = await a.page.request.post(`${root(aWork)}/routes`, {
    headers: {
      Origin: origin,
      "X-CSRF-Token": await csrf(a.page.request),
      "X-Hardware-Verified": "true",
      "X-Work-Endpoint": "qualified",
    },
    data: routesInput,
  });
  expect(claimedProof.status()).toBe(403);
  expect(await claimedProof.json()).toEqual({ reason: "hardware" });
  await critical(`${aWork}/guard-log/retention`, {
    categoryId: null,
    days: 30,
  });
  const aSession =
    sql(`SELECT encode(s.hash, 'hex') FROM secpal.identity_session s
    JOIN secpal.tenant_selection selected ON selected.session_hash = s.hash
    WHERE selected.membership_id = '${aMember}' ORDER BY s.expires_at DESC LIMIT 1`);
  expect(
    (await a.page.request.get(`${root(aWork)}/offline-review`)).status(),
  ).toBe(404);
  await proveOperationsHardware(a.page);
  const siteRead = 262144;
  const ordinary =
    siteRead +
    2 ** 24 +
    2 ** 25 +
    2 ** 26 +
    2 ** 29 +
    2 ** 30 +
    2 ** 31 +
    2 ** 35;
  const recipient = siteRead + 2 ** 24 + 2 ** 32 + 2 ** 35 + 2 ** 36;
  for (const [name, permissions] of [
    ["Guard worker", ordinary],
    ["Confidential guard recipient", recipient],
  ]) {
    await tenantPost(a.page.request, `${aWork}/roles`, { name, permissions });
  }
  const roles = (await readOperations(a.page, `${aWork}/roles`)) as {
    id: string;
    name: string;
  }[];
  const workerRole = roles.find((item) => item.name === "Guard worker")!.id;
  const receiverRole = roles.find(
    (item) => item.name === "Confidential guard recipient",
  )!.id;
  for (const [membershipId, roleId] of [
    [staffMember, workerRole],
    [primaryMember, receiverRole],
    [alternateMember, receiverRole],
    [alternateMember, workerRole],
  ]) {
    await tenantPost(a.page.request, `${aWork}/assignments`, {
      membershipId,
      roleId,
      siteId: site,
    });
  }
  expect(
    (await staff.page.request.get(`${root(staffWork, other)}/setup`)).status(),
  ).toBe(404);
  await post(a.page, aWork, "books", { name: null }, 204);
  await post(a.page, aWork, "books", { name: "Gate control" }, 204);
  await post(
    a.page,
    aWork,
    "routes",
    { primary: primaryMember, alternate: alternateMember },
    204,
  );
  await tenantPost(a.page.request, `${aWork}/guard-log/retention`, {
    categoryId: null,
    days: 30,
  });
  const setup = (await readOperations(
    staff.page,
    `${root(staffWork)}/setup`,
  )) as ApiModels.GuardSetup;
  const first = setup.books.find((item) => item.general)!.id;
  const second = setup.books.find((item) => item.name === "Gate control")!.id;
  // Exercise the real validators, scoped encrypted original and stable replay.
  const dutyRole = randomUUID();
  sql(`SET ROLE secpal_migration;
    INSERT INTO secpal.tenant_role(tenant_id,id,name,permissions)
      VALUES ('${tenant}','${dutyRole}','Duty camera fixture',(99::bigint << 53));
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from,site_id)
    SELECT t.id,m.id,'${dutyRole}',t.id,u.authority_epoch,t.authority_epoch,statement_timestamp(),'${site}'
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id WHERE m.id IN ('${aMember}','${alternateMember}')`);
  let dutyPhoto: ApiModels.DutyPhotoTarget;
  try {
    const view = await post<ApiModels.DutyView>(a.page, aWork, "duty-view", {
      book: first,
    });
    const statement = {
      book: first,
      requestId: requestId(),
      revision: view.revision,
      decision: "refused",
      note: "Damaged gate",
      confirmed: true,
    };
    const request = {
      statement,
      attachments: [{ source: "imported", bytes: picture }],
    };
    const submit = () =>
      post<ApiModels.DutyDocument>(
        a.page,
        aWork,
        "duty-with-attachments",
        request,
      );
    const saved = await submit();
    expect(await submit()).toEqual(saved);
    expect(saved.photos).toHaveLength(1);
    dutyPhoto = { declaration: saved.id, photo: saved.photos![0]!.id };
    await post(a.page, aWork, "duty", statement, 409);
    const changed = await a.page.evaluate(() => {
      const canvas = document.createElement("canvas");
      canvas.width = 32;
      canvas.height = 32;
      return canvas.toDataURL("image/jpeg").split(",")[1]!;
    });
    await post(
      a.page,
      aWork,
      "duty-with-attachments",
      { statement, attachments: [{ source: "imported", bytes: changed }] },
      409,
    );
    expect(await post(a.page, aWork, "duty-photo", dutyPhoto)).toMatchObject({
      bytes: picture,
    });
    await post(alternate.page, alternateWork, "duty-photo", dutyPhoto, 404);
    const proof = await post<ApiModels.DutyProof>(a.page, aWork, "duty-proof", {
      id: saved.id,
    });
    const reference = dutyLeaf(saved.id);
    const file = join(fixtureDirectory, "duty-photo.json");
    const verify = (value: unknown) => {
      writeFileSync(file, JSON.stringify(value));
      return run(resolve("../scripts/verify-guard-evidence"), [
        "duty",
        file,
        reference,
      ]);
    };
    expect(proof.photos).toEqual([picture]);
    expect(verify(proof).status).toBe(0);
    expect(verify({ ...proof, photos: [] }).status).not.toBe(0);
    expect(verify({ ...proof, photos: ["YQ=="] }).status).not.toBe(0);
    const capture = run(
      "dotnet",
      [fixture, "exercise-duty-recovery", saved.id],
      picture,
    );
    expect(capture.status, capture.stderr).toBe(0);
    const offlineId = capture.stdout.trim();
    const offline = await post<ApiModels.DutyProof>(
      a.page,
      aWork,
      "duty-proof",
      { id: offlineId },
    );
    expect(offline.photos).toEqual([picture]);
    expect(offline.format).toBe("secpal-duty-proof-v4");
    const trusted = dutyLeaf(offlineId);
    writeFileSync(file, JSON.stringify(offline));
    expect(
      run(resolve("../scripts/verify-guard-evidence"), ["duty", file, trusted])
        .status,
    ).toBe(0);
    expect(
      sql(
        `SELECT count(*) FROM secpal.duty_photo WHERE declaration='${saved.id}'`,
      ),
    ).toBe("1");
  } finally {
    sql(
      `SET ROLE secpal_migration; UPDATE secpal.tenant_assignment SET revoked_at=statement_timestamp() WHERE role_id='${dutyRole}'`,
    );
  }
  await post(a.page, aWork, "duty-photo", dutyPhoto, 404);
  const technical = setup.templates.find(
    (item) => item.form.label.en === "Technical fault",
  )!;
  const infoCategory = setup.templates.find(
    (item) => item.form.label.en === "Information",
  )!;
  const labels = (original: string, de?: string) => ({ original, de });
  const additional = {
    key: "fault_kind",
    kind: "single",
    required: false,
    label: labels("Fault type", "Störungsart"),
    choices: [{ key: "sensor", label: labels("Sensor") }],
  };

  const record = (
    category = technical,
    bookId = first,
  ): ApiModels.GuardRecord => ({
    requestId: requestId(),
    bookId,
    categoryId: category.categoryId,
    templateVersion: category.version,
    occurredAt: "2026-10-25T02:25:00+02:00",
    capturedAt: "2026-12-01T04:05:06.123456Z",
    content: {
      title: "Gate stuck",
      notes: null,
      answers:
        category.categoryId === technical.categoryId
          ? { affected: "Gate 2" }
          : {},
    },
    confidential: false,
    route: null,
    expectedRecipient: null,
    openMatter: false,
    matterId: null,
  });
  await post(
    staff.page,
    staffWork,
    "entries",
    { ...record(), content: { title: "Missing field", answers: {} } },
    400,
  );
  const input = { ...record(), openMatter: true };
  const races = await Promise.all([
    tenantPost(
      staff.page.request,
      `${root(staffWork)}/entries`,
      input,
      [200, 201],
    ),
    tenantPost(
      staff.page.request,
      `${root(staffWork)}/entries`,
      input,
      [200, 201],
    ),
  ]);
  const receipts = await Promise.all(races.map((item) => item.json()));
  expect(receipts[0]).toEqual(receipts[1]);
  const receipt = receipts[0] as ApiModels.GuardReceipt;
  writeFileSync(join(fixtureDirectory, "guard-first-id"), receipt.entryId);
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-initial.json"),
    sql(`SELECT secpal.guard_custody_snapshot('${tenant}')`),
  );
  const firstProof = await post<ApiModels.GuardProof>(a.page, aWork, "proof", {
    entryId: receipt.entryId,
    version: receipt.version,
  });
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-first-proof.json"),
    JSON.stringify(firstProof),
  );
  await post(
    staff.page,
    staffWork,
    "entries",
    { ...input, occurredAt: "2026-10-25T02:25:00+01:00" },
    409,
  );

  await post(
    a.page,
    aWork,
    "templates",
    {
      categoryId: technical.categoryId,
      previousVersion: technical.version,
      enabled: true,
      confidentialDefault: false,
      form: {
        ...technical.form,
        fields: [...technical.form.fields, additional],
      },
    },
    201,
  );
  await post(staff.page, staffWork, "entries", record(), 409);
  await post(
    a.page,
    aWork,
    "templates",
    {
      categoryId: null,
      previousVersion: null,
      enabled: true,
      confidentialDefault: false,
      form: { label: labels("Gate briefing"), fields: [] },
    },
    201,
  );
  const current = (await readOperations(
    staff.page,
    `${root(staffWork)}/setup`,
  )) as ApiModels.GuardSetup;
  expect(
    current.templates.some(
      (item) =>
        item.siteId === site && item.form.label.original === "Gate briefing",
    ),
  ).toBe(true);
  const revised = current.templates.find(
    (item) => item.categoryId === technical.categoryId,
  )!;
  expect(revised.version).not.toBe(technical.version);
  await post(
    staff.page,
    staffWork,
    "entries",
    {
      ...record(revised),
      content: {
        title: "Invalid selection",
        answers: { affected: "Gate 2", fault_kind: "invalid" },
      },
    },
    400,
  );

  const update = (
    kind: string,
    expectedVersion: string,
    extra?: Partial<ApiModels.GuardChange>,
  ): ApiModels.GuardChangeTarget => ({
    entryId: receipt.entryId,
    change: {
      requestId: requestId(),
      expectedVersion,
      kind,
      reason: "Synthetic evidence",
      occurredAt: null,
      content: null,
      ...extra,
    },
  });
  const correction = update("corrected", receipt.version, {
    content: {
      title: "Gate jammed",
      notes: null,
      answers: { affected: "Gate 2" },
    },
  });
  await post(primary.page, primaryWork, "change", correction, 404);
  const corrected = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "change",
    correction,
  );
  await post(
    staff.page,
    staffWork,
    "change",
    update("supplemented", receipt.version, { content: input.content }),
    409,
  );
  const protectedSupplement = {
    ...update("supplemented", corrected.version, {
      content: {
        title: "Gate jammed",
        notes: "Follow-up detail",
        answers: { persists: "unknown" },
      },
    }),
    attachments: [{ source: "imported", bytes: picture }],
  };
  const supplemented = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "supplement-with-attachments",
    protectedSupplement,
  );
  expect(
    await post(
      staff.page,
      staffWork,
      "supplement-with-attachments",
      protectedSupplement,
    ),
  ).toEqual(supplemented);
  const followup = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "entries",
    {
      ...record(infoCategory, second),
      occurredAt: "2026-10-25T02:25:00+01:00",
      matterId: receipt.entryId,
      content: {
        title: "Alternate entrance checked",
        notes: "Use gate 1",
        answers: {},
      },
    },
    201,
  );
  const closed = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "change",
    update("closed", supplemented.version),
  );
  expect(
    (
      await post<ApiModels.GuardPage>(staff.page, staffWork, "query", {
        openMatters: true,
      })
    ).entries,
  ).toEqual([]);
  const reopened = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "change",
    update("reopened", closed.version),
  );
  expect(
    (
      await post<ApiModels.GuardPage>(staff.page, staffWork, "query", {
        matterId: receipt.entryId,
      })
    ).entries.map((item) => item.id),
  ).toEqual([followup.entryId, receipt.entryId]);
  await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "change",
    {
      entryId: followup.entryId,
      change: { ...update("flagged", followup.version).change },
    },
    404,
  );
  const flagged = await post<ApiModels.GuardReceipt>(
    a.page,
    aWork,
    "change",
    update("flagged", reopened.version),
  );
  const held = await post<ApiModels.GuardReceipt>(
    a.page,
    aWork,
    "change",
    update("held", flagged.version),
  );

  const routeDirectory = (await readOperations(
    staff.page,
    `${root(staffWork)}/routes`,
  )) as ApiModels.GuardRouteDirectory;
  expect(routeDirectory.routes.map((item) => item.membershipId)).toEqual([
    primaryMember,
    alternateMember,
  ]);
  const confidential = {
    ...record(infoCategory),
    openMatter: true,
    confidential: true,
    route: "alternate",
    expectedRecipient: alternateMember,
    content: { title: "Synthetic protected report", notes: null, answers: {} },
  };
  await post(
    staff.page,
    staffWork,
    "entries",
    { ...confidential, expectedRecipient: primaryMember },
    409,
  );
  const secret = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "entries-with-attachments",
    { record: confidential, attachments: [{ source: "imported", bytes: pdf }] },
    201,
  );
  publishProofFixture(secret.entryId);
  await post(
    primary.page,
    primaryWork,
    "history",
    { entryId: secret.entryId },
    404,
  );
  await post(a.page, aWork, "history", { entryId: secret.entryId }, 404);
  await post(
    primary.page,
    primaryWork,
    "proof",
    { entryId: secret.entryId },
    404,
  );
  const primaryInbox = await post<ApiModels.GuardPage>(
    primary.page,
    primaryWork,
    "query",
    { confidential: true },
  );
  expect(primaryInbox).toEqual({ entries: [], next: null });
  const privateHistory = await post<ApiModels.GuardHistoryPage>(
    alternate.page,
    alternateWork,
    "history",
    { entryId: secret.entryId },
  );
  expect(privateHistory.changes[0]?.content?.title).toBe(
    "Synthetic protected report",
  );
  const privateTarget = {
    ...secret,
    attachmentId: privateHistory.changes[0]!.attachments![0]!.id,
  };
  expect(
    await post(alternate.page, alternateWork, "attachment", privateTarget),
  ).toEqual({ type: "application/pdf", bytes: pdf });
  for (const [page, work] of [
    [a.page, aWork],
    [primary.page, primaryWork],
    [staff.page, staffWork],
  ] as const) {
    await post(page, work, "attachment", privateTarget, 404);
    await post(page, work, "attachment-access", privateTarget, 404);
  }
  writeFileSync(
    join(fixtureDirectory, "guard-purged-original"),
    privateTarget.attachmentId,
  );
  const general = await post<ApiModels.GuardPage>(
    alternate.page,
    alternateWork,
    "query",
    {},
  );
  expect(general.entries.map((item) => item.id)).toEqual([
    followup.entryId,
    receipt.entryId,
  ]);
  expect(
    (
      await post<ApiModels.GuardPage>(a.page, aWork, "query", {
        search: "protected",
      })
    ).entries,
  ).toEqual([]);
  expect(
    (
      await post<ApiModels.GuardPage>(a.page, aWork, "query", {
        bookId: second,
      })
    ).entries.map((item) => item.id),
  ).toEqual([followup.entryId]);

  const historical = await post<ApiModels.GuardHistoryPage>(
    staff.page,
    staffWork,
    "history",
    { entryId: receipt.entryId },
  );
  expect(historical.changes[0]?.content?.answers).toEqual({
    affected: "Gate 2",
  });
  expect(historical.changes[1]?.content?.answers).toEqual({
    affected: "Gate 2",
  });
  expect(historical.changes[2]?.content?.answers).toEqual({
    affected: "Gate 2",
    persists: "unknown",
  });
  const original = historical.changes[2]!.attachments![0]!;
  const target = { ...supplemented, attachmentId: original.id };
  expect(await post(staff.page, staffWork, "attachment", target)).toEqual({
    type: "image/jpeg",
    bytes: picture,
  });
  await post(
    staff.page,
    staffWork,
    "attachment",
    { ...target, version: receipt.version },
    404,
  );
  await tenantPost(
    staff.page.request,
    `${root(staffWork, other)}/attachment`,
    target,
    404,
  );
  const objectPath = join(
    process.env.SECPAL_GUARD_ATTACHMENT_DIRECTORY!,
    tenant.replaceAll("-", ""),
    `${original.id.replaceAll("-", "")}.bin`,
  );
  const stored = readFileSync(objectPath);
  expect(stored.includes(Buffer.from(picture, "base64"))).toBe(false);
  try {
    const changed = Buffer.from(stored);
    changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
    writeFileSync(objectPath, changed);
    await post(staff.page, staffWork, "attachment", target, 503);
    writeFileSync(objectPath, stored.subarray(0, 12));
    await post(staff.page, staffWork, "attachment", target, 503);
  } finally {
    writeFileSync(objectPath, stored);
  }
  expect(historical.changes.map((item) => item.kind)).toEqual([
    "recorded",
    "corrected",
    "supplemented",
    "closed",
    "reopened",
    "flagged",
    "held",
  ]);
  const proof = await post<ApiModels.GuardProof>(a.page, aWork, "proof", {
    entryId: receipt.entryId,
    version: receipt.version,
  });
  expect(proof.checkpoint.position).toBe("7");
  expect(proof.externalAnchor).toBeUndefined();
  const attachmentProof = await post<ApiModels.GuardProof>(
    a.page,
    aWork,
    "proof",
    supplemented,
  );
  expect(attachmentProof.format).toBe("secpal-guard-evidence-v2");
  expect(attachmentProof.checkpoint.digest).toBe(proof.checkpoint.digest);
  expect(JSON.stringify(attachmentProof.document)).toContain(
    createHash("sha256").update(Buffer.from(picture, "base64")).digest("hex"),
  );
  writeFileSync(
    join(fixtureDirectory, "guard-attachment-proof.json"),
    JSON.stringify(attachmentProof),
  );
  writeFileSync(
    join(fixtureDirectory, "guard-original.jpg"),
    Buffer.from(picture, "base64"),
  );
  writeFileSync(join(fixtureDirectory, "guard-original-id"), original.id);
  publishProofFixture(receipt.entryId);
  const anchored = await post<ApiModels.GuardProof>(a.page, aWork, "proof", {
    entryId: receipt.entryId,
    version: receipt.version,
  });
  expect(anchored).toEqual({
    ...proof,
    externalAnchor: {
      format: "secpal-guard-opentimestamps-v1",
      nonce: "ab".repeat(32),
      proof: anchorProof,
    },
  });
  const confidentialProof = await post<ApiModels.GuardProof>(
    alternate.page,
    alternateWork,
    "proof",
    { entryId: secret.entryId },
  );
  expect(confidentialProof.externalAnchor?.proof).toBe(anchorProof);
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-proof.json"),
    JSON.stringify(proof),
  );
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-proof-head"),
    proof.checkpoint.digest + "\n",
  );
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-tenant"),
    tenant + "\n",
  );
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-held"),
    receipt.entryId + "\n",
  );
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-purge"),
    secret.entryId + "\n",
  );
  await post<ApiModels.GuardReceipt>(a.page, aWork, "change", {
    entryId: followup.entryId,
    change: update("cancelled", followup.version).change,
  });
  expect(
    (
      await post<ApiModels.GuardPage>(a.page, aWork, "query", { changed: true })
    ).entries.map((item) => item.change),
  ).toEqual(["cancelled", "held"]);

  await staff.page.goto(`/work/${staffMember}`);
  await staff.page.getByRole("tab", { name: "Wachbuch", exact: true }).click();
  await staff.page.getByLabel("Objekt", { exact: true }).selectOption(site);
  await staff.page.getByRole("tab", { name: "Ereignis erfassen" }).click();
  await staff.page
    .getByLabel("Ereigniskategorie")
    .selectOption(technical.categoryId);
  await staff.page
    .getByRole("button", { name: "Aktuelle Zeit übernehmen" })
    .click();
  await staff.page.getByLabel("Kurzbeschreibung").fill("Mobile Teststörung");
  await staff.page
    .getByLabel("Betroffene Anlage oder Bereich")
    .fill("Anlage 7");
  await staff.page.getByLabel("Besteht die Störung fort?").selectOption("no");
  await staff.page
    .getByText("Für das Objektwachbuch berechtigte Kollegen", { exact: true })
    .click();
  await staff.context.setOffline(true);
  await expect(staff.page.getByLabel("Kurzbeschreibung")).toHaveCount(0);
  await expect(staff.page.getByText(/Zugang erneut geprüft/)).toBeVisible();
  await staff.context.setOffline(false);
  await expect(staff.page.getByLabel("Kurzbeschreibung")).toHaveValue(
    "Mobile Teststörung",
  );

  const [originalChooser] = await Promise.all([
    staff.page.waitForEvent("filechooser"),
    staff.page.getByRole("button", { name: "Dateien auswählen" }).click(),
  ]);
  await originalChooser.setFiles({
    name: "synthetic-camera-detail.jpg",
    mimeType: "image/jpeg",
    buffer: Buffer.from(picture, "base64"),
  });
  const entryRoute = `**${root(staffWork)}/entries-with-attachments`;
  await staff.page.route(entryRoute, (route) => route.abort());
  await staff.page
    .getByRole("button", { name: "Speichern", exact: true })
    .click();
  await expect(
    staff.page.getByText(/Speicherung ist unbestätigt/),
  ).toBeVisible();
  await expect(
    staff.page.getByText("Der Server hat die Speicherung bestätigt."),
  ).toHaveCount(0);
  await staff.page.unroute(entryRoute);
  await staff.page
    .getByRole("button", { name: "Denselben Vorgang erneut senden" })
    .click();
  await expect(
    staff.page.getByText("Der Server hat die Speicherung bestätigt."),
  ).toBeVisible();
  await staff.page.getByRole("tab", { name: "Chronologie" }).click();
  await expect(
    staff.page.getByRole("heading", { name: "Mobile Teststörung" }),
  ).toBeVisible();
  await expect(
    staff.page.getByText(/Besteht die Störung fort\?.*Nein/),
  ).toBeVisible();

  await post(a.page, aWork, "retention", { categoryId: null, days: 20 }, 204);
  await tenantPost(a.page.request, `${aWork}/guard-log/retention`, {
    categoryId: technical.categoryId,
    days: 40,
  });
  await post(staff.page, staffWork, "entries", record(revised), 409);
  await post(
    a.page,
    aWork,
    "retention",
    { categoryId: technical.categoryId, days: 25 },
    204,
  );
  // Dedicated synthetic fixture grant. Existing logbook rights do not imply custody.
  expect((await a.page.request.get(`${root(aWork)}/equipment`)).status()).toBe(
    404,
  );
  sql(`SET ROLE secpal_migration;
    WITH role AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
      VALUES ('${tenant}', 'Synthetic equipment operator', 9005000231485440) RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,identity_epoch,tenant_epoch,valid_from)
    SELECT t.id,m.id,role.id,t.id,u.authority_epoch,t.authority_epoch,statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id CROSS JOIN role WHERE m.id='${aMember}'`);
  sql(`SET ROLE secpal_migration;
    WITH role AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
      VALUES ('${tenant}', 'Synthetic equipment intake', ${2 ** 41 + 2 ** 43 + siteRead}) RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,site_id,identity_epoch,tenant_epoch,valid_from)
    SELECT t.id,m.id,role.id,t.id,'${site}',u.authority_epoch,t.authority_epoch,statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id CROSS JOIN role WHERE m.id='${primaryMember}'`);
  const stock = async () =>
    (await readOperations(
      a.page,
      `${root(aWork)}/equipment`,
    )) as ApiModels.EquipmentView;
  const admin = (input: ApiModels.EquipmentChange) =>
    post(a.page, aWork, "equipment-admin", input, 204);
  const book = (m: ApiModels.Movement, status = 200) =>
    post<ApiModels.GuardReceipt>(a.page, aWork, "equipment", m, status);
  await admin({
    action: "standard",
    policy: {
      days: 30,
      purpose: "Synthetic test",
      categories: { signature: 7 },
      receipt: "required",
    },
  });
  await admin({
    action: "place",
    place: { id: randomUUID(), name: "Gate A", control: "partial" },
  });
  const home = (await stock()).places[0]!.id;
  for (const kind of ["key", "radio"]) {
    await admin({
      action: "item",
      item: {
        kind,
        home,
        name: kind,
        managedBy: "Gate",
        owner: "Customer",
        serial: "00017",
        inventory: "000" + kind,
        mark: null,
      },
    });
    const item = (await stock()).items.find((i) => i.details.kind === kind)!;
    await admin({
      action: "rule",
      id: item.id,
      revision: item.revision,
      rule: { mode: "any", allowed: [] },
    });
    const current = await stock();
    const base = {
      item: item.id,
      policy: current.revision,
      revision: current.items.find((i) => i.id === item.id)!.revision,
      confirmed: true,
    };
    const initial = randomUUID();
    await book({
      ...base,
      id: initial,
      kind: "verify",
      previous: null,
      place: home,
      condition: "good",
      usable: true,
    });
    expect(
      sql(
        `SELECT count(*) FROM secpal.guard_entry WHERE id IN (SELECT journal FROM secpal.equipment_event WHERE id='${initial}')`,
      ),
    ).toBe("0");
  }
  await admin({
    action: "local",
    policy: {
      days: null,
      purpose: "Mapped",
      categories: null,
      receipt: null,
      journal: true,
    },
  });
  const ready = await stock();
  const key = ready.items.find((i) => i.details.kind === "key")!;
  const radio = ready.items.find((i) => i.details.kind === "radio")!;
  const label = { kind: "qr", value: "00071234" };
  const competing = await Promise.all(
    [key, radio].map(async (i) =>
      a.page.request.post(root(aWork) + "/equipment-admin", {
        headers: {
          Origin: origin,
          "X-CSRF-Token": await csrf(a.page.request),
        },
        data: {
          action: "label",
          id: i.id,
          label: { kind: "nfc", value: "00010203" },
        },
      }),
    ),
  );
  expect(competing.map((r) => r.status()).sort()).toEqual([204, 409]);
  await admin({ action: "label", id: key.id, label });
  await admin({
    action: "label",
    id: key.id,
    label: { kind: "barcode", value: "00071235" },
  });
  const labeled = await stock();
  expect(labeled.labels).toHaveLength(3);
  expect(
    labeled.items
      .filter((i) => i.details.kind !== "place")
      .map((i) => i.details.serial),
  ).toEqual(["00017", "00017"]);
  const qr = labeled.labels!.find((x) => x.kind === "qr")!;
  const barcode = labeled.labels!.find((x) => x.kind === "barcode")!;
  expect(qr.digest).toBe(
    createHash("sha256")
      .update(site + "/qr/00071234")
      .digest("hex"),
  );
  expect(JSON.stringify(labeled)).not.toContain("00071234");
  await post(
    a.page,
    aWork,
    "equipment-admin",
    { action: "label", id: radio.id, retire: qr.id },
    409,
  );
  const issue: ApiModels.Movement = {
    item: key.id,
    label: qr.id,
    id: randomUUID(),
    policy: ready.revision,
    revision: key.revision,
    previous: key.current.last!,
    kind: "issue",
    confirmed: true,
    visitor: "External",
  };
  await book({ ...issue, missing: "refused" }, 422);
  issue.declaration = `Ich bestätige den Empfang von key (${key.id}) als External. Zweck: –. Rückgabe (UTC): –. Ausnahme: –. Vorgang: ${issue.id}.`;
  issue.ink = Buffer.alloc(5120, 13).toString("base64");
  const [left, right] = await Promise.all([book(issue), book(issue)]);
  expect(right).toEqual(left);
  await admin({
    action: "label",
    id: key.id,
    retire: qr.id,
    label: { kind: "qr", value: "000071234" },
  });
  await post(
    a.page,
    aWork,
    "equipment-admin",
    { action: "label", id: radio.id, label },
    409,
  );
  expect(await book(issue)).toEqual(left);
  await book({ ...issue, label: barcode.id }, 409);
  const historyLabels = await post<
    { label: ApiModels.EquipmentLabel; replacement: string }[]
  >(a.page, aWork, "equipment-admin", { action: "labels", id: key.id });
  expect(
    historyLabels.find((x) => x.label.id === qr.id)?.replacement,
  ).toBeTruthy();
  await book({ ...issue, visitor: "Another" }, 409);
  expect(
    sql(
      `SELECT count(*) FROM secpal.guard_entry WHERE id IN (SELECT journal FROM secpal.equipment_event WHERE id='${issue.id}')`,
    ),
  ).toBe("1");
  await post(
    staff.page,
    staffWork,
    "equipment-admin",
    { action: "export", id: issue.id },
    404,
  );
  const display = await post(a.page, aWork, "equipment-admin", {
    action: "proof",
    id: issue.id,
  });
  expect(display).toMatchObject({
    recipient: "External",
    declaration: issue.declaration,
    ink: issue.ink,
  });
  for (const field of ["parts", "nonce", "checkpoint", "document"])
    expect(display).not.toHaveProperty(field);
  const packageData = await post(a.page, aWork, "equipment-admin", {
    action: "export",
    id: issue.id,
  });
  writeFileSync(
    join(fixtureDirectory, "movement.json"),
    JSON.stringify(packageData),
  );
  writeFileSync(join(fixtureDirectory, "movement-id"), issue.id);
  const intake: ApiModels.Movement = {
    item: key.id,
    id: randomUUID(),
    policy: ready.revision,
    revision: key.revision,
    previous: issue.id,
    kind: "return",
    place: home,
    confirmed: true,
  };
  const successor = (await readOperations(
    primary.page,
    `${root(primaryWork)}/equipment`,
  )) as ApiModels.EquipmentView;
  expect(successor.items.find((i) => i.id === key.id)?.recipient).toBe(
    "External",
  );
  expect(successor.parties).toEqual([]);
  expect(JSON.stringify(successor)).not.toContain(issue.ink!);
  expect(
    (
      await primary.page.request.get(`${root(primaryWork, other)}/equipment`)
    ).status(),
  ).toBe(404);
  for (const action of ["history", "proof", "export"]) {
    await post(
      primary.page,
      primaryWork,
      "equipment-admin",
      { action, id: action === "history" ? key.id : issue.id },
      404,
    );
  }
  await post(
    primary.page,
    primaryWork,
    "equipment",
    { ...intake, visitor: "Unexpected" },
    422,
  );
  await post(
    primary.page,
    primaryWork,
    "equipment-admin",
    { action: "label", id: key.id, retire: barcode.id },
    404,
  );
  await post(
    primary.page,
    primaryWork,
    "equipment",
    { ...intake, label: qr.id },
    409,
  );
  await post(primary.page, primaryWork, "equipment", {
    ...intake,
    label: barcode.id,
  });
  await post(
    primary.page,
    primaryWork,
    "equipment",
    { ...issue, label: barcode.id, id: randomUUID(), previous: intake.id },
    422,
  );
  expect(
    (await stock()).items.find((i) => i.id === key.id)!.current.status,
  ).toBe("stored");

  // This combined fixture has two independent suites of authenticated operations.
  // Leave the normal one-minute management window intact for the review suite.
  await new Promise((resolve) => setTimeout(resolve, 61_000));

  sql(`UPDATE secpal.tenant_hardware_proof SET expires_at = now() - interval '1 minute'
    WHERE session_hash = decode('${aSession}', 'hex')`);
  await critical(`${root(aWork)}/change`, update("released", held.version));
  await critical(`${root(aWork)}/retention`, { categoryId: null, days: 21 });
  await proveOperationsHardware(a.page);
  const setId = sql(
    `SELECT set_id FROM secpal.tenant_hardware_proof WHERE session_hash = decode('${aSession}', 'hex')`,
  );
  sql(
    `UPDATE secpal.tenant_hardware_set SET id = gen_random_uuid() WHERE id = '${setId}'`,
  );
  await critical(`${root(aWork)}/routes`, routesInput);
  await critical(`${root(aWork)}/change`, update("released", held.version));
  await proveOperationsHardware(a.page);
  const released = await post<ApiModels.GuardReceipt>(
    a.page,
    aWork,
    "change",
    update("released", held.version),
  );
  await post(a.page, aWork, "change", update("held", released.version));
  const mobile = (
    await post<ApiModels.GuardPage>(a.page, aWork, "query", {
      search: "Mobile Teststörung",
    })
  ).entries[0]!;
  await post(a.page, aWork, "change", {
    entryId: mobile.id,
    change: update("held", mobile.version).change,
  });
  const briefing = current.templates.find(
    (item) => item.form.label.original === "Gate briefing",
  )!;
  await post(
    a.page,
    aWork,
    "retention",
    { categoryId: briefing.categoryId, days: 1000 },
    204,
  );
  await Promise.all(
    Array.from({ length: 25 }, (_, index) =>
      post<ApiModels.GuardReceipt>(
        staff.page,
        staffWork,
        "entries",
        {
          ...record(briefing),
          content: {
            title: `Cursor fixture ${index}`,
            notes: null,
            answers: {},
          },
        },
        201,
      ),
    ),
  );
  const pageOne = await post<ApiModels.GuardPage>(
    staff.page,
    staffWork,
    "query",
    {},
  );
  expect(pageOne.entries).toHaveLength(25);
  expect(pageOne.next).toBeTruthy();
  const pageTwo = await post<ApiModels.GuardPage>(
    staff.page,
    staffWork,
    "query",
    { cursor: pageOne.next },
  );
  const allVisible = [...pageOne.entries, ...pageTwo.entries].map(
    (item) => item.id,
  );
  // The mapped issue and intake are each visible once to journal readers.
  for (const id of [issue.id, intake.id]) {
    const journal = sql(
      `SELECT journal FROM secpal.equipment_event WHERE id='${id}'`,
    );
    expect(allVisible.filter((visible) => visible === journal)).toHaveLength(1);
    const mapped = sql(
      `SELECT document::text FROM secpal.guard_evidence WHERE entry_id='${journal}'`,
    );
    for (const privateValue of [key.id, id, "External", issue.ink!])
      expect(mapped).not.toContain(privateValue);
  }
  expect(new Set(allVisible).size).toBe(30);
  expect(allVisible).not.toContain(secret.entryId);
  expect(pageTwo.next).toBeNull();

  const warehouse: Warehouse = JSON.parse(
    readFileSync(join(fixtureDirectory, "duty-warehouse.json"), "utf8"),
  );
  await assertWarehouseOutsideWork(staff.page, staffWork, site, warehouse);
  expect(allVisible).toHaveLength(30);
  for (const id of warehouse.entries) expect(allVisible).not.toContain(id);
  assertJournalRows(
    tenant,
    staffMember,
    [
      ...allVisible.map((id) => ({ site, id })),
      ...warehouse.entries.map((id) => ({ site: warehouse.site, id })),
    ],
    2,
  );

  await post(
    a.page,
    aWork,
    "templates",
    {
      categoryId: null,
      previousVersion: null,
      enabled: true,
      confidentialDefault: false,
      form: {
        label: { original: "Evidence required" },
        fields: [],
        attachmentsRequired: true,
      },
    },
    201,
  );
  const updated = (await readOperations(
    staff.page,
    `${root(staffWork)}/setup`,
  )) as ApiModels.GuardSetup;
  const mandatory = updated.templates.find(
    (item) => item.form.label.original === "Evidence required",
  )!;
  const attempted = {
    ...record(mandatory),
    content: {
      title: "Incomplete attachment submission",
      notes: null,
      answers: {},
    },
  };
  await post(staff.page, staffWork, "entries", attempted, 422);
  for (const attachment of [
    {
      source: "imported",
      bytes: Buffer.from("%PDF-1.4 Synthetic invalid PDF").toString("base64"),
    },
    {
      source: "imported",
      bytes: Buffer.from("unsupported text").toString("base64"),
    },
    {
      source: "imported",
      bytes: Buffer.alloc(4 * 1024 ** 2 + 1).toString("base64"),
    },
    { source: "captured", bytes: picture },
  ]) {
    await post(
      staff.page,
      staffWork,
      "entries-with-attachments",
      { record: attempted, attachments: [attachment] },
      422,
    );
  }
  const duplicate = { source: "imported", bytes: picture };
  await post(
    staff.page,
    staffWork,
    "entries-with-attachments",
    { record: attempted, attachments: [duplicate, duplicate] },
    422,
  );
  expect(
    sql(
      `SELECT count(*) FROM secpal.guard_request WHERE request_id = '${attempted.requestId}'`,
    ),
  ).toBe("0");

  const secondSecret = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "entries",
    { ...confidential, openMatter: false, requestId: requestId() },
    201,
  );
  publishProofFixture(secondSecret.entryId);
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "guard-purge-second"),
    secondSecret.entryId + "\n",
  );
  await post(
    alternate.page,
    alternateWork,
    "matter-access",
    { entryId: secret.entryId, confidential: true },
    204,
  );
  await post(
    alternate.page,
    alternateWork,
    "proof-access",
    { entryId: secret.entryId, version: secret.version },
    204,
  );
  await alternate.page.goto(`/work/${alternateMember}`);
  await alternate.page
    .getByRole("tab", { name: "Guard logbook", exact: true })
    .click();
  await alternate.page.getByLabel("Site", { exact: true }).selectOption(site);
  await alternate.page
    .getByRole("tab", { name: "Confidential reports addressed to you" })
    .click();
  await expect(
    alternate.page
      .getByRole("heading", { name: "Synthetic protected report" })
      .first(),
  ).toBeVisible();
  await alternate.page
    .getByRole("button", { name: "Add a follow-up event", exact: true })
    .click();
  await expect(
    alternate.page.getByRole("heading", { name: "Synthetic protected report" }),
  ).toHaveCount(0);
  await expect(alternate.page.getByLabel("Short description")).toBeVisible();
  await alternate.context.setOffline(true);
  await expect(alternate.page.getByLabel("Short description")).toHaveCount(0);

  const assignments = (await readOperations(a.page, `${aWork}/assignments`))
    .assignments as { id: string; membershipId: string; roleId: string }[];
  const receiver = assignments.find(
    (item) =>
      item.membershipId === alternateMember && item.roleId === receiverRole,
  )!;
  await tenantPost(
    a.page.request,
    `${aWork}/assignments/${receiver.id}/revoke`,
  );
  await post(
    alternate.page,
    alternateWork,
    "history",
    { entryId: secret.entryId },
    404,
  );
  await alternate.context.setOffline(false);
  await post(alternate.page, alternateWork, "attachment", privateTarget, 404);
  await expect(
    alternate.page.getByText(
      "Access to the linked matter could not be confirmed.",
    ),
  ).toBeVisible();
  await expect(alternate.page.getByLabel("Short description")).toHaveCount(0);
  await post(
    alternate.page,
    alternateWork,
    "matter-access",
    { entryId: secret.entryId, confidential: true },
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    "proof-access",
    { entryId: secret.entryId, version: secret.version },
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    "proof",
    { entryId: secret.entryId, version: secret.version },
    404,
  );
  await proveOperationsHardware(a.page);
  // An ordinary reviewer with fresh hardware proof has no archive authority.
  const sealedCases = `${root(aWork)}/private-custody`;
  expect((await a.page.request.get(sealedCases)).status()).toBe(404);
  const reference = randomUUID();
  sql(`SET ROLE secpal_migration;
    WITH role AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
      VALUES ('${tenant}', 'Synthetic site archive officer', 1099511889920)
      RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    SELECT m.tenant_id, m.id, role.id, m.tenant_id, u.authority_epoch, m.tenant_epoch, '${site}', statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id = m.account_id
      CROSS JOIN role WHERE m.id = '${aMember}';
    INSERT INTO secpal.guard_private_transfer (id,tenant_id,site_id,endpoint_id,author,recipient,request_id,binding,epoch,admission)
    SELECT '${reference}',t.id,'${site}',gen_random_uuid(),'${staffMember}','${primaryMember}',gen_random_uuid(),
      sha256('synthetic'::bytea),t.authority_epoch,g.authority FROM secpal.tenant t
      JOIN secpal.guard_logbook_admission g ON g.tenant_id=t.id WHERE t.id='${tenant}'`);
  expect(
    (
      await a.page.request.get(`${root(aWork, other)}/private-custody`)
    ).status(),
  ).toBe(404);
  const privateList = await a.page.request.get(sealedCases);
  expect(privateList.status()).toBe(200);
  expect(await privateList.json()).toEqual([
    {
      reference,
      activity: expect.any(String),
      state: "pending",
      version: null,
    },
  ]);
  const archiveDecision = {
    reference,
    version: null,
    action: "archive",
    reason: "Synthetic route permanently withdrawn",
  };
  await post(staff.page, staffWork, "private-custody", archiveDecision, 404);
  await post(
    a.page,
    aWork,
    "private-custody",
    { ...archiveDecision, reason: " " },
    400,
  );
  await post(
    a.page,
    aWork,
    "private-custody",
    { ...archiveDecision, action: "reroute" },
    400,
  );
  await post(a.page, aWork, "private-custody", archiveDecision, 204);
  await post(a.page, aWork, "private-custody", archiveDecision, 404);
  expect((await (await a.page.request.get(sealedCases)).json())[0].state).toBe(
    "authorized",
  );
  const seedWithheld = (
    title: string,
    author = staffMember,
    amendmentEndpoint?: string,
  ) => {
    const data = {
      tenant,
      site,
      book: first,
      entry: randomUUID(),
      version: randomUUID(),
      request: randomUUID(),
      actor: sql(
        `SELECT account_id FROM secpal.tenant_membership WHERE id = '${author}'`,
      ),
      author,
      category: infoCategory.categoryId,
      template: infoCategory.version,
      form: infoCategory.form,
      amendmentEndpoint,
      title,
    };
    const seed = run(
      "python3",
      ["-B", "../tests/guard-custody-fixture.py", "seed-offline-review"],
      JSON.stringify(data),
    );
    expect(seed.status, seed.stderr).toBe(0);
    sql(seed.stdout);
    return data;
  };
  // This accepted original predates the worker's current membership.
  const formerStaff = randomUUID();
  sql(`INSERT INTO secpal.tenant_membership (id, installation_id, tenant_id, account_id, tenant_epoch, state)
    SELECT '${formerStaff}', installation_id, tenant_id, account_id, tenant_epoch, 'revoked'
    FROM secpal.tenant_membership WHERE tenant_id='${tenant}' AND id='${staffMember}'`);
  const heldOffline = seedWithheld(
    "Synthetic late ordinary capture",
    formerStaff,
  );
  const owned = seedWithheld("Synthetic reviewer-authored capture", aMember);
  const declined = seedWithheld("Synthetic withheld capture to decline");
  const review = "offline-review";
  expect(
    (await staff.page.request.get(`${root(staffWork)}/${review}`)).status(),
  ).toBe(404);
  expect(
    (
      await a.page.request.get(
        `${root(aWork, other)}/${review}/${heldOffline.entry}`,
      )
    ).status(),
  ).toBe(404);
  await post(
    staff.page,
    staffWork,
    "history",
    { entryId: heldOffline.entry },
    404,
  );
  await post(
    a.page,
    aWork,
    "proof",
    { entryId: heldOffline.entry, version: heldOffline.version },
    404,
  );
  const decision = (expectedVersion: string, outcome: string) => ({
    requestId: requestId(),
    expectedVersion,
    outcome,
    reason: "Synthetic evidence reviewed against the site record",
  });
  await post(
    a.page,
    aWork,
    `${review}/${owned.entry}`,
    decision(owned.version, "accepted"),
    404,
  );
  const clarified = await post<ApiModels.GuardReceipt>(
    a.page,
    aWork,
    `${review}/${heldOffline.entry}`,
    decision(heldOffline.version, "clarification"),
  );
  await post(
    a.page,
    aWork,
    `${review}/${heldOffline.entry}`,
    decision(heldOffline.version, "accepted"),
    409,
  );
  await post(
    staff.page,
    staffWork,
    "history",
    { entryId: heldOffline.entry },
    404,
  );
  const accept = decision(clarified.version, "accepted");
  const reviewReceipt = await post<ApiModels.GuardReceipt>(
    a.page,
    aWork,
    `${review}/${heldOffline.entry}`,
    accept,
  );
  expect(
    await post(a.page, aWork, `${review}/${heldOffline.entry}`, accept),
  ).toEqual(reviewReceipt);
  expect(reviewReceipt.state).toBe("accepted");
  const originalProof = await post<ApiModels.GuardProof>(
    a.page,
    aWork,
    "proof",
    {
      entryId: heldOffline.entry,
      version: heldOffline.version,
    },
  );
  expect(originalProof.format).toBe("secpal-guard-evidence-v3");
  expect(originalProof.document).toMatchObject({
    8: heldOffline.actor,
    9: formerStaff,
    23: heldOffline.request,
  });
  const read = await post<ApiModels.GuardHistoryPage>(
    staff.page,
    staffWork,
    "history",
    { entryId: heldOffline.entry },
  );
  expect(read.changes.map((item) => item.kind)).toEqual([
    "recorded",
    "offline-clarification",
    "offline-accepted",
  ]);
  expect(read.changes.every((item) => !item.reason)).toBe(true);
  await tenantPost(a.page.request, `${aWork}/roles`, {
    name: "Synthetic ordinary proof export",
    permissions: siteRead + 2 ** 36,
  });
  const proofRole = (
    (await readOperations(a.page, `${aWork}/roles`)) as typeof roles
  ).find((role) => role.name === "Synthetic ordinary proof export")!;
  await tenantPost(a.page.request, `${aWork}/assignments`, {
    membershipId: staffMember,
    roleId: proofRole.id,
    siteId: site,
  });
  expect(
    (
      await post<ApiModels.GuardProof>(staff.page, staffWork, "proof", {
        entryId: heldOffline.entry,
        version: heldOffline.version,
      })
    ).format,
  ).toBe("secpal-guard-evidence-v3");
  await post(
    staff.page,
    staffWork,
    "proof",
    {
      entryId: heldOffline.entry,
      version: reviewReceipt.version,
    },
    404,
  );
  const recoveredEndpoint = randomUUID();
  sql(`SET ROLE secpal_migration;
    WITH endpoint AS (
      INSERT INTO secpal.work_endpoint (id, installation_id, public_key_hash, certificate_hash, application_signer,
        application_version, boot_key, os_version, os_patch, vendor_patch, boot_patch, attestation_serials,
        evidence_expires_at)
      SELECT '${recoveredEndpoint}', installation_id, sha256(uuid_send('${recoveredEndpoint}')), sha256(uuid_send('${recoveredEndpoint}')),
        sha256(uuid_send('${recoveredEndpoint}')), 1, sha256(uuid_send('${recoveredEndpoint}')), 170000, 202612, 20261201, 20261201,
        ARRAY['1','2','3'], statement_timestamp() + interval '1 day'
      FROM secpal.tenant_membership WHERE id = '${aMember}' RETURNING installation_id, id
    ), live AS (
      INSERT INTO secpal.work_endpoint_live (endpoint_id) SELECT id FROM endpoint RETURNING endpoint_id
    )
    INSERT INTO secpal.work_offline_site_approval (endpoint_id, installation_id, tenant_id, tenant_epoch, site_id, policy_id, method, seconds, decided_by)
    SELECT e.id, e.installation_id, t.id, t.authority_epoch, '${site}', gen_random_uuid(), 'fido2-uv', 60, '${aMember}'
    FROM endpoint e JOIN live l ON l.endpoint_id = e.id JOIN secpal.tenant t ON t.id = '${tenant}';`);
  await post(
    a.page,
    aWork,
    "offline-recovery",
    { endpoint: recoveredEndpoint },
    404,
  );
  sql(`SET ROLE secpal_migration;
    UPDATE secpal.work_offline_site_approval SET seconds = 0 WHERE endpoint_id = '${recoveredEndpoint}';
    UPDATE secpal.work_endpoint SET revoked_at = statement_timestamp(),
      revoked_by = (SELECT account_id FROM secpal.tenant_membership WHERE id = '${aMember}')
    WHERE id = '${recoveredEndpoint}';`);
  await post(
    staff.page,
    staffWork,
    "offline-recovery",
    { endpoint: recoveredEndpoint },
    404,
  );
  await tenantPost(
    a.page.request,
    `${root(aWork, other)}/offline-recovery`,
    { endpoint: recoveredEndpoint },
    404,
  );
  const recovery = await post<ApiModels.GuardOfflineRecoveryApproval>(
    a.page,
    aWork,
    "offline-recovery",
    { endpoint: recoveredEndpoint },
  );
  expect(
    sql(
      `SELECT reviewer FROM secpal.guard_offline_custody_approval WHERE id = '${recovery.approval}'`,
    ),
  ).toBe(aMember);
  await a.page.goto(`/work/${aMember}`);
  await a.page.getByRole("tab", { name: "Guard logbook", exact: true }).click();
  await a.page.getByLabel("Site", { exact: true }).selectOption(site);
  await a.page.getByRole("tab", { name: "Review offline entries" }).click();
  const reviewResponse = a.page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname ===
      `${root(aWork)}/${review}/${declined.entry}`,
  );
  await a.page.getByRole("button", { name: declined.title }).click();
  expect((await reviewResponse).status()).toBe(200);
  await expect(a.page.getByText("Original synthetic capture")).toBeVisible();
  const decisionControl = a.page.getByRole("combobox", {
    name: "Decision",
    exact: true,
  });
  await expect(decisionControl).toBeVisible();
  await decisionControl.selectOption("declined");
  await a.page
    .getByRole("textbox", { name: "Reason for the decision", exact: true })
    .fill("Duplicate of the confirmed site record");
  await a.page.getByRole("button", { name: "Record decision" }).click();
  await expect(a.page.getByText("Declined after review").first()).toBeVisible();
  await post(
    staff.page,
    staffWork,
    "history",
    { entryId: declined.entry },
    404,
  );
  expect(
    sql(
      `SELECT count(*) FROM secpal.guard_evidence WHERE entry_id = '${declined.entry}'`,
    ),
  ).toBe("2");
  // Keep the site reviewer independent of the returning worker and the
  // second editor. Only the latter needs the other-entry correction right.
  sql(`SET ROLE secpal_migration;
    WITH editor AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
      VALUES ('${tenant}', 'Synthetic other-entry editor', ${2 ** 27}) RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    SELECT m.tenant_id, m.id, editor.id, m.tenant_id, u.authority_epoch, m.tenant_epoch, '${site}', statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id=m.account_id CROSS JOIN editor
    WHERE m.id='${primaryMember}'`);
  const returningEntry = async (page: Page, work: string) =>
    (
      await post<ApiModels.GuardPage>(page, work, "query", {
        search: heldOffline.title,
      })
    ).entries.find((entry) => entry.id === heldOffline.entry);
  expect(await returningEntry(staff.page, staffWork)).toMatchObject({
    own: true,
    creatorMembership: formerStaff,
  });
  expect(await returningEntry(primary.page, primaryWork)).toMatchObject({
    own: false,
    creatorMembership: formerStaff,
  });
  const amend = (kind: string, base: string) => ({
    entryId: heldOffline.entry,
    change: update(
      kind,
      base,
      kind === "corrected"
        ? {
            content: {
              title: heldOffline.title,
              notes: "Verified location",
              answers: {},
            },
          }
        : {},
    ).change,
  });
  await post(
    staff.page,
    staffWork,
    "change",
    amend("flagged", reviewReceipt.version),
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    "change",
    amend("corrected", reviewReceipt.version),
    404,
  );
  const ownEdit = await post<ApiModels.GuardReceipt>(
    staff.page,
    staffWork,
    "change",
    amend("corrected", reviewReceipt.version),
  );
  const otherEdit = await post<ApiModels.GuardReceipt>(
    primary.page,
    primaryWork,
    "change",
    amend("corrected", ownEdit.version),
  );
  await post(
    staff.page,
    staffWork,
    "change",
    amend("flagged", otherEdit.version),
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    "change",
    amend("flagged", otherEdit.version),
  );
  expect(await returningEntry(staff.page, staffWork)).toMatchObject({
    own: true,
    creatorMembership: formerStaff,
  });
  expect(
    (
      await post<ApiModels.GuardProof>(primary.page, primaryWork, "proof", {
        entryId: heldOffline.entry,
        version: ownEdit.version,
      })
    ).document,
  ).toMatchObject({ 8: heldOffline.actor, 9: staffMember });
  expect(
    (
      await post<ApiModels.GuardProof>(primary.page, primaryWork, "proof", {
        entryId: heldOffline.entry,
        version: heldOffline.version,
      })
    ).document,
  ).toEqual(originalProof.document);
  // Distinct people race an unpublished proposal's review and retention
  // decisions. Neither role receives the other permission.
  for (const credential of savedOperationsCredential("tenant-Dual-hardware")) {
    await primary.device.connection.send("WebAuthn.addCredential", {
      authenticatorId: primary.device.authenticatorId,
      credential,
    });
  }
  sql(`SET ROLE secpal_migration;
    WITH roles AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions) VALUES
        ('${tenant}', 'Synthetic proposal retention', ${siteRead + 2 ** 37}),
        ('${tenant}', 'Synthetic proposal review', ${siteRead + 2 ** 24 + 2 ** 35 + 2 ** 39})
      RETURNING id, name
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id, membership_id, role_id, scope_tenant_id, identity_epoch, tenant_epoch, site_id, valid_from)
    SELECT m.tenant_id, m.id, roles.id, m.tenant_id, u.authority_epoch, m.tenant_epoch, '${site}', statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.user_identity u ON u.account_id=m.account_id
    JOIN roles ON m.id = CASE roles.name WHEN 'Synthetic proposal retention' THEN '${alternateMember}'::uuid
      ELSE '${primaryMember}'::uuid END`);
  const proposal = seedWithheld(
    "Synthetic unconfirmed amendment",
    staffMember,
    recoveredEndpoint,
  );
  const expiring = seedWithheld(
    "Synthetic released amendment",
    staffMember,
    recoveredEndpoint,
  );
  const holds = "amendment-holds";
  const holdUrl = `${root(alternateWork)}/${holds}`;
  const reviewUrl = `${root(primaryWork)}/${review}`;
  const holdInput = (reference: string, version: string, action = "held") => ({
    reference,
    version,
    action,
    reason: "Synthetic evidence preservation order",
  });
  const firstHold = holdInput(proposal.entry, proposal.version);
  await post(alternate.page, alternateWork, holds, firstHold, 404);
  await proveOperationsHardware(alternate.page);
  await proveOperationsHardware(primary.page);
  await post(primary.page, primaryWork, holds, firstHold, 404);
  await post(
    alternate.page,
    alternateWork,
    `${review}/${proposal.entry}`,
    decision(proposal.version, "declined"),
    404,
  );
  await tenantPost(
    alternate.page.request,
    `${root(alternateWork, other)}/${holds}`,
    firstHold,
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    holds,
    { ...firstHold, reason: " " },
    400,
  );
  await post(
    alternate.page,
    alternateWork,
    holds,
    holdInput(declined.entry, declined.version),
    404,
  );
  const cases = () =>
    readOperations(alternate.page, holdUrl) as Promise<ApiModels.PrivateCase[]>;
  const list = await cases();
  expect(list).toHaveLength(2);
  expect(list.find((item) => item.reference === proposal.entry)).toEqual({
    reference: proposal.entry,
    version: proposal.version,
    state: "withheld",
    activity: expect.any(String),
  });
  const versionOf = (entry: string) =>
    sql(`SELECT last_event FROM secpal.guard_entry WHERE id='${entry}'`);
  const [holdResult, reviewResult] = await Promise.all([
    tenantPost(alternate.page.request, holdUrl, firstHold, [204, 409]),
    tenantPost(
      primary.page.request,
      `${reviewUrl}/${proposal.entry}`,
      decision(proposal.version, "clarification"),
      [200, 409],
    ),
  ]);
  if (holdResult.status() === 204) {
    expect(reviewResult.status()).toBe(409);
    await tenantPost(
      primary.page.request,
      `${reviewUrl}/${proposal.entry}`,
      decision(versionOf(proposal.entry), "clarification"),
      200,
    );
  } else {
    expect(reviewResult.status()).toBe(200);
    await tenantPost(
      alternate.page.request,
      holdUrl,
      holdInput(proposal.entry, versionOf(proposal.entry)),
    );
  }
  const pendingVersion = versionOf(proposal.entry);
  await tenantPost(
    primary.page.request,
    `${reviewUrl}/${proposal.entry}`,
    decision(pendingVersion, "accepted"),
    409,
  );
  await tenantPost(
    primary.page.request,
    `${reviewUrl}/${proposal.entry}`,
    decision(pendingVersion, "declined"),
    200,
  );
  await tenantPost(
    alternate.page.request,
    holdUrl,
    holdInput(proposal.entry, pendingVersion, "released"),
    409,
  );
  expect(
    (await cases()).find((item) => item.reference === proposal.entry),
  ).toMatchObject({ state: "held", version: versionOf(proposal.entry) });
  await post(
    alternate.page,
    alternateWork,
    "history",
    { entryId: proposal.entry },
    404,
  );
  await post(
    primary.page,
    primaryWork,
    "history",
    { entryId: proposal.entry },
    404,
  );
  await post(
    alternate.page,
    alternateWork,
    "proof",
    { entryId: proposal.entry, version: proposal.version },
    404,
  );

  // The second proposal is already declined before the first hold.
  await tenantPost(
    primary.page.request,
    `${reviewUrl}/${expiring.entry}`,
    decision(expiring.version, "declined"),
    200,
  );
  await tenantPost(
    alternate.page.request,
    holdUrl,
    holdInput(expiring.entry, versionOf(expiring.entry)),
  );
  const release = holdInput(
    expiring.entry,
    versionOf(expiring.entry),
    "released",
  );
  await tenantPost(
    alternate.page.request,
    holdUrl,
    { ...release, reason: "" },
    400,
  );
  await tenantPost(alternate.page.request, holdUrl, release);
  await tenantPost(alternate.page.request, holdUrl, release, 409);
  expect(
    (await cases()).find((item) => item.reference === expiring.entry),
  ).toMatchObject({ state: "declined", version: versionOf(expiring.entry) });
  writeFileSync(join(fixtureDirectory, "guard-proposal-held"), proposal.entry);
  writeFileSync(
    join(fixtureDirectory, "guard-proposal-released"),
    expiring.entry,
  );
  // Each following test starts a new context and signs in again. Preserve
  // the latest virtual authenticator state after every hardware proof.
  for (const [file, { device, context }] of [
    ["tenant-keyset-clerk", primary],
    ["tenant-operations-A-keys", a],
    ["tenant-operations-B-keys", alternate],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: device.authenticatorId },
    );
    saveCredential(file, credentials);
    await context.close();
  }
  await staff.context.close();
});

test("key sets preserve scoped custody, individual rules and movement evidence", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic guard stock",
  );
  test.setTimeout(90_000);
  const manager = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const clerk = await signedInOperationsFixture(browser, "tenant-keyset-clerk");
  const work = await selectOperationsTenant(manager.page, "Elbe Security GmbH");
  const intake = await selectOperationsTenant(clerk.page, "Elbe Security GmbH");
  const sites = (await readOperations(manager.page, work + "/sites"))
    .sites as ApiModels.SiteOption[];
  const site = sites.find((s) => s.name === "Same-day access review")!.id;
  const other = sites.find((s) => s.id !== site)!.id;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${work.split("/").at(-1)}'`,
  );
  const root = (path: string, selected = site) =>
    `${path}/sites/${selected}/guard-log/equipment`;
  const stock = () =>
    readOperations(
      manager.page,
      root(work),
    ) as Promise<ApiModels.EquipmentView>;
  const admin = (
    body: ApiModels.EquipmentChange,
    status: number | number[] = 204,
  ) => tenantPost(manager.page.request, root(work) + "-admin", body, status);
  const book = async (movement: ApiModels.Movement, status = 200) => {
    const response = await tenantPost(
      manager.page.request,
      root(work),
      movement,
      status,
    );
    if (status === 200)
      return (await response.json()) as ApiModels.GuardReceipt;
  };
  const lookup = (view: ApiModels.EquipmentView, id: string) =>
    view.items.find((i) => i.id === id)!;
  const changeRule = (
    item: ApiModels.EquipmentItem,
    rule: ApiModels.IssueRule,
  ) => admin({ action: "rule", id: item.id, revision: item.revision, rule });

  // Keep the guard snapshot fixed. This site permits unsigned, unmapped issues
  // unless the individual item or one of its members requires a receipt.
  const policy = {
    action: "local",
    policy: {
      days: null,
      purpose: "Key custody",
      categories: null,
      receipt: "none",
      journal: false,
    },
  };
  await admin(policy, 403);
  await proveOperationsHardware(manager.page);
  await admin(policy);
  const initial = await stock();
  const home = initial.places[0]!.id;
  const key = initial.items.find((i) => i.details.kind === "key")!;
  const radio = initial.items.find((i) => i.details.kind === "radio")!;
  const check = { place: home, condition: "good", usable: true };
  const move = (
    item: ApiModels.EquipmentItem,
    kind: string,
  ): ApiModels.Movement => ({
    id: randomUUID(),
    item: item.id,
    kind,
    confirmed: true,
    previous: item.current.last ?? null,
    policy: initial.revision,
    revision: item.revision,
    members: item.members,
  });
  await admin({
    action: "party",
    party: { id: randomUUID(), kind: "person", name: "Courier" },
  });
  for (const [kind, name] of [
    ["key", "Rear"],
    ["keyset", "Gate set"],
  ] as const)
    await admin({
      action: "item",
      item: { ...key.details, kind, name, inventory: name },
    });
  const added = await stock();
  const rear = added.items.find((i) => i.details.name === "Rear")!;
  const set = added.items.find((i) => i.details.kind === "keyset")!;
  const courier = added.parties.find((p) => p.name === "Courier")!.id;
  expect(set.members).toEqual([]);
  const verify = { ...move(set, "verify"), ...check, inspection: "complete" };
  await book({ ...verify, members: undefined }, 422);
  await book(verify);
  await book({ ...move(rear, "verify"), ...check });
  await changeRule(set, {
    mode: "any",
    allowed: [],
    receipt: "none",
    purpose: true,
  });
  const ready = await stock();
  const members = [key.id, rear.id].sort();
  const compose = (view: ApiModels.EquipmentView, keys: string[]) => ({
    action: "compose",
    id: set.id,
    revision: lookup(view, set.id).revision,
    members: keys,
    placeId: home,
    confirmed: true,
  });
  const assign = compose(ready, members);
  for (const invalid of [
    [key.id, key.id],
    [radio.id],
    [set.id],
    [randomUUID()],
  ])
    await admin({ ...assign, members: invalid }, 409);
  await admin({ ...assign, placeId: randomUUID() }, 409);
  await admin({ ...assign, confirmed: false }, 409);
  const history = { action: "compositions", id: set.id };
  for (const request of [assign, history])
    await tenantPost(clerk.page.request, root(intake) + "-admin", request, 404);
  await tenantPost(
    clerk.page.request,
    root(intake, other) + "-admin",
    history,
    404,
  );

  // The intake clerk may now issue and read history at this site, but
  // cannot see operators or protected originals.
  sql(`SET ROLE secpal_migration;
    WITH role AS (
      INSERT INTO secpal.tenant_role (tenant_id, name, permissions)
      VALUES ('${tenant}', 'Synthetic key issue and history', ${2 ** 18 + 2 ** 41 + 2 ** 42 + 2 ** 49}) RETURNING id
    )
    INSERT INTO secpal.tenant_assignment
      (tenant_id,membership_id,role_id,scope_tenant_id,site_id,identity_epoch,tenant_epoch,valid_from)
    SELECT t.id,m.id,role.id,t.id,'${site}',u.authority_epoch,t.authority_epoch,statement_timestamp()
    FROM secpal.tenant_membership m JOIN secpal.tenant t ON t.id=m.tenant_id
    JOIN secpal.user_identity u ON u.account_id=m.account_id CROSS JOIN role WHERE m.id='${intake.split("/").at(-1)}'`);
  const single = { ...move(key, "issue"), visitor: "Individual borrower" };
  const [assembly, loan] = await Promise.all([
    admin(assign, [204, 409]),
    tenantPost(clerk.page.request, root(intake), single, [200, 422]),
  ]);
  if (loan.status() === 200) {
    expect(assembly.status()).toBe(409);
    expect(await loan.json()).toMatchObject({ state: "accepted" });
    await admin(assign, 409);
    await book({ ...move(key, "return"), ...check, previous: single.id });
    await admin(assign);
  } else expect(assembly.status()).toBe(204);

  const assembled = await stock();
  const original = lookup(assembled, set.id);
  expect(original.members).toEqual(members);
  expect(original.revision).not.toBe(assign.revision);
  for (const id of members)
    expect(lookup(assembled, id)).toMatchObject({
      containedIn: set.id,
      current: { status: "contained" },
    });
  await changeRule(lookup(assembled, rear.id), {
    mode: "listed",
    allowed: [{ party: courier, from: null, until: null }],
    receipt: "required",
    deadline: true,
  });
  const restricted = await stock();
  const current = lookup(restricted, set.id);
  expect(current.revision).not.toBe(original.revision);
  const due = Number(restricted.now) + 3_600_000;
  const issue = {
    ...move(current, "issue"),
    person: courier,
    purpose: "Rounds",
    due,
  };
  const declaration = `Ich bestätige den Empfang von Gate set (${set.id}) als Courier. Zweck: Rounds. Rückgabe (UTC): ${new Date(due).toISOString()}. Ausnahme: –. Vorgang: ${issue.id}.`;
  const signed = {
    ...issue,
    ink: Buffer.alloc(5120, 13).toString("base64"),
    declaration: declaration + " Satzumfang: " + members.join(", ") + ".",
  };
  await book(issue, 422);
  await book({ ...signed, declaration }, 422);
  await book({ ...signed, revision: original.revision }, 422);
  await book({ ...signed, members: [key.id] }, 422);
  await book({ ...signed, person: null, visitor: "Courier" }, 422);
  await book(
    {
      ...signed,
      due: null,
      declaration: signed.declaration.replace(new Date(due).toISOString(), "–"),
    },
    422,
  );
  await book(
    {
      ...signed,
      purpose: null,
      declaration: signed.declaration.replace("Rounds", "–"),
    },
    422,
  );
  const standalone = {
    ...move(lookup(restricted, key.id), "issue"),
    visitor: "Individual borrower",
  };
  const [receipt, replay] = await Promise.all([
    book(signed),
    book(signed),
    tenantPost(clerk.page.request, root(intake), standalone, 422),
  ]);
  expect(receipt).toMatchObject({ state: "accepted", entryId: issue.id });
  expect(replay).toEqual(receipt);
  await book({ ...signed, members: [] }, 409);
  await admin(compose(restricted, []), 409);
  const issued = await stock();
  expect(lookup(issued, set.id).current.loan).toBe(issue.id);
  expect(lookup(issued, key.id).current.loan).toBeFalsy();

  const returned = {
    ...move(lookup(issued, set.id), "return"),
    ...check,
    inspection: "incomplete",
    absent: [rear.id],
    reason: "Rear missing",
  };
  await book({ ...returned, reason: null }, 422);
  await book({ ...returned, absent: [radio.id] }, 422);
  await book({ ...returned, inspection: "complete" }, 422);
  await tenantPost(clerk.page.request, root(intake), returned, 200);
  const partial = await stock();
  const short = lookup(partial, set.id);
  expect(short.current).toMatchObject({
    incomplete: true,
    absent: [rear.id],
    case: returned.id,
  });
  expect(short.current.loan).toBeFalsy();
  expect(lookup(partial, rear.id).current.status).toBe("missing");
  await admin(compose(partial, []), 409);
  const retryId = randomUUID();
  await book(
    {
      ...signed,
      id: retryId,
      previous: returned.id,
      declaration: signed.declaration.replace(issue.id, retryId),
    },
    422,
  );
  await book({ ...move(short, "found"), ...check, inspection: "unchecked" });
  const pending = lookup(await stock(), set.id);
  expect(pending.current).toMatchObject({
    incomplete: true,
    absent: [rear.id],
    case: returned.id,
  });
  const additional = {
    ...move(pending, "found"),
    ...check,
    inspection: "incomplete",
    absent: [key.id],
    reason: "Another gap",
  };
  await book(additional);
  const both = lookup(await stock(), set.id);
  expect(both.current).toMatchObject({ absent: members, case: returned.id });
  const resolve = {
    ...move(both, "resolve"),
    target: returned.id,
    reason: "Recovered",
  };
  await book(resolve, 422);
  await book({ ...resolve, ...check, inspection: "unchecked" }, 422);
  await book({ ...resolve, ...check, inspection: "complete" });
  const restored = await stock();
  expect(lookup(restored, set.id).current.case).toBeFalsy();
  await proveOperationsHardware(manager.page);
  await admin(compose(restored, [key.id]));
  const changed = await stock();
  expect(lookup(changed, rear.id).current.status).toBe("stored");
  expect(lookup(changed, set.id).members).toEqual([key.id]);
  expect(await book(signed)).toEqual(receipt);
  const proofs = (id: string) =>
    admin({ action: "proof", id }, 200).then((r) => r.json());
  expect(await proofs(issue.id)).toMatchObject({
    members,
    recipient: "Courier",
    declaration: signed.declaration,
  });
  expect(await proofs(additional.id)).toMatchObject({ absent: [key.id] });
  expect(await proofs(returned.id)).toMatchObject({
    members,
    inspection: "incomplete",
    absent: [rear.id],
  });
  await tenantPost(
    clerk.page.request,
    root(intake) + "-admin",
    { action: "proof", id: issue.id },
    404,
  );
  const correction = {
    ...move(lookup(changed, set.id), "correct"),
    target: issue.id,
    reason: "Inspection note",
  };
  await book(correction, 422);
  await book({ ...correction, members: undefined });
  expect(await proofs(correction.id)).toMatchObject({ members });
  const heldKey = lookup(changed, key.id);
  await book(
    {
      ...move(heldKey, "correct"),
      previous: randomUUID(),
      reason: "Stale correction",
      target: issue.id,
    },
    422,
  );
  expect(lookup(await stock(), key.id).containedIn).toBe(set.id);
  const compositions = await (await admin(history, 200)).json();
  expect(compositions).toMatchObject([
    { members: [key.id], placeId: home, operatorId: work.split("/").at(-1) },
    { members, placeId: home, operatorId: work.split("/").at(-1) },
  ]);
  await proveOperationsHardware(clerk.page);
  const limited = await (
    await tenantPost(clerk.page.request, root(intake) + "-admin", history, 200)
  ).json();
  expect(limited.map((c: { members: string[] }) => c.members)).toEqual([
    [key.id],
    members,
  ]);
  expect(JSON.stringify(limited)).not.toContain(work.split("/").at(-1)!);
  const rearHistory = await (
    await admin({ action: "history", id: rear.id }, 200)
  ).json();
  expect(rearHistory).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ id: issue.id, item: set.id }),
      expect.objectContaining({ id: returned.id, item: set.id }),
      expect.objectContaining({ id: correction.id, item: set.id }),
    ]),
  );
  const exported = await (
    await admin({ action: "export", id: issue.id }, 200)
  ).json();
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "keyset.json"),
    JSON.stringify(exported),
  );
  await admin({
    action: "hold",
    id: issue.id,
    reason: "Preserve receipt",
    until: due,
  });
  const open = {
    ...move(lookup(changed, set.id), "issue"),
    visitor: "Courier",
    purpose: "Rounds",
  };
  expect(await book(open)).toMatchObject({ state: "accepted" });
  // Age the synthetic rows only. The maintenance login must preserve the
  // held disclosure, the current borrower and a spent marker across restore.
  sql(`UPDATE secpal.equipment_event SET received=now()-interval '31 days' WHERE id IN ('${verify.id}','${issue.id}','${open.id}');
       UPDATE secpal.equipment_part SET expires=now()-interval '1 day' WHERE event_id IN ('${verify.id}','${issue.id}','${open.id}');
       SET ROLE secpal_guard_retention;
       SELECT secpal.expire_equipment('${tenant}','${site}')`);
  expect(await book(verify)).toMatchObject({ state: "purged" });
  expect(await book(signed)).toEqual(receipt);
  const after = await stock();
  expect(lookup(after, set.id).recipient).toBe("Courier");
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "set-reconciliation.json"),
    JSON.stringify({
      tenant,
      site,
      member: work.split("/").at(-1),
      before: restored,
      after,
    }),
  );
  for (const [file, { device, context }] of [
    ["tenant-operations-A-keys", manager],
    ["tenant-seal-clerk", clerk],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: device.authenticatorId },
    );
    saveCredential(file, credentials);
    await context.close();
  }
});

test("equipment batches preserve individual loans, personal scope and one signed statement", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic guard stock",
  );
  test.setTimeout(90_000);
  const manager = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const clerk = await signedInOperationsFixture(browser, "tenant-seal-clerk");
  const work = await selectOperationsTenant(manager.page, "Elbe Security GmbH");
  const intake = await selectOperationsTenant(clerk.page, "Elbe Security GmbH");
  const { tenant, site } = JSON.parse(
    readFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "set-reconciliation.json"),
      "utf8",
    ),
  );
  const root = (path: string) => `${path}/sites/${site}/guard-log/equipment`;
  const stock = () =>
    readOperations(
      manager.page,
      root(work),
    ) as Promise<ApiModels.EquipmentView>;
  const admin = (body: ApiModels.EquipmentChange, status = 204) =>
    tenantPost(manager.page.request, root(work) + "-admin", body, status);
  const post = (body: ApiModels.Movement, status: number | number[] = 200) =>
    tenantPost(manager.page.request, root(work), body, status);
  const book = async (body: ApiModels.Movement) => {
    const result = await (await post(body)).json();
    expect(result).toMatchObject({ state: "accepted", entryId: body.id });
    return result;
  };
  const lookup = (view: ApiModels.EquipmentView, id: string) =>
    view.items.find((i) => i.id === id)!;
  const move = (
    view: ApiModels.EquipmentView,
    id: string,
    kind: string,
  ): ApiModels.Movement => {
    const item = lookup(view, id);
    return {
      id: randomUUID(),
      item: id,
      kind,
      confirmed: true,
      previous: item.current.last ?? null,
      revision: item.revision,
      policy: view.revision,
      members: item.members,
    };
  };

  await proveOperationsHardware(manager.page);
  const before = await stock();
  const set = before.items.find((i) => i.details.kind === "keyset")!;
  const radio = before.items.find((i) => i.details.kind === "radio")!;
  const rear = before.items.find((i) => i.details.name === "Rear")!;
  const check = {
    place: before.places[0]!.id,
    condition: "good",
    usable: true,
  };
  await book({
    ...move(before, set.id, "return"),
    ...check,
    inspection: "complete",
  });
  await book({
    ...move(before, rear.id, "seal"),
    seal: { action: "apply", number: "000B-04" },
  });
  const employee: ApiModels.EmployeeSummary = (
    await readOperations(manager.page, work + "/personnel?search=SITE-STAFF")
  ).employees[0];
  await admin({
    action: "party",
    party: {
      id: randomUUID(),
      kind: "employee",
      employee: employee.id,
      name: "Ignored",
    },
  });
  const person = (await stock()).parties.find((p) => p.kind === "employee")!;
  expect(person.name).toBe(`${employee.givenName} ${employee.familyName}`);
  expect(person.employee).toBeFalsy();
  const query = { action: "personal", id: employee.id };
  const personal = async () => (await admin(query, 200)).json();
  expect(await personal()).toEqual([]);
  await admin({
    action: "rule",
    id: rear.id,
    revision: rear.revision,
    rule: {
      mode: "listed",
      allowed: [{ party: person.id, from: null, until: null }],
      receipt: "required",
      deadline: true,
    },
  });
  await admin({
    action: "local",
    policy: {
      ...before.local!,
      checks: ["integrity", "number"],
      journal: true,
    },
  });
  const ready = await stock();
  const readSeal = (view: ApiModels.EquipmentView) => {
    const seal = lookup(view, rear.id).seal!;
    return {
      action: "check",
      assignment: seal.id,
      previous: seal.last,
      expected: seal.number,
      observed: seal.number,
      status: "intact",
    };
  };
  const loan = (id: string) => ({
    ...move(ready, id, "issue"),
    personal: true,
    person: person.id,
    purpose: "Patrol",
  });
  const head = loan(radio.id);
  const unit = loan(set.id);
  const key = {
    ...loan(rear.id),
    seal: readSeal(ready),
    due: Number(ready.now) + 3600000,
  };
  const lines = [head, unit, key];
  const declaration = lines
    .map(
      (m) =>
        `Ich bestätige den Empfang von ${lookup(ready, m.item).details.name} (${m.item}) als ${person.name}. Zweck: Patrol. Rückgabe (UTC): ${m.due ? new Date(Number(m.due)).toISOString() : "–"}. Ausnahme: –. Vorgang: ${m.id}.` +
        (m.members ? ` Satzumfang: ${m.members.join(", ")}.` : "") +
        " Persönliche Überlassung.",
    )
    .join("\n");
  const ink = Buffer.alloc(5120, 13).toString("base64");
  const batch = { ...head, additional: [unit, key], declaration, ink };
  const courier = ready.parties.find((p) => p.kind === "person")!;
  await post({ ...head, person: courier.id }, 422);
  await post({ ...head, person: null, visitor: person.name }, 422);
  await post({ ...head, additional: [unit, key] }, 422);
  await post({ ...head, additional: [unit, loan(set.members![0]!)] }, 422);
  await post(
    {
      ...batch,
      additional: [unit],
      declaration: declaration.split("\n").slice(0, 2).join("\n"),
    },
    422,
  );
  await post(
    {
      ...batch,
      additional: [unit, { ...key, due: null }],
      declaration: declaration.replace(new Date(key.due).toISOString(), "–"),
    },
    422,
  );
  const external = { person: courier.id, personal: false };
  await post(
    {
      ...batch,
      ...external,
      additional: [
        { ...unit, ...external },
        { ...key, ...external },
      ],
      declaration: declaration
        .replaceAll(person.name, courier.name)
        .replaceAll(" Persönliche Überlassung.", ""),
    },
    422,
  );
  await post(
    {
      ...batch,
      declaration: declaration.replaceAll(" Persönliche Überlassung.", ""),
    },
    422,
  );
  for (const additional of [
    [key, unit],
    [unit, { ...key, purpose: "Changed" }],
    [unit, { ...key, seal: undefined }],
    [{ ...unit, members: [] }, key],
  ])
    await post({ ...batch, additional }, 422);
  for (const additional of [
    [unit, { ...key, person: courier.id }],
    [unit, { ...key, personal: false }],
    [unit, { ...key, ink, declaration }],
    [unit, { ...key, kind: "return" }],
    [unit, { ...key, id: unit.id }],
    [unit, { ...key, item: unit.item }],
    [unit, { ...key, additional: [head] }],
  ])
    await tenantPost(
      clerk.page.request,
      root(intake),
      { ...batch, additional },
      422,
    );
  await post(
    { ...batch, additional: [unit, { ...key, previous: randomUUID() }] },
    409,
  );
  expect((await stock()).items).toEqual(ready.items);
  const ids = lines.map((m) => `'${m.id}'`).join(",");
  expect(
    sql(`SELECT count(*) FROM secpal.equipment_event WHERE id IN (${ids})`),
  ).toBe("0");

  const [receipt, replay] = await Promise.all([book(batch), book(batch)]);
  expect(replay).toEqual(receipt);
  expect(receipt.outcomes).toEqual(
    lines.map(({ id }) => ({ id, state: "accepted" })),
  );
  await post(
    { ...batch, additional: [unit, { ...key, purpose: "Changed" }] },
    409,
  );
  await post(key, 409);
  await post({ ...head, id: randomUUID(), additional: [unit] }, 409);
  const issued = await stock();
  const open = await personal();

  // The personnel view opens the same site stock and protected proof.
  const page = manager.page;
  await page.goto(`/work/${work.split("/").at(-1)}`);
  await page.getByRole("tab", { name: "Personnel directory" }).click();
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button(`Open record for ${person.name}`).click();
  await button("Personal assignments").click();
  await page
    .getByRole("region", { name: "Personal assignments" })
    .getByLabel("Site", { exact: true })
    .selectOption(site);
  await expect(page.getByText("Receipt signature on file")).toHaveCount(3);
  await button("Stock and actions").first().click();
  await expect(button("Receive")).toBeVisible();
  await expect(button("Show history")).toHaveCount(0);
  await button("View assignment proof").click();
  await expect(page.getByText(`Batch · ${head.id}`)).toBeVisible();
  await expect(
    page.getByRole("img", { name: "Receipt signature" }),
  ).toBeVisible();
  await page.goto("about:blank");

  const otherEmployee = (
    await readOperations(manager.page, work + "/personnel?search=E-100")
  ).employees[0];
  expect(
    await (
      await admin({ action: "personal", id: otherEmployee.id }, 200)
    ).json(),
  ).toEqual([]);
  expect(open).toHaveLength(3);
  expect(JSON.stringify(open)).not.toContain(ink);
  for (const m of lines) {
    expect(lookup(issued, m.item)).toMatchObject({
      recipient: person.name,
      current: { loan: m.id, personal: true, status: "issued", place: null },
    });
    expect(open).toContainEqual(
      expect.objectContaining({
        item: m.item,
        loan: m.id,
        signed: true,
        status: "issued",
      }),
    );
    expect(
      await (await admin({ action: "proof", id: m.id }, 200)).json(),
    ).toMatchObject({ declaration, ink, recipient: person.name });
  }
  expect(lookup(issued, set.members![0]!).current.status).toBe("contained");
  expect(lookup(issued, rear.id).seal?.last).toBe(key.id);
  expect(
    sql(`SELECT count(*), count(journal), count(*) FILTER(WHERE journal IS NOT NULL AND id='${head.id}')
    FROM secpal.equipment_event WHERE id IN (${ids}) AND document->>'batch'='${head.id}'`),
  ).toBe("3|1|1");
  expect(
    sql(
      `SELECT count(*) FROM secpal.equipment_part WHERE event_id IN (${ids}) AND kind='signature'`,
    ),
  ).toBe("1");
  const exported = await (
    await admin({ action: "export", id: head.id }, 200)
  ).json();
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "batch.json"),
    JSON.stringify(exported),
  );
  const child = await (
    await admin({ action: "export", id: key.id }, 200)
  ).json();
  expect(child.document.batchCheckpoint).toBe(exported.checkpoint);
  expect(child.shared.document.scope).toEqual(
    lines.map(({ id, item }) => ({ id, item })),
  );
  expect(
    child.shared.parts.map((p: { kind: string }) => p.kind).sort(),
  ).toEqual(["proof", "signature"]);
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "batch-child.json"),
    JSON.stringify(child),
  );
  // The intake clerk has personnel scope for East only and no evidence permission.
  const scoped = await (
    await tenantPost(clerk.page.request, root(intake) + "-admin", query, 200)
  ).json();
  expect(scoped).toHaveLength(3);
  for (const m of lines)
    expect(scoped).toContainEqual(
      expect.objectContaining({ loan: m.id, signed: null }),
    );
  for (const body of [
    { ...query, id: otherEmployee.id },
    { action: "proof", id: key.id },
  ])
    await tenantPost(clerk.page.request, root(intake) + "-admin", body, 404);
  const history = await (
    await tenantPost(
      clerk.page.request,
      root(intake) + "-admin",
      { action: "history", id: set.members![0] },
      200,
    )
  ).json();
  expect(history).toContainEqual(
    expect.objectContaining({ id: unit.id, item: set.id, batch: head.id }),
  );
  expect(JSON.stringify(history)).not.toContain(person.name);
  expect(JSON.stringify(history)).not.toContain(ink);

  const correction = {
    ...move(issued, rear.id, "correct"),
    target: key.id,
    reason: "Patrol started at gate A",
  };
  await book(correction);
  expect(lookup(await stock(), rear.id).current).toEqual(
    lookup(issued, rear.id).current,
  );

  // Return the first item. An evidence hold on a different line must
  // preserve the shared original and both outstanding personal loans.
  await admin({ action: "local", policy: before.local! });
  const mapped = await stock();
  await book({ ...move(mapped, radio.id, "return"), ...check });
  await admin({
    action: "hold",
    id: key.id,
    reason: "Receipt review",
    until: key.due,
  });
  sql(`UPDATE secpal.equipment_part SET expires=now()-interval '1 day' WHERE event_id IN (${ids});
    SET ROLE secpal_guard_retention;
    SELECT secpal.expire_equipment('${tenant}','${site}')`);
  expect(
    sql(
      `SELECT count(*) FROM secpal.equipment_part WHERE kind='person' AND event_id IN (${ids})`,
    ),
  ).toBe("2");
  const outstanding = await personal();
  expect(outstanding).toHaveLength(2);
  for (const m of [unit, key])
    expect(outstanding).toContainEqual(
      expect.objectContaining({ item: m.item, loan: m.id, signed: true }),
    );
  expect(
    await (await admin({ action: "proof", id: key.id }, 200)).json(),
  ).toMatchObject({ declaration, ink });
  expect(await book(batch)).toEqual(receipt);
  const returned = {
    ...move(mapped, set.id, "return"),
    ...check,
    inspection: "complete",
  };
  const accepted = {
    ...move(mapped, rear.id, "return"),
    ...check,
    seal: readSeal(mapped),
  };
  await post(
    { ...returned, additional: [{ ...accepted, person: person.id }] },
    422,
  );
  const take = { ...returned, additional: [accepted] };
  expect(await book(take)).toEqual(await book(take));
  expect(await personal()).toEqual([]);
  const closed = await stock();
  for (const id of [set.id, radio.id, rear.id]) {
    const c = lookup(closed, id).current;
    expect(c.status).toBe("stored");
    expect(c.loan).toBeFalsy();
    expect(c.personal).toBeFalsy();
  }
  // An ordinary loan to the same employee stays out of the personal list.
  const temporary = {
    ...move(closed, set.id, "issue"),
    person: person.id,
    purpose: "Rounds",
  };
  await book(temporary);
  expect(await personal()).toEqual([]);
  const intakeSet = {
    ...move(closed, set.id, "return"),
    ...check,
    previous: temporary.id,
    inspection: "complete",
  };
  await tenantPost(clerk.page.request, root(intake), intakeSet, 200);
  // Keep a single personal loan active across the seal exercise and restore.
  const assignment = {
    ...move(closed, set.id, "issue"),
    previous: intakeSet.id,
    person: person.id,
    personal: true,
    purpose: "Personal set",
  };
  await book(assignment);
  expect(await personal()).toMatchObject([
    { item: set.id, loan: assignment.id, signed: false },
  ]);

  // Two independent users observed the same predecessor. Losing the radio
  // cannot leave an accepted orphan key in a rejected batch.
  await admin({
    action: "rule",
    id: rear.id,
    revision: lookup(closed, rear.id).revision,
    rule: { mode: "any", allowed: [], receipt: "none" },
  });
  const start = await stock();
  const single = { ...move(start, radio.id, "issue"), visitor: "Single" };
  const extra = { ...move(start, radio.id, "issue"), visitor: "Team" };
  const pair = {
    ...move(start, rear.id, "issue"),
    visitor: "Team",
    additional: [extra],
  };
  const [one, two] = await Promise.all([
    tenantPost(clerk.page.request, root(intake), single, [200, 422]),
    post(pair, [200, 409]),
  ]);
  const won = two.status() === 200;
  if (won) expect((await two.json()).state).toBe("accepted");
  if (one.status() === 200)
    expect((await one.json()).state).toBe(won ? "withheld" : "accepted");
  else expect(won).toBe(true);
  const end = await stock();
  expect(lookup(end, radio.id).current.loan).toBe(won ? extra.id : single.id);
  expect(lookup(end, rear.id).current.loan).toBe(won ? pair.id : null);
  expect(
    sql(
      `SELECT count(*) FROM secpal.equipment_event WHERE id IN ('${pair.id}','${extra.id}')`,
    ),
  ).toBe(won ? "2" : "0");
  for (const id of won ? [radio.id, rear.id] : [radio.id])
    await book({ ...move(end, id, "found"), ...check });
  for (const [file, { device, context }] of [
    ["tenant-operations-A-keys", manager],
    ["tenant-seal-clerk", clerk],
  ] as const) {
    const { credentials } = await device.connection.send(
      "WebAuthn.getCredentials",
      { authenticatorId: device.authenticatorId },
    );
    saveCredential(file, credentials);
    await context.close();
  }
});

test("consumables preserve exact stock, counts, transfers and seal debits", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses synthetic scoped equipment",
  );
  test.setTimeout(120000);
  const { page, device, context } = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const work = await selectOperationsTenant(page, "Elbe Security GmbH");
  const member = work.split("/").at(-1)!;
  const { tenant, site } = JSON.parse(
    readFileSync(
      join(process.env.SECPAL_TEST_FIXTURE!, "set-reconciliation.json"),
      "utf8",
    ),
  );
  const root = work + "/sites/" + site + "/guard-log/equipment";
  const get = () =>
    readOperations(page, root) as Promise<ApiModels.EquipmentView>;
  const admin = (body: ApiModels.EquipmentChange, status = 204) =>
    tenantPost(page.request, root + "-admin", body, status);
  const post = async (m: ApiModels.Movement, status = 200) => {
    const r = await tenantPost(page.request, root, m, status);
    if (status === 200)
      expect(await r.json()).toMatchObject({
        state: "accepted",
        entryId: m.id,
      });
  };
  await proveOperationsHardware(page);
  const initial = await get();
  const a = initial.places[0]!.id;
  await admin({
    action: "place",
    place: { id: randomUUID(), name: "West store", control: "shared" },
  });
  const b = (await get()).places.find((p) => p.name === "West store")!.id;
  await admin({
    action: "local",
    policy: { ...initial.local!, journal: false, checks: [] },
  });
  for (const item of [
    { name: "Batteries", unit: "cells" },
    { name: "Cable", unit: "m" },
    { name: "Disposable", unit: "seal", disposableSeal: true },
  ]) {
    await admin({
      action: "item",
      item: { ...item, kind: "material", home: a },
    });
  }
  await admin(
    {
      action: "item",
      item: {
        name: "Invalid",
        kind: "material",
        unit: "box",
        disposableSeal: true,
        home: a,
      },
    },
    404,
  );
  await admin({
    action: "item",
    item: { name: "Torch", kind: "equipment", home: a },
  });
  const lookup = async (name: string) =>
    (await get()).items.find((i) => i.details.name === name)!;
  const view = await get();
  const move = (
    item: ApiModels.EquipmentItem,
    kind: string,
  ): ApiModels.Movement => ({
    id: randomUUID(),
    item: item.id,
    kind,
    confirmed: true,
    previous: item.current.last ?? null,
    revision: item.revision,
    policy: view.revision,
  });
  const stock = async (
    kind: string,
    amount: string,
    place = a,
    destination?: string,
    name = "Batteries",
  ): Promise<ApiModels.Movement> => {
    const item = await lookup(name);
    const level = item.current.levels?.find((s) => s.place === place);
    return {
      ...move(item, kind),
      stock: {
        amount,
        place,
        destination,
        material: item.id,
        previous: item.current.last,
        ...(["count", "adjust"].includes(kind) && {
          basis: level?.last,
          expected: level?.balance ?? "0",
        }),
        ...(kind === "adjust" && { case: level?.case }),
      },
    };
  };
  const balances = async () =>
    Object.fromEntries(
      (await lookup("Batteries")).current.levels!.map((l) => [
        l.place,
        l.balance,
      ]),
    );
  await post(await stock("supply", "24"));
  const transfer = await stock("relocate", "9", a, b);
  await post(transfer);
  await post(transfer);
  await post({ ...transfer, stock: { ...transfer.stock!, amount: "8" } }, 409);
  await post(await stock("consume", "4", b));
  const count = await stock("count", "3", b);
  await post(count);
  expect(await balances()).toEqual({ [a]: "15", [b]: "5" });
  const correction = {
    ...(await stock("adjust", "-2", b)),
    reason: "Confirmed shortage",
  };
  expect(correction.stock?.case).toBe(count.id);
  await post({ ...correction, reason: null }, 422);
  await post(correction);
  await post(correction);
  await post(await stock("relocate", "2", b, a));
  expect(await balances()).toEqual({ [a]: "17", [b]: "1" });
  await post(await stock("relocate", "1", a, randomUUID()), 422);
  await post(await stock("relocate", "1", a, a), 422);
  await post({ ...(await stock("consume", "1")), person: randomUUID() }, 422);
  await post({ ...(await stock("supply", "1")), stock: null }, 422);
  expect(await balances()).toEqual({ [a]: "17", [b]: "1" });
  const evidence = async (id: string) =>
    await (await admin({ action: "proof", id }, 200)).json();
  expect(await evidence(correction.id)).toMatchObject({
    reason: "Confirmed shortage",
    operatorId: member,
    stock: { input: { case: count.id }, balance: "3" },
  });
  await admin({
    action: "hold",
    id: correction.id,
    reason: "Stock review",
    until: Number(view.now) + 3600000,
  });
  sql(`UPDATE secpal.equipment_part SET expires=now()-interval '1 day' WHERE event_id='${correction.id}';
 SET ROLE secpal_guard_retention; SELECT secpal.expire_equipment('${tenant}','${site}')`);
  expect((await evidence(correction.id)).stock.balance).toBe("3");

  const torch = await lookup("Torch");
  await post({
    ...move(torch, "receive"),
    place: a,
    condition: "good",
    usable: true,
  });
  await post({
    ...move(await lookup("Torch"), "inspect"),
    source: a,
    place: a,
    condition: "damaged",
    usable: true,
  });
  expect((await lookup("Torch")).current).toMatchObject({
    condition: "damaged",
    usable: true,
    case: null,
  });
  const torchTransfer = {
    ...move(await lookup("Torch"), "transfer"),
    source: a,
    place: b,
  };
  await post(torchTransfer);
  expect((await lookup("Torch")).current).toMatchObject({
    place: b,
    status: "stored",
    loan: null,
  });
  await post({ ...move(await lookup("Torch"), "retire"), source: b });
  expect((await lookup("Torch")).current.status).toBe("retired");
  const target = (await get()).items.find((i) => i.id === b)!;
  await post({
    ...move(target, "seal"),
    seal: { action: "apply", number: "010" },
  });
  await post(await stock("supply", "5", a, undefined, "Disposable"));
  const rolls = await lookup("Disposable");
  const replace = {
    ...move(await lookup("West store"), "seal"),
    seal: {
      action: "reseal",
      assignment: (await lookup("West store")).seal!.id,
      previous: (await lookup("West store")).seal!.last,
      expected: "010",
      number: "011",
    },
    stock: {
      amount: "1",
      material: rolls.id,
      place: a,
      previous: rolls.current.last,
    },
  };
  await post({ ...replace, confirmed: false }, 422);
  await post(
    {
      ...replace,
      stock: { ...replace.stock, material: (await lookup("Batteries")).id },
    },
    422,
  );
  await post(replace);
  await post(replace);
  await post(replace);
  await post({ ...replace, id: randomUUID() }, 409);
  const applied = await lookup("West store");
  const check = {
    ...move(applied, "seal"),
    seal: {
      action: "check",
      assignment: applied.seal!.id,
      previous: applied.seal!.last,
      expected: "011",
      status: "intact",
    },
  };
  await post({ ...check, stock: replace.stock }, 422);
  await post(check);
  await post({
    ...move(applied, "seal"),
    reason: "Access",
    seal: {
      action: "open",
      assignment: applied.seal!.id,
      previous: check.id,
      expected: "011",
    },
  });
  expect((await lookup("Disposable")).current.levels![0]!.balance).toBe("4");
  await post(await stock("consume", "0.5", a, undefined, "Disposable"), 422);
  await post(await stock("consume", "0.000001", a, undefined, "Cable"));
  expect((await lookup("Cable")).current.levels![0]!.case).toBeTruthy();
  await admin({ action: "local", policy: initial.local! });
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "stock.json"),
    JSON.stringify({
      tenant,
      site,
      member,
      view: await get(),
      material: (await lookup("Batteries")).id,
      a,
      b,
      correction: correction.id,
      torchTransfer: torchTransfer.id,
    }),
  );
  const { credentials } = await device.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: device.authenticatorId },
  );
  saveCredential("tenant-operations-A-keys", credentials);
  await context.close();
});

test("consumable evidence retains proposals and movement details", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic stock ledger",
  );
  test.setTimeout(90000);
  const { page, device, context } = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const work = await selectOperationsTenant(page, "Elbe Security GmbH");
  const { site, member, view, a, b, material, correction, torchTransfer } =
    JSON.parse(
      readFileSync(
        join(process.env.SECPAL_TEST_FIXTURE!, "stock.json"),
        "utf8",
      ),
    );
  const proposal = readFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "stock-proposal"),
    "utf8",
  );
  const lookup = (name: string) =>
    (view as ApiModels.EquipmentView).items.find(
      (i) => i.details.name === name,
    )!;
  await proveOperationsHardware(page);
  const root = work + "/sites/" + site + "/guard-log/equipment";
  // This export can originate on 044. Rebuild the exact original from
  // its retained parts and exercise the server's original fingerprint.
  const legacy = JSON.parse(
    readFileSync(join(process.env.SECPAL_TEST_FIXTURE!, "keyset.json"), "utf8"),
  );
  const part = (kind: string) =>
    JSON.parse(
      legacy.parts.find((p: { kind: string }) => p.kind === kind).value,
    );
  const { id, item, kind, previous, policy, revision, members, due } =
    part("movement");
  const { ink, declaration } = part("signature");
  const old = {
    id,
    item,
    kind,
    previous,
    policy,
    revision,
    members,
    due,
    ink,
    declaration,
    confirmed: true,
    person: part("person").person,
    purpose: part("proof").purpose,
  };
  const replay = await tenantPost(page.request, root, old, 200);
  expect(await replay.json()).toMatchObject({ state: "accepted", entryId: id });
  await tenantPost(page.request, root, { ...old, purpose: "Other" }, 409);

  const get = () =>
    readOperations(page, root) as Promise<ApiModels.EquipmentView>;
  const admin = (body: ApiModels.EquipmentChange) =>
    tenantPost(page.request, root + "-admin", body, 204);
  const book = (movement: ApiModels.Movement, status = 200) =>
    tenantPost(page.request, root, movement, status);
  const yard = async (name: string) =>
    (await get()).items.find((i) => i.details.name === name)!;
  const move = (
    i: ApiModels.EquipmentItem,
    kind: string,
  ): ApiModels.Movement => ({
    id: randomUUID(),
    item: i.id,
    revision: i.revision,
    kind,
    previous: i.current.last ?? null,
    policy: view.revision,
    confirmed: true,
    members: i.members,
  });
  for (const [kind, name] of [
    ["keyset", "Yard set"],
    ["key", "Yard key"],
  ] as const) {
    await admin({ action: "item", item: { kind, name, home: a } });
    await book({
      ...move(await yard(name), "receive"),
      place: a,
      condition: "good",
      usable: true,
      ...(kind === "keyset" && { inspection: "complete" }),
    });
  }
  const set = await yard("Yard set"),
    key = await yard("Yard key");
  await admin({
    action: "compose",
    id: set.id,
    revision: set.revision,
    members: [key.id],
    placeId: a,
    confirmed: true,
  });
  const crossing = {
    ...move(await yard("Yard set"), "transfer"),
    source: a,
    place: b,
    inspection: "complete",
  };
  await book({ ...crossing, members: [] }, 422);
  await book(
    { ...move(await yard("Yard key"), "transfer"), source: a, place: b },
    422,
  );
  await book(crossing);
  await book(crossing);
  expect((await yard("Yard key")).current.status).toBe("contained");
  expect((await yard("Yard set")).current.place).toBe(b);
  await book({ ...move(await yard("Yard set"), "retire"), source: b });
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto("/work/" + member);
  await page.getByRole("tab", { name: "Keys and equipment" }).click();
  await page.getByLabel("Site", { exact: true }).selectOption(site);
  await test.step("One disposable seal choice applies only to its material", async () => {
    const admin = page
      .locator("details")
      .filter({ has: page.getByText("Administration", { exact: true }) });
    await admin.locator("summary").click();
    const setup = admin.getByLabel("Setup", { exact: true });
    const type = admin.getByLabel("Type", { exact: true });
    const seal = admin.getByLabel("Count disposable seals individually");
    const unit = admin.getByLabel(/^Unit/);
    await setup.selectOption("item");
    await type.selectOption("material");
    await seal.check();
    await expect(unit).toHaveCount(0);
    await admin.getByLabel("Usual storage").selectOption(a);
    await admin.getByLabel(/^Name/).fill("Gate seals");
    await admin.getByRole("button", { name: "Save", exact: true }).click();
    await expect(setup).toHaveValue("");
    expect((await yard("Gate seals")).details).toMatchObject({
      disposableSeal: true,
      unit: "seal",
    });

    await setup.selectOption("item");
    await type.selectOption("material");
    await expect(seal).not.toBeChecked();
    await expect(unit).toHaveValue("");
    await seal.check();
    await type.selectOption("equipment");
    await type.selectOption("material");
    await expect(seal).not.toBeChecked();
    await expect(unit).toHaveValue("");
    await unit.fill("litres");
    await admin.getByLabel("Usual storage").selectOption(a);
    await admin.getByLabel(/^Name/).fill("Cleaner");
    await admin.getByRole("button", { name: "Save", exact: true }).click();
    await expect(setup).toHaveValue("");
    expect((await yard("Cleaner")).details).toMatchObject({
      disposableSeal: false,
      unit: "litres",
    });
    await admin.locator("summary").click();
  });
  await page
    .getByLabel("Material, item or location")
    .selectOption(lookup("Cable").id);
  await page.getByRole("button", { name: "Opening stock or receipt" }).click();
  await page.getByLabel(/Quantity · m/).fill("9007199254740993,000002");
  await page.getByRole("button", { name: "Confirm movement" }).click();
  await expect(
    page.getByText("Total · 9007199254740993.000001 m"),
  ).toBeVisible();
  await expect(page.getByText("Server confirmed", { exact: true })).toHaveCount(
    1,
  );
  await page.getByRole("button", { name: "Move stock" }).click();
  await page.getByLabel("Destination").selectOption(b);
  await page.getByLabel(/Quantity · m/).fill("0,000001");
  await page.getByRole("button", { name: "Confirm movement" }).click();
  await expect(
    page.getByText("West store · 0.000001 m", { exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(320);

  await page.getByRole("button", { name: "Record physical count" }).click();
  await page.getByLabel(/Quantity · m/).fill("2");
  await page.getByLabel("Late documentation").check();
  const actual = new Date(Number(view.now) - 3600000)
    .toISOString()
    .replace(/\.\d+Z$/, "Z");
  await page.getByLabel(/Actual time with UTC offset/).fill(actual);
  await page
    .getByLabel("Reason", { exact: false })
    .first()
    .fill("Observed earlier");
  const endpoint = "**" + root;
  const confirm = page.getByRole("button", { name: "Confirm movement" });
  await page.route(endpoint, (route) => route.fulfill({ status: 422 }), {
    times: 1,
  });
  await confirm.click();
  await expect(page.getByText(/^Rejected. Check stock/)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Retry", exact: true }),
  ).toHaveCount(0);
  await confirm.click();
  await expect(page.getByText(/^Counted 2 ·/)).toBeVisible();
  const last = (await get()).history![0]!;
  expect(last.at).toBe(Date.parse(actual));
  expect(last.stale).toBe(true);
  const select = page.getByLabel("Material, item or location");
  const proof = async (id: string) => {
    await page
      .getByRole("button", { name: "Show history", exact: true })
      .click();
    if (id === correction)
      await page.getByRole("button", { name: "Older records" }).click();
    await page.getByLabel("Record", { exact: true }).selectOption(id);
    await page.getByRole("button", { name: "View proof", exact: true }).click();
    await expect(page.getByText(/^Observation time ·/)).toBeVisible();
  };
  await select.selectOption(material);
  await proof(correction);
  await expect(page.getByText("Reason · Confirmed shortage")).toBeVisible();
  await proof(proposal);
  await expect(page.getByText("Proposal · not booked")).toBeVisible();
  await expect(page.getByText(/Batteries .* · -3 cells/)).toBeVisible();
  await expect(page.getByText("Expected · 17")).toBeVisible();
  await expect(page.getByText(/^Basis record ·/)).toBeVisible();
  await expect(page.getByText("Reason · Recount")).toBeVisible();
  await select.selectOption(lookup("Torch").id);
  await proof(torchTransfer);
  await expect(
    page.getByText("Location transfer", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(
      (view as ApiModels.EquipmentView).places.find((p) => p.id === a)!.name +
        " → West store",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("Damaged · usable", { exact: true }),
  ).toBeVisible();
  await select.selectOption(set.id);
  await proof(crossing.id);
  await expect(
    page.getByText("Location transfer", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("Good · usable", { exact: true })).toBeVisible();
  await expect(page.getByText(/ → West store$/)).toBeVisible();
  const { credentials } = await device.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: device.authenticatorId },
  );
  saveCredential("tenant-operations-A-keys", credentials);
  await context.close();
});

test("physical seals preserve scoped custody and historical assignments", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic guard stock",
  );
  test.setTimeout(90_000);
  const manager = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const clerk = await signedInOperationsFixture(browser, "tenant-seal-clerk");
  const work = await selectOperationsTenant(manager.page, "Elbe Security GmbH");
  const intake = await selectOperationsTenant(clerk.page, "Elbe Security GmbH");
  const member = work.split("/").at(-1)!;
  const tenant = sql(
    `SELECT tenant_id FROM secpal.tenant_membership WHERE id='${member}'`,
  );
  const sites = (await readOperations(manager.page, work + "/sites"))
    .sites as ApiModels.SiteOption[];
  const site = sites.find((s) => s.name === "Same-day access review")!.id;
  const root = (path: string, selected = site) =>
    `${path}/sites/${selected}/guard-log/equipment`;
  const stock = () =>
    readOperations(
      manager.page,
      root(work),
    ) as Promise<ApiModels.EquipmentView>;
  const admin = (body: ApiModels.EquipmentChange, status = 204) =>
    tenantPost(manager.page.request, root(work) + "-admin", body, status);
  const book = async (movement: ApiModels.Movement, status = 200) => {
    const response = await tenantPost(
      manager.page.request,
      root(work),
      movement,
      status,
    );
    if (status === 200)
      expect(await response.json()).toMatchObject({
        state: "accepted",
        entryId: movement.id,
      });
  };
  const lookup = (view: ApiModels.EquipmentView, id: string) =>
    view.items.find((i) => i.id === id)!;
  const checks = ["quantity", "identity", "condition", "integrity", "number"];
  const initial = await stock();
  const configure = (journal: boolean) =>
    admin({
      action: "local",
      policy: { ...initial.local!, checks, journal },
    });
  await proveOperationsHardware(manager.page);
  await configure(true);
  const mapped = await stock();
  const place = lookup(mapped, mapped.places[0]!.id);
  expect(place.details.kind).toBe("place");
  const move = (
    item: ApiModels.EquipmentItem,
    kind = "seal",
    policy = mapped.revision,
  ) => ({
    id: randomUUID(),
    item: item.id,
    revision: item.revision,
    policy,
    previous: item.current.last ?? null,
    kind,
    confirmed: true,
  });
  const cabinet = {
    ...move(place),
    seal: { action: "apply", number: "000SAFE-01" },
  };
  await book(cabinet);
  await book(cabinet);
  const mappedJournal =
    sql(`SELECT g.document::text FROM secpal.equipment_event e
    JOIN secpal.guard_evidence g ON g.entry_id=e.journal WHERE e.id='${cabinet.id}'`);
  expect(mappedJournal).toContain("equipment");
  for (const value of [cabinet.id, place.id, cabinet.seal.number])
    expect(mappedJournal).not.toContain(value);

  await configure(false);
  const ready = await stock();
  expect(ready.policy?.checks).toEqual(checks);
  const { revision } = ready;
  const apply = (
    item: ApiModels.EquipmentItem,
    number: string,
    medium?: ApiModels.LabelInput,
    identify = false,
  ) => ({
    ...move(item, "seal", revision),
    seal: { action: "apply", number, medium, identify },
  });
  const bound = (item: ApiModels.EquipmentItem, action: string) => ({
    action,
    assignment: item.seal!.id,
    previous: item.seal!.last,
    expected: item.seal!.number,
  });
  const sealEvent = (item: ApiModels.EquipmentItem, action: string) => ({
    ...move(item, "seal", revision),
    seal: bound(item, action),
  });
  const set = ready.items.find((i) => i.details.kind === "keyset")!;
  const key = lookup(ready, set.members![0]!);
  const radio = ready.items.find((i) => i.details.kind === "radio")!;
  expect(set.current.loan).toBeTruthy();
  const medium = { kind: "nfc", value: "04AABBCC112233" };
  const first = apply(set, "000017", medium, true);
  await book({ ...first, confirmed: false }, 422);
  await book(apply(set, " 000017"), 422);
  await book(
    apply(set, "000017", { kind: "nfc", value: "08000001" }, true),
    422,
  );
  await book(first);
  await book({ ...first, seal: { ...first.seal, number: "17" } }, 409);
  await book(apply(key, "000018", medium, true), 409);
  await admin({ action: "label", id: set.id, retire: first.id }, 409);
  const keySeal = apply(key, "000018", { kind: "barcode", value: "000018" });
  await book(keySeal);
  const open = sealEvent(lookup(ready, place.id), "open");
  await book(open, 422);
  await book({ ...open, reason: "Collect contents" });
  const before = await stock();
  const tagged = lookup(before, set.id);
  const digest = createHash("sha256")
    .update(site + "/nfc/" + medium.value)
    .digest("hex");
  expect(tagged.seal).toMatchObject({
    id: first.id,
    label: first.id,
    number: "000017",
    status: "unchecked",
    digest,
  });
  expect(tagged.current).toEqual(set.current);
  expect(before.labels!.find((l) => l.id === first.id)).toMatchObject({
    item: set.id,
    digest,
  });
  expect(JSON.stringify(before)).not.toContain(medium.value);
  expect(lookup(before, place.id).seal).toMatchObject({ status: "opened" });
  expect(lookup(before, place.id).seal!.case).toBeFalsy();
  expect(lookup(before, key.id)).toMatchObject({
    containedIn: set.id,
    current: key.current,
    seal: { id: keySeal.id, status: "unchecked" },
  });
  expect(before.labels!.some((l) => l.id === keySeal.id)).toBe(false);

  // The clerk can issue and replace a seal here but cannot submit a standalone inspection.
  const check = {
    ...sealEvent(tagged, "check"),
    label: first.id,
    seal: { ...bound(tagged, "check"), observed: "000017", status: "intact" },
  };
  await tenantPost(clerk.page.request, root(intake), check, 422);
  const other = sites.find((s) => s.id !== site)!.id;
  await tenantPost(clerk.page.request, root(intake, other), check, 404);
  await tenantPost(
    clerk.page.request,
    root(intake) + "-admin",
    { action: "proof", id: first.id },
    404,
  );
  const replacements = ["000019", "000020"].map((number) => ({
    ...move(tagged, "seal", revision),
    seal: {
      ...bound(tagged, "reseal"),
      number,
      medium: { kind: "qr", value: "seal-" + number },
      identify: true,
    },
  }));
  const race = await Promise.all([
    tenantPost(manager.page.request, root(work), replacements[0], [200, 409]),
    tenantPost(clerk.page.request, root(intake), replacements[1], [200, 409]),
  ]);
  expect(race.map((r) => r.status()).sort()).toEqual([200, 409]);
  const winner = replacements[race.findIndex((r) => r.status() === 200)]!;
  await book(check, 409);
  await book(apply(radio, "000021", medium, true), 409);
  const after = await stock();
  expect(lookup(after, set.id)).toMatchObject({
    current: set.current,
    recipient: set.recipient,
    seal: {
      id: winner.id,
      number: winner.seal.number,
      status: "unchecked",
      label: winner.id,
    },
  });
  const sealHistory = await (
    await admin({ action: "seals", id: set.id }, 200)
  ).json();
  expect(sealHistory).toMatchObject([
    { id: winner.id, number: winner.seal.number, ends: null },
    { id: first.id, number: "000017", ends: sealHistory[0].starts },
  ]);
  expect(JSON.stringify(sealHistory)).not.toContain(medium.value);
  expect(after.labels!.some((l) => l.id === first.id)).toBe(false);
  expect(after.labels!.filter((l) => l.id === winner.id)).toHaveLength(1);
  expect(
    sql(
      `SELECT count(*) FROM secpal.equipment_event WHERE id IN ('${replacements[0]!.id}', '${replacements[1]!.id}') AND journal IS NULL`,
    ),
  ).toBe("1");
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "seal-reconciliation.json"),
    JSON.stringify({ tenant, site, member, before, after, check }),
  );

  // Each configured physical check must be explicit, including the number
  // comparison even when an identifier was read.
  await book(apply(radio, "000021"));
  const sealed = lookup(await stock(), radio.id);
  const inspect = (item: ApiModels.EquipmentItem, kind: string) => ({
    ...move(item, kind, revision),
    quantity: 1,
    identity: true,
    checkedCondition: "good",
    seal: { ...bound(item, "check"), observed: "000021", status: "intact" },
  });
  const issue = { ...inspect(sealed, "issue"), visitor: "Runner" };
  for (const invalid of [
    { quantity: undefined },
    { identity: false },
    { checkedCondition: undefined },
    { seal: undefined },
    { seal: { ...issue.seal, status: "unchecked" } },
    { seal: { ...issue.seal, observed: "21" } },
  ])
    await book({ ...issue, ...invalid }, 422);
  await book(issue);
  const issued = lookup(await stock(), radio.id);
  expect(issued.current.loan).toBe(issue.id);
  expect(issued.seal).toMatchObject({ status: "intact", last: issue.id });
  const take = {
    ...inspect(issued, "return"),
    place: place.id,
    condition: "good",
    usable: true,
    seal: { ...bound(issued, "check"), observed: "21", status: "mismatch" },
  };
  await book(take, 422);
  const report = { ...take, reason: "Different number found" };
  await book(report);
  const returned = lookup(await stock(), radio.id);
  expect(returned.current.loan).toBeFalsy();
  expect(returned.seal).toMatchObject({
    case: take.id,
    status: "mismatch",
    number: "000021",
  });
  await book({ ...inspect(returned, "issue"), visitor: "Runner" }, 422);
  const resolve = {
    ...sealEvent(returned, "resolve"),
    reason: "Reviewed difference",
  };
  await tenantPost(clerk.page.request, root(intake), resolve, 422);
  await book(resolve);
  const resolved = lookup(await stock(), radio.id);
  expect(resolved.seal?.status).toBe("mismatch");
  expect(resolved.seal?.case).toBeFalsy();
  await book({ ...inspect(resolved, "found"), place: place.id }, 422);
  await admin({
    action: "hold",
    id: report.id,
    reason: "Seal review",
    until: Number(after.now) + 3600000,
  });
  sql(`UPDATE secpal.equipment_part SET expires=now()-interval '1 day' WHERE event_id='${report.id}';
    SET ROLE secpal_guard_retention;
    SELECT secpal.expire_equipment('${tenant}','${site}')`);
  const evidence = await (
    await admin({ action: "proof", id: report.id }, 200)
  ).json();
  expect(evidence).toMatchObject({
    seal: report.seal,
    reason: report.reason,
    quantity: 1,
    identity: true,
    checkedCondition: "good",
    operatorId: member,
  });
  const exported = await (
    await admin({ action: "export", id: report.id }, 200)
  ).json();
  writeFileSync(
    join(process.env.SECPAL_TEST_FIXTURE!, "seal.json"),
    JSON.stringify(exported),
  );
  const { credentials } = await clerk.device.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: clerk.device.authenticatorId },
  );
  saveCredential(
    "tenant-Dual-key",
    credentials.find((key) => key.isResidentCredential),
  );
  await manager.context.close();
  await clerk.context.close();
});

test("equipment passkey receipts bind an active employee without a session change", async ({
  browser,
}, info) => {
  test.skip(
    info.project.name !== "desktop" || !fixture,
    "Uses the synthetic WORK inventory",
  );
  test.setTimeout(90000);
  const manager = await signedInOperationsFixture(
    browser,
    "tenant-operations-A-keys",
  );
  const { page, device } = manager;
  const work = await selectOperationsTenant(page, "Elbe Security GmbH");
  const { tenant, site } = savedOperationsCredential("set-reconciliation.json");
  const path = work + "/sites/" + site + "/guard-log/equipment";
  const stock = () =>
    readOperations(page, path) as Promise<ApiModels.EquipmentView>;
  const admin = (body: ApiModels.EquipmentChange, status = 204) =>
    tenantPost(page.request, path + "-admin", body, status);
  const submit = (body: ApiModels.ReceiptInput, status = 200) =>
    tenantPost(page.request, path + "-receipt", body, status);
  await proveOperationsHardware(page);
  const before = await stock();
  const person = before.parties.find((p) => p.kind === "employee")!;
  const membership = sql(`SELECT l.membership_id FROM secpal.equipment_party p
    JOIN secpal.employee_membership l USING(tenant_id,employee_id)
    WHERE p.tenant_id='${tenant}' AND p.site_id='${site}' AND p.id='${person.id}' AND l.unlinked_at IS NULL`);
  expect(membership).toMatch(/^[a-f0-9-]{36}$/);
  const account = sql(
    `SELECT account_id FROM secpal.tenant_membership WHERE tenant_id='${tenant}' AND id='${membership}' AND state='active'`,
  );
  expect(account).toMatch(/^[a-f0-9-]{36}$/);
  const employee = await browser.newPage({
    baseURL: origin,
    ignoreHTTPSErrors: true,
  });
  await employee.goto("/");
  const recipientKey = await addVirtualKey(employee);
  const ref = await fixtureTenantKey(
    employee,
    account,
    "Receipt employee",
    "passkey",
  );
  const sessions = () =>
    sql(
      `SELECT count(*) FROM secpal.identity_session WHERE account_id='${account}'`,
    );
  const count = sessions();
  const place = before.places[0]!.id;
  const check = { place, condition: "good", usable: true };
  const move = (
    view: ApiModels.EquipmentView,
    id: string,
    kind: string,
  ): ApiModels.Movement => {
    const item = view.items.find((i) => i.id === id)!;
    return {
      id: randomUUID(),
      item: id,
      revision: item.revision,
      policy: view.revision,
      previous: item.current.last ?? null,
      kind,
      confirmed: true,
    };
  };
  const ids: string[] = [];
  for (const name of ["Z Blue", "Z Green"]) {
    await admin({
      action: "item",
      item: {
        kind: "key",
        name,
        home: place,
        owner: "Site",
        managedBy: "Gate",
        inventory: null,
        serial: null,
        mark: null,
      },
    });
    const v = await stock();
    const item = v.items.find((i) => i.details.name === name)!;
    ids.push(item.id);
    await tenantPost(
      page.request,
      path,
      { ...move(v, item.id, "verify"), ...check },
      200,
    );
    await admin({
      action: "rule",
      id: item.id,
      revision: item.revision,
      rule: {
        mode: "listed",
        allowed: [{ party: person.id, from: null, until: null }],
        receipt: "passkey",
      },
    });
  }
  const first = ids[0]!,
    second = ids[1]!;
  const issue = (v: ApiModels.EquipmentView, id: string) => ({
    ...move(v, id, "issue"),
    person: person.id,
    purpose: "Gate duty",
  });
  const one = issue(await stock(), first);
  await tenantPost(page.request, path, one, 422);
  await tenantPost(page.request, path, { ...one, missing: "refused" }, 422);
  const begin = (movement: ApiModels.Movement) => ({
    action: "begin",
    attempt: randomUUID(),
    movement,
  });
  // The earlier synthetic employment ended. A credential alone cannot receive stock.
  await submit(begin(one), 404);
  sql(`INSERT INTO secpal.employment_period(tenant_id,employee_id,employee_key,starts_on)
    SELECT e.tenant_id,e.id,e.range_key,secpal.business_date(t.business_time_zone,now())
    FROM secpal.employee e JOIN secpal.tenant t ON t.id=e.tenant_id
    WHERE e.tenant_id='${tenant}' AND e.reference='SITE-STAFF'`);
  const signed = async (movement: ApiModels.Movement, signer = employee) => {
    const request = begin(movement);
    const offer = await (await submit(request)).json();
    expect(offer).not.toHaveProperty("userHandle");
    const { declaration, options } = offer;
    expect(options.allowCredentials ?? []).toHaveLength(0);
    expect(options.userVerification).toBe("required");
    expect(declaration).toContain(person.name);
    expect(declaration).toContain(movement.id);
    return {
      ...request,
      action: "finish",
      declaration,
      assertion: await fixtureAssertion(signer, options),
    };
  };
  const wrongKey = await signed(one, page);
  await submit(wrongKey, 409);
  await submit(wrongKey, 409);
  const wrongHandle = await signed(one);
  (
    wrongHandle.assertion.response as AuthenticatorAssertionResponseJSON
  ).userHandle = Buffer.alloc(16).toString("base64url");
  await submit(wrongHandle, 409);
  const cancelled = await signed(one);
  await submit({ action: "cancel", attempt: cancelled.attempt });
  await submit(cancelled, 409);
  const stale = await signed(one);
  const fresh = await signed(one);
  await submit(stale, 409);
  await submit({ ...fresh, declaration: fresh.declaration + "!" }, 409);
  await submit(fresh, 409);
  const changed = await signed(one);
  await submit({ ...changed, movement: { ...one, purpose: "Other" } }, 409);
  const reselected = await signed(one);
  await selectOperationsTenant(page, "Elbe Security GmbH");
  await submit(reselected, 409);
  const oldPolicy = await signed(one);
  const current = await stock();
  const other = issue(current, second);
  await admin({
    action: "rule",
    id: first,
    revision: one.revision,
    rule: {
      mode: "listed",
      allowed: [{ party: person.id, from: null, until: null }],
      receipt: "passkey",
    },
  });
  await submit(oldPolicy, 422);
  const staleLine = await signed(other);
  await tenantPost(
    page.request,
    path.replace(site, randomUUID()) + "-receipt",
    staleLine,
    404,
  );
  await submit(staleLine, 409);
  const suspended = await signed(other);
  sql(
    `UPDATE secpal.tenant_membership SET state='suspended' WHERE tenant_id='${tenant}' AND id='${membership}'`,
  );
  await submit(suspended, 404);
  sql(
    `UPDATE secpal.tenant_membership SET state='active' WHERE tenant_id='${tenant}' AND id='${membership}'`,
  );
  await submit(suspended, 409);
  expect(
    (await stock()).items.find((i) => i.id === first)!.current.loan,
  ).toBeNull();

  // Present the recipient key in the operator's browser without signing in.
  const { credentials } = await device.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: device.authenticatorId },
  );
  saveCredential("tenant-operations-A-keys", credentials);
  await device.connection.send("WebAuthn.clearCredentials", {
    authenticatorId: device.authenticatorId,
  });
  const personal = await recipientKey.connection.send(
    "WebAuthn.getCredentials",
    { authenticatorId: recipientKey.authenticatorId },
  );
  await device.connection.send("WebAuthn.addCredential", {
    authenticatorId: device.authenticatorId,
    credential: personal.credentials[0]!,
  });
  await page.goto("/work/" + work.split("/").at(-1));
  await page.getByRole("tab", { name: "Keys and equipment" }).click();
  await page.getByLabel("Site", { exact: true }).selectOption(site);
  await page.getByLabel("Item, set or storage location").selectOption(first);
  await page.getByRole("button", { name: "Issue", exact: true }).click();
  await page.getByLabel("Recipient", { exact: true }).selectOption(person.id);
  const display = async () => {
    await page
      .getByLabel("I confirm the actual issue of the listed items.")
      .check();
    await page
      .getByRole("button", { name: "Show statement to recipient" })
      .click();
    await expect(
      page.getByText(/Ich bestätige den Empfang aller/),
    ).toContainText("Z Blue");
  };
  await display();
  await page.getByLabel("Purpose", { exact: true }).fill("Night shift");
  await expect(page.getByText(/Ich bestätige den Empfang aller/)).toHaveCount(
    0,
  );
  await display();
  await expect(page.getByText(/Ich bestätige den Empfang aller/)).toContainText(
    "Night shift",
  );
  await page
    .getByRole("button", { name: "Confirm receipt with passkey and record" })
    .click();
  await expect(
    page.getByText(`Z Blue · ${first.slice(-6)} · Server confirmed`, {
      exact: true,
    }),
  ).toBeVisible();
  await page.goto("about:blank");
  const issued = await stock();
  const singleId = issued.items.find((i) => i.id === first)!.current.loan!;
  await tenantPost(
    page.request,
    path,
    { ...move(issued, first, "return"), ...check },
    200,
  );
  const after = await stock();
  const pair = {
    ...issue(after, first),
    personal: true,
    additional: [{ ...issue(after, second), personal: true }],
  };
  await page.goto("/");
  const partial = await signed(pair, page);
  await submit({ ...partial, movement: { ...pair, additional: null } }, 409);
  const complete = await signed(pair, page);
  expect(complete.declaration).toContain("Z Green");
  expect(complete.declaration).toContain("Persönliche Überlassung");
  const both = await Promise.all([submit(complete), submit(complete)]);
  expect(await both[0].json()).toEqual(await both[1].json());
  await submit({ ...complete, assertion: partial.assertion }, 409);
  expect(sessions()).toBe(count);
  const child = pair.additional[0]!.id;
  await admin({
    action: "hold",
    id: child,
    reason: "Receipt review",
    until: Number(after.now) + 3600000,
  });
  // Historical receipts must not follow the account to another employee.
  const beforeReassignment = await (
    await admin({ action: "export", id: pair.id }, 200)
  ).json();
  const binding = JSON.parse(
    beforeReassignment.parts.find(
      (part: { kind: string }) => part.kind === "signature",
    ).value,
  ).recipientBinding;
  expect(binding).toEqual(expect.any(String));
  expect(JSON.stringify(beforeReassignment)).not.toContain(account);
  const newLink = randomUUID();
  sql(`WITH prior AS (
      UPDATE secpal.employee_membership SET unlinked_at=now()
      WHERE tenant_id='${tenant}' AND membership_id='${membership}' AND unlinked_at IS NULL
      RETURNING tenant_id,membership_id,linked_by
    )
    INSERT INTO secpal.employee_membership (id,tenant_id,employee_id,membership_id,linked_by)
      SELECT '${newLink}',prior.tenant_id,e.id,prior.membership_id,prior.linked_by
      FROM prior JOIN secpal.employee e ON e.tenant_id=prior.tenant_id AND e.reference='W-200';
    UPDATE secpal.identity_credential SET revoked_at=now() WHERE reference='${ref}';
    UPDATE secpal.equipment_part SET expires=now()-interval '1 day' WHERE event_id IN ('${singleId}','${pair.id}') AND kind='signature';
    SET ROLE secpal_guard_retention;
    SELECT secpal.expire_equipment('${tenant}','${site}')`);
  expect(
    sql(
      `SELECT count(*) FROM secpal.equipment_part WHERE kind='signature' AND event_id='${singleId}'`,
    ),
  ).toBe("0");
  expect(
    await (await admin({ action: "proof", id: child }, 200)).json(),
  ).toMatchObject({
    declaration: complete.declaration,
    method: "passkey-uv-v1",
    ink: null,
    operatorId: work.split("/").at(-1),
  });
  const personalLoans = await (
    await admin(
      {
        action: "personal",
        id: sql(
          `SELECT employee_id FROM secpal.equipment_party WHERE id='${person.id}'`,
        ),
      },
      200,
    )
  ).json();
  expect(
    personalLoans.filter((l: { passkey: boolean }) => l.passkey),
  ).toHaveLength(2);
  const exported = await (
    await admin({ action: "export", id: pair.id }, 200)
  ).json();
  expect(
    sql(
      `SELECT count(*) FROM secpal.employee_membership WHERE id='${newLink}' AND unlinked_at IS NULL`,
    ),
  ).toBe("1");
  expect(exported.checkpoint).toEqual(beforeReassignment.checkpoint);
  expect(
    exported.parts.find((part: { kind: string }) => part.kind === "signature")
      .value,
  ).toEqual(
    beforeReassignment.parts.find(
      (part: { kind: string }) => part.kind === "signature",
    ).value,
  );
  saveCredential("passkey-receipt.json", exported);
  await employee.close();
  await manager.context.close();
});
