// SPDX-FileCopyrightText: NOASSERTION
// SPDX-License-Identifier: AGPL-3.0-only

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import {
  expect,
  test,
  type APIRequestContext,
  type Page,
} from "@playwright/test";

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
  expect(result.status).toBe(0);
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
    await page
      .getByRole("button", { name: "Sign in with a security key" })
      .click();
    expect((await checked).status()).toBe(401);
    await expect(page.getByRole("alert")).toContainText(
      "could not sign you in",
    );
    await page.unroute("**/api/identity/login/verify");
  }

  const signedIn = page.waitForResponse("**/api/identity/login/verify");
  await page
    .getByRole("button", { name: "Sign in with a security key" })
    .click();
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
    "INSERT INTO secpal.installation_identity_authority SELECT * FROM secpal.test_saved_authority; DROP TABLE secpal.test_saved_authority",
  );

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(
    page.getByRole("button", { name: "Sign in with a security key" }),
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
  await page
    .getByRole("button", { name: "Sign in with a security key" })
    .click();
  await expect(
    page.getByRole("heading", { name: "Installation administration" }),
  ).toBeVisible();
  sql(
    "UPDATE secpal.identity_session SET expires_at = clock_timestamp() - interval '1 second'",
  );
  expect((await client.get(admin)).status()).toBe(401);
  await page.goto("/");
  await page
    .getByRole("button", { name: "Sign in with a security key" })
    .click();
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
    .getByRole("button", { name: "Sign in with a security key" })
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
    .getByRole("button", { name: "Sign in with a security key" })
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
  await page
    .getByRole("button", { name: "Sign in with a security key" })
    .click();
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
