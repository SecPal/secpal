import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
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
    "secpal",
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
  expect((await other.request.get(admin)).status()).toBe(403);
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
  expect((await write(client, "login/options")).status()).toBe(503);
  expect(bootstrap("begin").status).toBe(1);
  sql(insertReserve);
  expect((await client.get(admin)).status()).toBe(200);
});
