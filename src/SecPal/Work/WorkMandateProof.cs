// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using SecPal.Identity;
using SecPal.Tenants;
using static SecPal.Identity.IdentityEndpoints;

namespace SecPal.Work;

// The system browser transports one assertion, never a WORK credential.
// Like WorkSignIn, stages are server-side, expiring, process-bound and consumed
// by DELETE RETURNING. Only the original Android session can take the result.
internal static class WorkMandateProof
{
    private const string Cookie = "__Host-secpal-work-mandate";
    internal sealed record Handoff(string Ticket, string Action, string Fingerprint);
    internal sealed record BrowserRequest(string Ticket, JsonElement Assertion = default);
    private sealed record Stage(MandateChange Change, byte[] Destination, DateTime Deadline, JsonElement Options);
    internal sealed record Proof(MandateChange Change, JsonElement Assertion, DateTime Deadline);

    private static byte[] Key(string stage, string ticket, object? context = null) =>
        SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { mandate = stage, ticket, context }));

    private static byte[] Destination(string ticket, ManagedSession session, MandateActor actor) =>
        Key("complete", ticket, new { session, actor });

    internal static async Task<Handoff?> BeginAsync(SessionStore store, ManagedSession session, MandateChange change,
        string options, CancellationToken token)
    {
        var ticket = IdentitySecrets.Create();
        var stage = new Stage(change, Destination(ticket, session, change.Actor), DateTime.UtcNow.AddMinutes(2),
            JsonSerializer.Deserialize<JsonElement>(options));
        return await store.StartLoginAsync(Key("open", ticket), JsonSerializer.Serialize(stage), token)
            ? new(ticket, change.Request.Action, change.Request.Mandate.Fingerprint) : null;
    }

    internal static async Task<IResult> OptionsAsync(HttpContext http, BrowserRequest request, SessionStore store,
        CancellationToken token)
    {
        if (IdentitySecrets.Hash(request.Ticket) is null ||
            await store.TakeLoginAsync(Key("open", request.Ticket), token) is not { } pending ||
            JsonSerializer.Deserialize<Stage>(pending.Options) is not { } stage || stage.Deadline <= DateTime.UtcNow)
            return TenantStore.Denied("hardware");

        var browser = IdentitySecrets.Create();
        if (!await store.StartLoginAsync(Key("sign", request.Ticket, browser), pending.Options, token))
            return TenantStore.Denied("hardware");

        http.Response.Cookies.Append(Cookie, browser, new CookieOptions
        {
            Path = "/",
            Secure = true,
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            MaxAge = TimeSpan.FromMinutes(2)
        });
        var action = stage.Change.Request;
        return Results.Ok(new { action.Action, action.Mandate.Fingerprint, stage.Options });
    }

    internal static async Task<IResult> ReturnAsync(HttpContext http, BrowserRequest request, SessionStore store,
        CancellationToken token)
    {
        if (IdentitySecrets.Hash(request.Ticket) is null || http.Request.Cookies[Cookie] is not { } browser ||
            await store.TakeLoginAsync(Key("sign", request.Ticket, browser), token) is not { } pending ||
            JsonSerializer.Deserialize<Stage>(pending.Options) is not { } stage || stage.Deadline <= DateTime.UtcNow ||
            ReadCredential<AuthenticatorAssertionRawResponse>(request.Assertion) is not
            { RawId.Length: > 0 and <= 1023, Response: not null })
            return TenantStore.Denied("hardware");

        // A 204 acknowledges handoff only. The WebAuthn check and SQL operation
        // run together under the lifecycle lock after the user returns to WORK.
        var proof = new Proof(stage.Change, request.Assertion, stage.Deadline);
        return await store.StartLoginAsync(stage.Destination, JsonSerializer.Serialize(proof), token)
            ? Results.NoContent() : TenantStore.Denied("hardware");
    }

    internal static async Task<Proof?> TakeAsync(SessionStore store, string ticket, ManagedSession session,
        MandateActor actor, CancellationToken token) =>
        IdentitySecrets.Hash(ticket) is not null &&
        await store.TakeLoginAsync(Destination(ticket, session, actor), token) is { } pending &&
        JsonSerializer.Deserialize<Proof>(pending.Options) is { } proof && proof.Deadline > DateTime.UtcNow &&
        proof.Change.Actor == actor ? proof : null;
}
#endif
