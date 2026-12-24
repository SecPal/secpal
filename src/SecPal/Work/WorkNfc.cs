// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record WorkNfcScope(Guid Account, Guid Membership, Guid Site, string LegalName);
internal sealed record WorkNfcState(bool Enabled, Guid? Enrollment);
internal sealed record WorkNfcPresentation(byte[] Identifier, string CodeChallenge, string State);
internal sealed record WorkNfcEnrollment(Guid Enrollment, byte[] Identifier);
internal sealed record WorkNfcAuthorization(Guid Code, Guid Account, Guid Membership, Guid Tenant, Guid Endpoint,
    Guid Credential, Guid CredentialAuthority, Guid PolicyAuthority, string AuthorityRevision, string CodeChallenge, string State);

internal sealed class WorkNfc(NpgsqlDataSource dataSource, IdentityProcess process, IdentitySettings settings,
    WorkNfcIdentifier identifiers, IDataProtectionProvider keys, TenantStore tenants)
{
    private ITimeLimitedDataProtector Authorizations => keys.CreateProtector("SecPal.Work.StaticNfc.Authorization.v1").ToTimeLimitedDataProtector();

    internal static void Map(WebApplication app)
    {
        var group = app.MapGroup("/api/work/android/nfc").AllowAnonymous().RequireRateLimiting("identity-login");
        group.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                var http = invocation.HttpContext;
                http.Response.Headers.CacheControl = "no-store";
                var services = http.RequestServices.GetRequiredService<WorkEndpointStore>();
                if (http.Connection.ClientCertificate is not { } certificate
                    || await services.FindAsync(certificate.GetCertHash(HashAlgorithmName.SHA256), http.RequestAborted) is not { } endpoint)
                {
                    return Results.Unauthorized();
                }
                http.Features.Set(endpoint);
                return await next(invocation);
            }
            catch (Exception exception) when (exception is NpgsqlException or CryptographicException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        group.MapGet("/state", (HttpContext http, WorkNfc nfc) =>
            nfc.StateAsync(http.Features.Get<WorkEndpoint>()!.Id, http.RequestAborted)).ExcludeFromDescription();
        group.MapPost("/enrollment", (HttpContext http, WorkNfc nfc, WorkNfcEnrollment input) =>
            nfc.EnrollAsync(http.Features.Get<WorkEndpoint>()!.Id, input, http.RequestAborted))
            .WithMetadata(new RequestSizeLimitAttribute(1024)).ExcludeFromDescription();
        group.MapPost("/present", (HttpContext http, WorkNfc nfc, WorkNfcPresentation input) =>
            nfc.PresentAsync(http.Features.Get<WorkEndpoint>()!.Id, input, http.RequestAborted))
            .WithMetadata(new RequestSizeLimitAttribute(1024)).ExcludeFromDescription();
    }

    private async Task<IResult> StateAsync(Guid endpoint, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var command = connection.Command("""
            SELECT EXISTS (SELECT FROM secpal.work_nfc_active_policy($1, $2)),
                (SELECT id FROM secpal.work_nfc_pending($1, $2))
            """, settings.Origin, endpoint);
        await using var row = await command.ExecuteReaderAsync(token);
        await row.ReadAsync(token);
        return Results.Ok(new WorkNfcState(row.GetBoolean(0), row.IsDBNull(1) ? null : row.GetGuid(1)));
    }

    private async Task<IResult> EnrollAsync(Guid endpoint, WorkNfcEnrollment input, CancellationToken token)
    {
        if (input.Identifier is not { Length: WorkNfcIdentifier.Length } || input.Enrollment == Guid.Empty)
        {
            return Results.BadRequest();
        }

        try
        {
            await using var connection = await dataSource.OpenConnectionAsync(token);
            await using var transaction = await connection.BeginTransactionAsync(token);
            await connection.LockLifecycleAsync(token, shared: true);
            var pending = await PendingAsync(connection, endpoint, input.Enrollment, token);
            if (pending is null)
            {
                return Results.Forbid();
            }
            var tenant = pending.Tenant;
            await TenantStore.LockAsync(connection, "tenant", tenant.ToByteArray(bigEndian: true), token);
            pending = await PendingAsync(connection, endpoint, input.Enrollment, token);
            if (pending is null || pending.Tenant != tenant
                || !await tenants.CanManageOfflineWorkAsync(connection, pending.Issuer, pending.IssuedBy,
                    pending.Site, false, token, expectedTenant: tenant))
            {
                return Results.Forbid();
            }

            // The issuer authorization above establishes this transaction's tenant RLS context.
            var lookupKey = await LookupKeyAsync(connection, pending.Tenant, token);
            var lookup = identifiers.Lookup(pending.Tenant, lookupKey, input.Identifier);
            var credential = Guid.NewGuid();
            await using var command = connection.Command("""
                WITH assigned AS (
                    INSERT INTO secpal.work_nfc_credential (tenant_id, id, membership_id, identity_epoch, tenant_epoch,
                        assignment, lookup, protected_identifier, assigned_by)
                    SELECT p.tenant_id, $1, n.membership_id, n.identity_epoch, p.tenant_epoch, n.assignment, $2, $3, n.issued_by
                    FROM secpal.work_nfc_enrollment n JOIN secpal.work_nfc_policy p ON (p.endpoint_id, p.tenant_id, p.authority)
                        = (n.endpoint_id, n.tenant_id, n.policy_authority)
                    WHERE n.id = $4 AND n.endpoint_id = $5 AND n.expires_at > statement_timestamp() AND p.enabled
                    ON CONFLICT DO NOTHING RETURNING tenant_id, id, assigned_by
                ), recorded AS (
                    INSERT INTO secpal.work_nfc_credential_event (tenant_id, credential_id, actor, action)
                    SELECT tenant_id, id, assigned_by, 'assigned' FROM assigned
                )
                DELETE FROM secpal.work_nfc_enrollment WHERE id = $4 AND endpoint_id = $5 AND EXISTS (SELECT FROM assigned)
                """, credential, lookup, identifiers.Protect(pending.Tenant, credential, input.Identifier), input.Enrollment, endpoint);
            if (await command.ExecuteNonQueryAsync(token) != 1)
            {
                return Results.Conflict();
            }

            await transaction.CommitAsync(token);
            return Results.NoContent();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input.Identifier);
        }
    }

    private async Task<string> LookupKeyAsync(NpgsqlConnection connection, Guid tenant, CancellationToken token)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            await using var ensure = connection.Command("""
                INSERT INTO secpal.work_nfc_identifier_key (tenant_id, wrapped_key) VALUES ($1, $2) ON CONFLICT DO NOTHING
                """, tenant, identifiers.ProtectLookupKey(tenant, key));
            await ensure.ExecuteNonQueryAsync(token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        await using var read = connection.Command("SELECT wrapped_key FROM secpal.work_nfc_identifier_key WHERE tenant_id = $1", tenant);
        return (string)(await read.ExecuteScalarAsync(token))!;
    }

    private sealed record Pending(Guid Tenant, Guid Site, Guid IssuedBy, ManagedSession Issuer);

    private async Task<Pending?> PendingAsync(NpgsqlConnection connection, Guid endpoint, Guid enrollment, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT tenant_id, site_id, issued_by, issued_account, issued_session FROM secpal.work_nfc_pending($1, $2) WHERE id = $3
            """, settings.Origin, endpoint, enrollment);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new Pending(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
            new ManagedSession(row.GetGuid(3), row.GetFieldValue<byte[]>(4))) : null;
    }

    private async Task<IResult> PresentAsync(Guid endpoint, WorkNfcPresentation input, CancellationToken token)
    {
        if (input.Identifier is not { Length: WorkNfcIdentifier.Length } || input.CodeChallenge is not { Length: 43 }
            || !input.CodeChallenge.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_')
            || input.State is not { Length: > 0 and <= 256 })
        {
            return Results.BadRequest();
        }

        try
        {
            await using var connection = await dataSource.OpenConnectionAsync(token);
            Guid tenant;
            string wrapped;
            await using (var command = connection.Command("SELECT * FROM secpal.work_nfc_lookup_key($1, $2)", settings.Origin, endpoint))
            await using (var row = await command.ExecuteReaderAsync(token))
            {
                if (!await row.ReadAsync(token))
                {
                    return Results.Unauthorized();
                }
                tenant = row.GetGuid(0);
                wrapped = row.GetString(1);
            }

            var lookup = identifiers.Lookup(tenant, wrapped, input.Identifier);
            await using var candidates = connection.Command("""
                SELECT n.account_id, n.membership_id, n.credential_id, n.credential_authority, n.policy_authority, n.authority_revision
                FROM secpal.work_nfc_active_policy($1, $2) p
                CROSS JOIN LATERAL secpal.work_nfc_people($1, $2, statement_timestamp(), statement_timestamp() + interval '15 minutes') n
                WHERE p.tenant_id = $3 AND n.lookup = $4 LIMIT 2
                """, settings.Origin, endpoint, tenant, lookup);
            await using var match = await candidates.ExecuteReaderAsync(token);
            if (!await match.ReadAsync(token))
            {
                return Results.Unauthorized();
            }
            var proof = new WorkNfcAuthorization(Guid.NewGuid(), match.GetGuid(0), match.GetGuid(1), tenant, endpoint,
                match.GetGuid(2), match.GetGuid(3), match.GetGuid(4), match.GetString(5), input.CodeChallenge, input.State);
            return await match.ReadAsync(token) ? Results.Unauthorized()
                : Results.Ok(new { proof = Authorizations.Protect(JsonSerializer.Serialize(proof), TimeSpan.FromMinutes(2)) });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input.Identifier);
        }
    }

    internal WorkNfcAuthorization? ReadAuthorization(string? receipt)
    {
        if (receipt is not { Length: > 0 and <= 2048 })
        {
            return null;
        }
        try
        {
            return JsonSerializer.Deserialize<WorkNfcAuthorization>(Authorizations.Unprotect(receipt));
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    internal async Task<ManagedSession?> RedeemAsync(WorkNfcAuthorization proof, CancellationToken token)
    {
        var session = new ManagedSession(proof.Account, RandomNumberGenerator.GetBytes(32));
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        await TenantStore.LockAsync(connection, "tenant", proof.Tenant.ToByteArray(bigEndian: true), token);
        await using var command = connection.Command("""
            SELECT secpal.work_nfc_start_session($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            """, settings.Origin, proof.Endpoint, proof.Tenant, proof.Credential, proof.Membership, proof.Account,
            proof.CredentialAuthority, proof.PolicyAuthority, proof.AuthorityRevision, process.Id, session.Hash,
            SHA256.HashData(proof.Code.ToByteArray(bigEndian: true)));
        if (await command.ExecuteScalarAsync(token) is not true)
        {
            return null;
        }
        await transaction.CommitAsync(token);
        return session;
    }

    internal async Task<WorkNfcScope?> ScopeAsync(ManagedSession session, Guid endpoint, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var command = connection.Command("""
            SELECT account_id, membership_id, site_id, legal_name FROM secpal.work_nfc_scope($1, $2, $3, $4)
            WHERE account_id = $5
            """, settings.Origin, endpoint, session.Hash, process.Id, session.AccountId);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new WorkNfcScope(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetString(3)) : null;
    }

    internal async Task EndAsync(ManagedSession session, Guid endpoint, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var command = connection.Command("SELECT secpal.work_nfc_end_session($1, $2, $3)", endpoint, session.Hash, process.Id);
        await command.ExecuteNonQueryAsync(token);
    }
}
#endif
