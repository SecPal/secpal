// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    internal async Task<IResult> PrivateCasesAsync(Guid site, PrivateDecision? decision)
    {
        var retention = decision?.Action is "held" or "released";
        var required = TenantPermission.ReadSites | TenantPermission.ArchiveConfidentialGuardEntry;
        if (retention)
        {
            required |= TenantPermission.ManageGuardRetention;
        }
        if (!GuardCriticalHardwareVerified || !await CanChangeSiteAsync(site, required) || !await GuardAdmittedAsync()
            || !grants.Any(grant => grant.SiteId == site && grant.IsActive(now)
                && Allows(grant.Permissions, TenantPermission.ReadSites | TenantPermission.ArchiveConfidentialGuardEntry)))
        {
            return GuardUnavailable();
        }
        await using var context = connection.Command("""
            SELECT set_config('secpal.private_site',$1::uuid::text,true),set_config('secpal.private_retention',$2,true)
            """, site, retention ? "verified" : "");
        await context.ExecuteNonQueryAsync(cancellationToken);
        if (decision is null)
        {
            await using var list = connection.Command("""
                SELECT * FROM secpal.private_cases($1) ORDER BY activity DESC,ref
                """, site);
            return Results.Ok(await TenantStore.ReadAsync(list, row => new PrivateCase(row.GetGuid(0), row.GetDateTime(1),
                row.GetString(2), row.IsDBNull(3) ? null : row.GetGuid(3)), cancellationToken));
        }
        if (!GuardInput.Text(decision.Reason, 1000, required: true))
        {
            return Results.BadRequest();
        }
        if (decision.Action == "archive" && decision.Version is null)
        {
            await using var approve = connection.Command("SELECT secpal.authorize_private_archive($1,$2,$3)",
                site, decision.Reference, decision.Reason);
            return await approve.ExecuteScalarAsync(cancellationToken) is true ? Results.NoContent() : GuardUnavailable();
        }
        if (!retention || decision.Version is not { } expected)
        {
            return Results.BadRequest();
        }

        return await RecordCustodyHoldAsync(site, decision, expected, proposal: false);
    }

    internal async Task<IResult> AmendmentHoldsAsync(Guid site, PrivateDecision? decision)
    {
        if (!GuardCriticalHardwareVerified || !await CanChangeSiteAsync(site, TenantPermission.ReadSites | TenantPermission.ManageGuardRetention)
            || !await GuardAdmittedAsync())
        {
            return GuardUnavailable();
        }
        await using var context = connection.Command("SELECT set_config('secpal.proposal_retention_site',$1::uuid::text,true)", site);
        await context.ExecuteNonQueryAsync(cancellationToken);
        if (decision is null)
        {
            await using var list = connection.Command("SELECT * FROM secpal.guard_proposal_cases($1) ORDER BY activity DESC,ref", site);
            return Results.Ok(await TenantStore.ReadAsync(list, row => new PrivateCase(row.GetGuid(0), row.GetDateTime(1),
                row.GetString(2), row.GetGuid(3)), cancellationToken));
        }
        if (decision.Action is not ("held" or "released") || decision.Version is not { } expected
            || !GuardInput.Text(decision.Reason, 1000, required: true))
        {
            return Results.BadRequest();
        }
        return await RecordCustodyHoldAsync(site, decision, expected, proposal: true);
    }

    private async Task<IResult> RecordCustodyHoldAsync(Guid site, PrivateDecision decision, Guid expected, bool proposal)
    {
        // Only the commitment construction is shared. Neither path opens a review
        // context or returns report content, attachment descriptors or proofs.
        await using var read = connection.Command(proposal
            ? "SELECT * FROM secpal.guard_proposal_hold_context($1,$2,$3)"
            : "SELECT * FROM secpal.private_hold_context($1,$2,$3)", site, decision.Reference, expected);
        await using var row = await read.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken))
        {
            await row.CloseAsync();
            if (proposal)
            {
                await using var visible = connection.Command("SELECT 1 FROM secpal.guard_proposal_cases($1) WHERE ref=$2", site, decision.Reference);
                if (await visible.ExecuteScalarAsync(cancellationToken) is not null)
                {
                    return Changed();
                }
            }
            return GuardUnavailable();
        }
        var original = row.GetFieldValue<JsonElement>(0);
        var leaves = row.GetFieldValue<byte[][]>(1);
        var previous = row.GetFieldValue<byte[]>(2);
        await row.CloseAsync();
        if (original[7].GetBoolean() == (decision.Action == "held"))
        {
            return Changed();
        }

        var entry = original[0].GetGuid();
        var position = leaves.Length + 1;
        object?[] fields = [
            GuardIntegrity.Format, tenant, site, original[1], entry, Guid.NewGuid(), position.ToString(CultureInfo.InvariantCulture),
            decision.Action, actor, membershipId, null, "synthetic-browser-work", original[5], null, GuardInput.Instant(now),
            original[2], original[3], original[4], null, null, decision.Reason, null, original[6], Guid.NewGuid()
        ];
        var document = JsonSerializer.SerializeToElement(fields, GuardInput.Json);
        var salt = RandomNumberGenerator.GetBytes(32);
        var leaf = GuardIntegrity.Leaf(document, salt);
        var root = GuardIntegrity.Root([.. leaves, leaf]);
        var head = GuardIntegrity.Checkpoint(entry, position, root, previous);
        await using var apply = connection.Command(proposal
            ? "SELECT secpal.guard_proposal_hold($1,$2,$3,$4,$5,$6,$7,$8)"
            : "SELECT secpal.private_hold($1,$2,$3,$4,$5,$6,$7,$8)",
            site, decision.Reference, expected, document, salt, leaf, root, head);
        apply.Parameters[3].NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.Jsonb;
        return await apply.ExecuteScalarAsync(cancellationToken) is true ? Results.NoContent() : Changed();
    }
}
