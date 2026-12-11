// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using Fido2NetLib;
using Npgsql;
using SecPal.Identity;
using SecPal.Work;

namespace SecPal.Tenants;

internal sealed partial class TenantHardware
{
    internal async Task<bool> ChangeEndpointApprovalAsync(ManagedSession session, WorkApproval request, bool installation,
        AuthenticatorAssertionRawResponse? assertion, TenantStore tenants, CancellationToken cancellationToken) =>
        await CompleteAuthorityAsync(session, request.Purpose(installation), request, installation, assertion, async connection =>
        {
            if (installation && request.IsInstallationRevocation)
            {
                await using var revoke = connection.Command("SELECT secpal.revoke_work_endpoint($1, $2, $3, $4, $5)",
                    session.Hash, process.Id, settings.Origin, request.EndpointId, Convert.FromHexString(request.Fingerprint));
                return await revoke.ExecuteScalarAsync(cancellationToken) is true ? request : null;
            }

            if (!installation && !await tenants.CanManageWorkEndpointsAsync(connection, session, request.ActorMembershipId,
                    cancellationToken))
            {
                return null;
            }

            await using var command = connection.Command("SELECT secpal.change_work_endpoint_approval($1, $2, $3, $4, $5, $6, $7, $8)",
                session.Hash, process.Id, settings.Origin, request.EndpointId, request.MembershipId,
                Convert.FromHexString(request.Fingerprint), request.Action, installation);
            return await command.ExecuteScalarAsync(cancellationToken) is true ? request : null;
        }, cancellationToken) is not null;
}

internal sealed partial class TenantStore
{
    internal async Task<bool> CanManageWorkEndpointsAsync(NpgsqlConnection connection, ManagedSession session,
        Guid membership, CancellationToken cancellationToken)
    {
        var tenant = await ResolveAsync(connection, session, membership, cancellationToken);
        if (tenant is null || !await SetContextAsync(connection, session, tenant.Value, cancellationToken))
        {
            return false;
        }
        var work = await ReadAuthorityAsync(connection, session, tenant.Value, membership, cancellationToken);
        return work.HardwareVerified && (work.Permissions & (long)TenantPermission.ManageMemberships) != 0;
    }
}
