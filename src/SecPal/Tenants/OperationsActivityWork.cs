// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    internal async Task<IResult> ActivitiesAsync(string search, bool includeInactive, int offset)
    {
        await using var query = connection.Command("""
            SELECT id, reference, name, description, deactivated_at IS NULL FROM secpal.operational_activity
            WHERE tenant_id = $1 AND ($3 OR deactivated_at IS NULL)
                AND strpos(lower(reference || ' ' || name), lower($2)) > 0
            ORDER BY name, id LIMIT 51 OFFSET $4
            """, tenant, search, includeInactive, offset);
        var rows = await TenantStore.ReadAsync(query, row => new ActivityRecord(row.GetGuid(0),
            new ActivityInput(row.GetString(1), row.GetString(2), Text(row, 3)), row.GetBoolean(4)), cancellationToken);
        return Results.Ok(new ActivityDirectory(rows.Take(50).ToArray(), rows.Length > 50));
    }

    internal async Task<IResult> SaveActivityAsync(Guid? id, ActivityInput activity)
    {
        if (id is null)
        {
            await using var insert = connection.Command("""
                INSERT INTO secpal.operational_activity (tenant_id, reference, name, description)
                VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING
                """, tenant, activity.Reference, activity.Name, PersonnelInput.Db(activity.Description));
            return await insert.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
        }

        await using var update = connection.Command("""
            UPDATE secpal.operational_activity SET name=$3, description=$4
            WHERE tenant_id=$1 AND reference=$2 AND id=$5 AND deactivated_at IS NULL
            """, tenant, activity.Reference, activity.Name, PersonnelInput.Db(activity.Description), id.Value);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : TargetUnavailable();
    }

    internal async Task<IResult> DeactivateActivityAsync(Guid id)
    {
        await using var update = connection.Command("""
            UPDATE secpal.operational_activity SET deactivated_at=$3 WHERE tenant_id=$1 AND id=$2 AND deactivated_at IS NULL
            """, tenant, id, now);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            return TargetUnavailable();
        }

        await using var end = connection.Command("""
            UPDATE secpal.site_activity SET disabled_at=$3 WHERE tenant_id=$1 AND activity_id=$2 AND disabled_at IS NULL
            """, tenant, id, now);
        await end.ExecuteNonQueryAsync(cancellationToken);
        return Results.NoContent();
    }

    private async Task<SiteActivity[]> SiteActivitiesAsync(Guid site)
    {
        await using var query = connection.Command("""
            SELECT link.id, a.id, a.reference, a.name, link.enabled_at, link.disabled_at
            FROM secpal.site_activity link JOIN secpal.operational_activity a ON (a.tenant_id, a.id) = (link.tenant_id, link.activity_id)
            WHERE link.tenant_id=$1 AND link.site_id=$2
            ORDER BY link.disabled_at IS NULL DESC, a.name, link.enabled_at DESC
            """, tenant, site);
        return await TenantStore.ReadAsync(query, row => new SiteActivity(row.GetGuid(0), row.GetGuid(1), row.GetString(2),
            row.GetString(3), row.GetDateTime(4), Timestamp(row, 5)), cancellationToken);
    }

    internal async Task<IResult> SetSiteActivityAsync(Guid site, Guid activity, bool available)
    {
        if (!await CanChangeSiteAsync(site, TenantPermission.ManageSiteActivities)
            || available && !Has(TenantPermission.ReadActivities))
        {
            return TargetUnavailable();
        }

        await using var command = available ? connection.Command("""
            INSERT INTO secpal.site_activity (tenant_id, site_id, activity_id)
            SELECT $1,$2,$3 FROM secpal.operational_activity WHERE tenant_id = $1 AND id = $3 AND deactivated_at IS NULL
            ON CONFLICT DO NOTHING
            """, tenant, site, activity) : connection.Command("""
            UPDATE secpal.site_activity SET disabled_at = $4
            WHERE tenant_id = $1 AND site_id = $2 AND activity_id = $3 AND disabled_at IS NULL
            """, tenant, site, activity, now);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : Changed();
    }
}
