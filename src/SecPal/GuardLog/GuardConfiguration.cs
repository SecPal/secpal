// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private static readonly (string En, string De)[] GuardDefaults =
    [
        ("Information", "Information"), ("General observation", "Allgemeine Feststellung"),
        ("Unusual incident", "Besonderes Vorkommnis"), ("Technical fault", "Technische Störung"),
        ("Alarm", "Alarmmeldung"), ("Property damage", "Sachbeschädigung"), ("Theft", "Diebstahl"),
        ("Unauthorized entry", "Unberechtigter Zutritt"), ("Fire incident", "Brandereignis"), ("Lost key", "Schlüsselverlust")
    ];

    private const long GuardSiteRead = (long)TenantPermission.ReadSites;
    private const long GuardRecipientGrant = (long)(TenantPermission.ReadSites | TenantPermission.ReadConfidentialGuardEntry);

    private async Task<long> GuardPermissionsAsync(Guid site) =>
        await SiteAuthorityAsync(site) is { } access && (access.Permissions & GuardSiteRead) != 0 ? access.Permissions : 0;

    private static bool Allows(long mask, TenantPermission permission) => (mask & (long)permission) == (long)permission;
    private static IResult GuardUnavailable() => Results.NotFound();
    private async Task<bool> GuardAdmittedAsync()
    {
        await using var query = connection.Command("SELECT secpal.guard_tenant() = $1", tenant);
        return await query.ExecuteScalarAsync(cancellationToken) is true;
    }

    private static IResult GuardLocked() => Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

    // Personal tenant proof is currently qualified in the browser ceremony.
    // The certificate-bound native session proves the endpoint, not the person.
    private bool GuardCriticalHardwareVerified => WorkEndpoint is null && HardwareVerified;
    private static IResult GuardHardwareRequired() => TenantStore.Denied("hardware");


    internal async Task<IResult> GuardSetupAsync(Guid site)
    {
        var access = await GuardPermissionsAsync(site);
        if ((access & (long)TenantPermission.GuardLog) == 0)
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        await using var query = connection.Command("""
            SELECT id, name, general, archived_at IS NOT NULL FROM secpal.guard_book
            WHERE tenant_id = $1 AND site_id = $2 ORDER BY general DESC, name, id
            """, tenant, site);
        var books = await TenantStore.ReadAsync(query, row => new GuardBook(row.GetGuid(0), row.GetString(1), row.GetBoolean(2),
            row.GetBoolean(3)), cancellationToken);
        var templates = await GuardTemplatesAsync(site);
        return Results.Ok(new GuardSetup(access, Permissions, membershipId, MayReadConfidential(site), GuardCriticalHardwareVerified, books,
            Allows(access, TenantPermission.ManageGuardTemplates) ? templates : templates.Where(template => template.Enabled).ToArray()));
    }

    internal async Task<IResult> SaveGuardBookAsync(Guid site, Guid? book, GuardBookInput input)
    {
        if (!await CanChangeSiteAsync(site, TenantPermission.ReadSites | TenantPermission.ManageGuardBooks))
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        var name = TenantProfile.Label(input.Name, 100);
        if (input.Name is not null && name is null)
        {
            return Results.BadRequest();
        }

        if (book is { } id)
        {
            await using var update = connection.Command("""
                UPDATE secpal.guard_book SET name = CASE WHEN general THEN name ELSE coalesce($4, name) END,
                    archived_at = CASE WHEN $5 THEN coalesce(archived_at, statement_timestamp()) END
                WHERE tenant_id = $1 AND site_id = $2 AND id = $3
                """, tenant, site, id, PersonnelInput.Db(name), input.Archived);
            return await update.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : GuardUnavailable();
        }

        if (input.Archived)
        {
            return Results.BadRequest();
        }

        await using var general = connection.Command("""
            INSERT INTO secpal.guard_book (tenant_id, site_id, name, general) VALUES ($1, $2, 'General', true)
            ON CONFLICT (tenant_id, site_id) WHERE general DO NOTHING
            """, tenant, site);
        await general.ExecuteNonQueryAsync(cancellationToken);
        await SeedGuardTemplatesAsync();
        if (name is not null)
        {
            await using var custom = connection.Command("""
                INSERT INTO secpal.guard_book (tenant_id, site_id, name, general) VALUES ($1, $2, $3, false)
                """, tenant, site, name);
            await custom.ExecuteNonQueryAsync(cancellationToken);
        }

        return Results.NoContent();
    }

    internal async Task<IResult> GuardCatalogAsync()
    {
        if (!Has(TenantPermission.ManageGuardTemplates))
        {
            return GuardUnavailable();
        }

        return await GuardAdmittedAsync() ? Results.Ok(new GuardCatalog(await GuardTemplatesAsync(null))) : GuardLocked();
    }

    private async Task<GuardTemplate[]> GuardTemplatesAsync(Guid? site)
    {
        await using var query = connection.Command("""
            SELECT DISTINCT ON (category_id) category_id, t.site_id, version, enabled, confidential_default, configuration
            FROM secpal.guard_template t JOIN secpal.guard_category c ON (c.tenant_id, c.id) = (t.tenant_id, t.category_id)
            WHERE t.tenant_id = $1 AND (t.site_id IS NULL OR t.site_id = $2::uuid) AND (c.site_id IS NULL OR c.site_id = $2::uuid)
                AND NOT EXISTS (SELECT 1 FROM secpal.guard_template next
                    WHERE (next.tenant_id, next.category_id, next.preceding) = (t.tenant_id, t.category_id, t.version))
            ORDER BY category_id, t.site_id NULLS LAST
            """, tenant, PersonnelInput.Db(site));
        return await TenantStore.ReadAsync(query, ReadGuardTemplate, cancellationToken);
    }

    private static GuardTemplate ReadGuardTemplate(NpgsqlDataReader row) => new(row.GetGuid(0), row.IsDBNull(1) ? null : row.GetGuid(1),
        row.GetGuid(2), row.GetBoolean(3), row.GetBoolean(4), row.GetFieldValue<JsonElement>(5).Deserialize<GuardForm>(GuardInput.Json)!);

    internal async Task<IResult> SaveGuardTemplateAsync(Guid? site, GuardTemplateInput input)
    {
        if (!(site is { } id ? await CanChangeSiteAsync(id, TenantPermission.ReadSites | TenantPermission.ManageGuardTemplates)
                : Has(TenantPermission.ManageGuardTemplates)))
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        if (input.Form?.IsValid() != true)
        {
            return Results.BadRequest();
        }

        var category = input.CategoryId ?? Guid.NewGuid();
        Guid? previous = null;
        if (input.CategoryId.HasValue)
        {
            var current = (await GuardTemplatesAsync(site)).SingleOrDefault(template => template.CategoryId == category);
            if (current is null)
            {
                return GuardUnavailable();
            }

            if (current.Version != input.PreviousVersion)
            {
                return Changed();
            }

            previous = current.SiteId == site ? current.Version : null;
        }
        else
        {
            if (input.PreviousVersion.HasValue)
            {
                return Results.BadRequest();
            }
            await AddGuardCategoryAsync(category, site);
        }

        var version = Guid.NewGuid();
        await AddGuardTemplateAsync(category, site, version, previous, input.Form, input.Enabled, input.ConfidentialDefault);
        return Results.Created("", new TenantReference(category));
    }

    private async Task SeedGuardTemplatesAsync()
    {
        for (var index = 0; index < GuardDefaults.Length; index++)
        {
            var category = new Guid(0x5ec00000 + index, 0x20, 0x40, new byte[8]);
            if (await AddGuardCategoryAsync(category, null))
            {
                var (en, de) = GuardDefaults[index];
                var fields = index == 3
                    ? new GuardField[]
                    {
                        new("affected", new("Affected equipment or area", "Betroffene Anlage oder Bereich"), "short", true, []),
                        new("persists", new("Is the fault ongoing?", "Besteht die Störung fort?"), "ternary", false, [])
                    }
                    : [];
                await AddGuardTemplateAsync(category, null, Guid.NewGuid(), null, new(new(en, de, en), fields), true, false);
            }
        }
    }

    private async Task<bool> AddGuardCategoryAsync(Guid category, Guid? site)
    {
        await using var command = connection.Command("""
            INSERT INTO secpal.guard_category (tenant_id, id, site_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
            """, tenant, category, PersonnelInput.Db(site));
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private async Task AddGuardTemplateAsync(Guid category, Guid? site, Guid version, Guid? previous, GuardForm form, bool enabled,
        bool confidentialDefault)
    {
        await using var command = connection.Command("""
            INSERT INTO secpal.guard_template (tenant_id, category_id, site_id, version, preceding, configuration, enabled, confidential_default)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """, tenant, category, PersonnelInput.Db(site), version, PersonnelInput.Db(previous),
            JsonSerializer.Serialize(form, GuardInput.Json), enabled, confidentialDefault);
        command.Parameters[5].NpgsqlDbType = NpgsqlDbType.Jsonb;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<GuardRoute[]> GuardRouteCandidatesAsync(Guid site)
    {
        // Routing intentionally recognizes named recipients holding live explicit
        // site grants. Organization and establishment grants never qualify a route.
        await using var command = connection.Command("""
            SELECT m.id, u.display_name
            FROM secpal.tenant_membership m
            JOIN secpal.tenant t ON t.id = m.tenant_id AND t.authority_epoch = m.tenant_epoch
            JOIN secpal.live_user_identity u ON u.account_id = m.account_id
            WHERE m.tenant_id = $1 AND m.state = 'active' AND u.state = 'active'
                AND EXISTS (SELECT 1 FROM secpal.tenant_assignment a JOIN secpal.tenant_role r
                    ON (r.tenant_id, r.id) = (a.tenant_id, a.role_id)
                    WHERE a.tenant_id = m.tenant_id AND a.scope_tenant_id = m.tenant_id AND a.membership_id = m.id
                    AND a.tenant_epoch = m.tenant_epoch AND a.identity_epoch = u.authority_epoch AND a.site_id = $2
                    AND a.revoked_at IS NULL AND a.valid_from <= $3 AND (a.valid_until IS NULL OR a.valid_until > $3)
                    AND secpal.employment_assignment_active(a, $4) AND (r.permissions & $5) = $5)
            ORDER BY u.display_name, m.id
            """, tenant, site, now, today, GuardRecipientGrant);
        return await TenantStore.ReadAsync(command, row => new GuardRoute(row.GetGuid(0), row.GetString(1)), cancellationToken);
    }

    private bool MayReadConfidential(Guid site) => grants.Any(grant => grant.SiteId == site && grant.IsActive(now)
        && (grant.Permissions & GuardRecipientGrant) == GuardRecipientGrant);

    private async Task<GuardRouteChoice[]> GuardChoicesAsync(Guid site, GuardRoute[] candidates)
    {
        await using var command = connection.Command("""
            SELECT primary_membership, alternate_membership FROM secpal.guard_route WHERE tenant_id = $1 AND site_id = $2
            """, tenant, site);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken))
        {
            return [];
        }

        return new[] { (Route: "primary", Member: row.GetGuid(0)), (Route: "alternate", Member: row.GetGuid(1)) }
            .Where(item => item.Member != membershipId)
            .Join(candidates, item => item.Member, candidate => candidate.MembershipId,
                (item, candidate) => new GuardRouteChoice(item.Route, item.Member, candidate.Name))
            .ToArray();
    }

    internal async Task<IResult> GuardRoutesAsync(Guid site)
    {
        var permissions = await GuardPermissionsAsync(site);
        var manage = Allows(permissions, TenantPermission.ManageGuardRoutes);
        if (!manage && !Allows(permissions, TenantPermission.CreateConfidentialGuardEntry))
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        var candidates = await GuardRouteCandidatesAsync(site);
        return Results.Ok(new GuardRouteDirectory(await GuardChoicesAsync(site, candidates), manage ? candidates : []));
    }

    internal async Task<IResult> SaveGuardRoutesAsync(Guid site, GuardRouteInput input)
    {
        if (!await CanChangeSiteAsync(site, TenantPermission.ReadSites | TenantPermission.ManageGuardRoutes))
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        if (!GuardCriticalHardwareVerified)
        {
            return GuardHardwareRequired();
        }

        var candidates = await GuardRouteCandidatesAsync(site);
        if (input.Primary == input.Alternate || !candidates.Any(candidate => candidate.MembershipId == input.Primary)
            || !candidates.Any(candidate => candidate.MembershipId == input.Alternate))
        {
            return Results.BadRequest();
        }

        await using var command = connection.Command("""
            INSERT INTO secpal.guard_route (tenant_id, site_id, primary_membership, alternate_membership) VALUES ($1, $2, $3, $4)
            ON CONFLICT (tenant_id, site_id) DO UPDATE SET primary_membership = excluded.primary_membership,
                alternate_membership = excluded.alternate_membership
            """, tenant, site, input.Primary, input.Alternate);
        await command.ExecuteNonQueryAsync(cancellationToken);
        return Results.NoContent();
    }

    internal async Task<IResult> GuardRetentionRulesAsync(Guid? site, GuardRetentionRule? input)
    {
        if (!(site is { } id ? await CanChangeSiteAsync(id, TenantPermission.ReadSites | TenantPermission.ManageGuardRetention)
                : Has(TenantPermission.ManageGuardRetention)))
        {
            return GuardUnavailable();
        }

        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        if (input is null)
        {
            await using var query = connection.Command("""
                SELECT site_id, category_id, days FROM secpal.guard_retention_policy
                WHERE tenant_id = $1 AND (site_id IS NULL OR site_id = $2::uuid)
                ORDER BY site_id NULLS FIRST, category_id NULLS FIRST
                """, tenant, PersonnelInput.Db(site));
            return Results.Ok(new GuardRetentionRules(await TenantStore.ReadAsync(query, row => new GuardRetentionRuleView(
                row.IsDBNull(0) ? null : row.GetGuid(0), row.IsDBNull(1) ? null : row.GetGuid(1), row.GetInt32(2)), cancellationToken)));
        }

        if (!GuardCriticalHardwareVerified)
        {
            return GuardHardwareRequired();
        }

        if (input.Days is < 1 or > 36525)
        {
            return Results.BadRequest();
        }

        await using var command = connection.Command("""
            INSERT INTO secpal.guard_retention_policy (tenant_id, site_id, category_id, days)
            SELECT $1, $2, $3, $4 WHERE $3::uuid IS NULL OR EXISTS (SELECT 1 FROM secpal.guard_category
                WHERE tenant_id = $1 AND id = $3 AND (site_id IS NULL OR site_id = $2::uuid))
            ON CONFLICT (tenant_id, site_id, category_id) DO UPDATE SET days = excluded.days
            """, tenant, PersonnelInput.Db(site), PersonnelInput.Db(input.CategoryId), input.Days);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1 ? Results.NoContent() : GuardUnavailable();
    }
}
