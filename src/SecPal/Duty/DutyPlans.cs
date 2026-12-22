// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json.Serialization;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyPoint(Guid Id, string Label, bool Required, bool Collective, bool AllowNa, bool Photo, string? Action,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyJournalRule? Journal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DutyReportRule? Report = null);
internal sealed record DutyPlan(Guid Version, int Ordinal, bool Company, bool Inherit, DateTime Effective, DutyPoint[] Points,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? FunctionKinds = null);
internal sealed record DutyPlans(DutyPlan? Standard, DutyPlan? Direct, bool ManageCompany)
{
    internal DutyPlan? Active => Direct is { Inherit: false } ? Direct : Standard;
}
internal sealed record DutyPlanInput(Guid? Book, bool Company, Guid? Previous, Guid? Standard, bool Inherit, DutyPoint[] Points, string[]? FunctionKinds = null, bool JournalRules = false, bool ReportRules = false);
internal sealed record DutyCheck(Guid Point, string State, bool Collective, string? Observation, string? Photo, Guid? Source,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Journal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Report = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Movement = null)
{
    internal static bool Valid(DutyBrief brief, DutyCheck[]? checks, int files)
    {
        if (brief.Plan?.Points is not { Length: > 0 } points) return checks is null or [];
        if (checks == null || checks.Length != points.Length) return false;
        foreach (var (index, point) in points.Index())
        {
            var check = checks[index];
            var pending = check?.Movement is Guid id && brief.Stock?.PendingBooking(id) == true;
            var report = check is { State: "exception", Source: null } ? point.Report : null;
            if (check == null || (report == null ? check.Report != null : check.Report == null || report.Required && check.Report != true)
                || check.Point != point.Id || check.State is not ("pending" or "ok" or "exception" or "skipped" or "na")
                || check.Collective && (!point.Collective || check.State != "ok"
                    || brief.Sources.Any(s => s.Open && s.KnownFor?.Contains(point.Id) == true))
                || check.Movement is Guid move && (check.State != "exception" || check.Source != null
                    || point.Journal?.Kind != "entry" || !pending && brief.Stock?.Bookings?.Any(b => b.Movement == move && brief.Stock.Units.Any(b.Current)) != true)
                || check.Journal != (check.State == "exception" && check.Source == null && (pending || check.Movement == null) ? point.Journal?.Kind : null)
                || check.State == "na" && !point.AllowNa
                || !GuardInput.Text(check.Observation, 500, check.State is "exception" or "skipped")
                || check.State is "pending" or "ok" && check.Observation != null
                || check.Photo is string photo && (check.State != "exception" || photo is not ("1" or "2" or "3") || photo[0] - '0' > files)
                || check.Source is Guid source && (check.State != "exception" || !brief.Sources.Any(s => s.Entry == source && s.Open)))
                return false;
        }
        // Unchecked points and absent required photos stay explicit. A personal
        // declaration records this fact and cannot mark the inspection complete.
        return true;
    }
}

internal sealed partial class TenantWork
{
    private static DutyBrief WithKnownMatters(DutyBrief brief, (Guid Entry, Guid Point)[] links)
    {
        if (brief.Plan is not { Points.Length: > 0 } plan || links.Length == 0) return brief;
        var points = plan.Points.Select(p => p.Id).ToHashSet();
        var byEntry = links.Where(l => points.Contains(l.Point)).ToLookup(l => l.Entry, l => l.Point);
        return brief with
        {
            Sources = brief.Sources.Select(s => s.Open && byEntry.Contains(s.Entry)
                ? s with { KnownFor = byEntry[s.Entry].Distinct().Order().ToArray() } : s).ToArray()
        };
    }

    private async Task<DutyPlans> DutyPlansAsync(Guid site, Guid? book)
    {
        var plans = await EquipmentRows("""
            SELECT DISTINCT ON (site_id) version,ordinal,site_id IS NULL,inherit,effective,points,function_kinds
            FROM secpal.duty_plan WHERE tenant_id=$1 AND (site_id IS NULL OR
                (site_id=$2 AND book_id IS NOT DISTINCT FROM $3::uuid))
            ORDER BY site_id,ordinal DESC
            """, r => new DutyPlan(r.GetGuid(0), r.GetInt32(1), r.GetBoolean(2), r.GetBoolean(3), r.GetDateTime(4),
            Decode<DutyPoint[]>(r.GetString(5)), r.GetFieldValue<string[]>(6) is { Length: > 0 } kinds ? kinds : null), tenant, site, PersonnelInput.Db(book));
        return new(plans.SingleOrDefault(p => p.Company), plans.SingleOrDefault(p => !p.Company), Has(ManageDuty));
    }

    internal async Task<IResult> SaveDutyPlanAsync(Guid site, DutyPlanInput input)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | ManageDuty)
            || input.Company && !Has(ManageDuty)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        var functions = input.FunctionKinds ?? [];
        if (functions.Length > 4 || functions.Any(k => k is not ("radio" or "equipment" or "key" or "keyset"))
            || functions.Distinct().Count() != functions.Length || input.Inherit && functions.Length != 0
            || input.Points is not { Length: <= 32 } || input.Inherit && (input.Company || input.Points.Length != 0)
            || input.Points.Any(p => p == null || p.Id.Version != 4 || !GuardInput.Text(p.Label, 120, true)
                || p.Report is { } report && (!GuardInput.Text(report.Purpose, 120, true) || report.Purpose.Any(char.IsControl))
                || !GuardInput.Text(p.Action, 500) || p.Label.Any(char.IsControl))
            || input.Points.DistinctBy(p => p.Id).Count() != input.Points.Length
            || input.Points.DistinctBy(p => p.Label.Trim(), StringComparer.OrdinalIgnoreCase).Count() != input.Points.Length)
            return Results.BadRequest();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        if (await DutyBriefAsync(site, input.Book) == null) return GuardUnavailable();
        var plans = await DutyPlansAsync(site, input.Book);
        var previous = input.Company ? plans.Standard : plans.Direct;
        if (input.Previous != previous?.Version || input.Standard != plans.Standard?.Version) return Changed();
        // An older editor cannot silently remove an existing inspection rule.
        if (input.FunctionKinds == null && (previous?.FunctionKinds != null || plans.Standard?.FunctionKinds != null))
            return Changed();
        if (!input.JournalRules && (previous?.Points.Any(p => p.Journal != null) == true
            || plans.Standard?.Points.Any(p => p.Journal != null) == true)) return Changed();
        if (input.Points.Any(p => p.Report != null) || previous?.Points.Any(p => p.Report != null) == true
            || plans.Standard?.Points.Any(p => p.Report != null) == true)
        {
            if (!input.ReportRules) return Changed();
            var actions = input.Company ? CompanyActions : (await SiteAuthorityAsync(site))?.Actions ?? 0;
            if (!actions.HasFlag(DutyAction.RouteReport)) return GuardUnavailable();
        }
        if (input.Points.Any(p => p.Journal != null))
        {
            var templates = await GuardTemplatesAsync(input.Company ? null : site);
            if (!input.JournalRules || input.Points.Any(p => p.Journal is { } rule
                && !templates.Any(t => rule.Matches(t)))) return Results.BadRequest();
        }
        var version = Guid.NewGuid();
        await EquipmentSql("""
            INSERT INTO secpal.duty_plan(tenant_id,site_id,book_id,version,ordinal,membership_id,effective,inherit,points,function_kinds)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)
            """, tenant, input.Company ? DBNull.Value : site, PersonnelInput.Db(input.Company ? null : input.Book),
            version, (previous?.Ordinal ?? 0) + 1, membershipId, now, input.Inherit, Encode(input.Points), functions);
        return Results.Ok(new TenantReference(version));
    }
}
