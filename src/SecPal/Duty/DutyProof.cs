// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyProofTarget(Guid Id);
internal sealed record DutyProofRow(string Position, string Predecessor, string Leaf, string Checkpoint, string? Nonce, string? Document);
internal sealed record DutyProof(string Format, Guid Tenant, Guid Site, DutyProofRow[] Events);

internal sealed partial class TenantWork
{
    internal async Task<IResult> DutyProofAsync(Guid site, Guid id)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | DutyEvidence | ExportDuty))
            return GuardUnavailable();
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        var disclosed = false;
        var rows = await EquipmentRows("""
            SELECT id,position,nonce,document,predecessor,checkpoint FROM secpal.duty_event
            WHERE tenant_id=$1 AND site_id=$2 ORDER BY position
            """, r =>
        {
            var nonce = r.GetFieldValue<byte[]>(2);
            var document = r.GetString(3);
            var target = r.GetGuid(0) == id;
            disclosed |= target;
            return new DutyProofRow(r.GetInt64(1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                Convert.ToHexStringLower(r.GetFieldValue<byte[]>(4)), Convert.ToHexStringLower(EquipmentDigest(nonce, document)),
                Convert.ToHexStringLower(r.GetFieldValue<byte[]>(5)), target ? Convert.ToHexStringLower(nonce) : null,
                target ? document : null);
        }, tenant, site);
        return disclosed ? Results.Ok(new DutyProof("secpal-duty-proof-v1", tenant, site, rows)) : GuardUnavailable();
    }
}
