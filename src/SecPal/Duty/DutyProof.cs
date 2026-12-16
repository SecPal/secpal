// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyProofTarget(Guid Id);
internal sealed record DutyProofRow(string Position, string Predecessor, string Leaf, string Checkpoint, string? Nonce, string? Document);
internal sealed record DutyProof(string Format, Guid Tenant, Guid Site, DutyProofRow[] Events, byte[][] Photos);

internal sealed partial class TenantWork
{
    internal async Task<IResult> DutyProofAsync(Guid site, Guid id, GuardAttachmentProtection protection)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | DutyEvidence | ExportDuty))
            return GuardUnavailable();
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        DutyDocument? disclosed = null;
        var rows = await EquipmentRows("""
            SELECT id,position,nonce,document,predecessor,checkpoint,membership_id FROM secpal.duty_event
            WHERE tenant_id=$1 AND site_id=$2 ORDER BY position
            """, r =>
        {
            var nonce = r.GetFieldValue<byte[]>(2);
            var document = r.GetString(3);
            var target = r.GetGuid(0) == id && r.GetGuid(6) == membershipId;
            if (target) disclosed = Decode<DutyDocument>(document);
            return new DutyProofRow(r.GetInt64(1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                Convert.ToHexStringLower(r.GetFieldValue<byte[]>(4)), Convert.ToHexStringLower(EquipmentDigest(nonce, document)),
                Convert.ToHexStringLower(r.GetFieldValue<byte[]>(5)), target ? Convert.ToHexStringLower(nonce) : null,
                target ? document : null);
        }, tenant, site);
        if (disclosed == null) return GuardUnavailable();
        var photos = new List<byte[]>();
        foreach (var original in disclosed.Photos ?? [])
        {
            var photo = await ReadDutyPhotoAsync(site, new(id, original.Id), protection);
            if (photo is not IValueHttpResult { Value: GuardAttachmentContent content }) return GuardLocked();
            photos.Add(content.Bytes);
        }
        return Results.Ok(new DutyProof(photos.Count == 0 ? "secpal-duty-proof-v1" : "secpal-duty-proof-v2", tenant, site, rows, [.. photos]));
    }
}
