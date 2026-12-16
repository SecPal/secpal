// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyProofTarget(Guid Id);
internal sealed record DutyProofRow(string Position, string Predecessor, string Leaf, string Checkpoint, string? Nonce, string? Document);
internal sealed record DutyProof(string Format, Guid Tenant, Guid Site, DutyProofRow[] Events, byte[][] Photos, string? Offline);

internal sealed partial class TenantWork
{
    internal async Task<IResult> DutyProofAsync(Guid site, Guid id, GuardAttachmentProtection protection, IDataProtectionProvider keys)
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
        if (disclosed == null || disclosed.Brief.Stock != null && !await DutyStockAccess(site)) return GuardUnavailable();
        var photos = new List<byte[]>();
        foreach (var original in disclosed.Photos ?? [])
        {
            var photo = await ReadDutyPhotoAsync(site, new(id, original.Id), protection);
            if (photo is not IValueHttpResult { Value: GuardAttachmentContent content }) return GuardLocked();
            photos.Add(content.Bytes);
        }
        string? offline = null;
        if (disclosed.Capture != null)
        {
            await EquipmentSql("SELECT set_config('secpal.duty_original',$1,true)", id.ToString());
            var captures = await EquipmentRows("""
                SELECT evidence,payload_digest,endpoint_id FROM secpal.duty_capture
                WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND declaration=$4 AND request_id=$4
                """, row => (Archive: row.GetString(0), Digest: row.GetFieldValue<byte[]>(1), Endpoint: row.GetGuid(2)),
                tenant, site, membershipId, id);
            if (captures is not [var capture]) return GuardLocked();
            try
            {
                var verified = VerifyDutyOriginal(keys, tenant, site, membershipId, id, capture.Endpoint,
                    capture.Archive, capture.Digest, disclosed);
                if (disclosed.Capture.Attestation != null) offline = verified.Disclosure;
            }
            catch (CryptographicException)
            {
                return GuardLocked();
            }
        }
        var format = offline != null ? "secpal-duty-proof-v3" : photos.Count == 0 ? "secpal-duty-proof-v1" : "secpal-duty-proof-v2";
        return Results.Ok(new DutyProof(format, tenant, site, rows, [.. photos], offline));
    }
}
