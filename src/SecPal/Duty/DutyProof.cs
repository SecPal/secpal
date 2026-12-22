// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyProofTarget(Guid Id);
internal sealed record DutyProof(string Format, Guid Tenant, Guid Site, string Nonce, string Document, byte[][] Photos, string? Offline,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PhotosErased = null);

internal sealed partial class TenantWork
{
    internal async Task<IResult> DutyProofAsync(Guid site, Guid id, GuardAttachmentProtection protection, IDataProtectionProvider keys)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | DutyEvidence | ExportDuty))
            return GuardUnavailable();
        if (!GuardCriticalHardwareVerified) return GuardHardwareRequired();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true)", site.ToString());
        // A personal export opens exactly one salted commitment. No site
        // position, predecessor, aggregate or neighboring hashes leave custody.
        var rows = await EquipmentRows("""
            SELECT nonce, document FROM secpal.duty_event
            WHERE tenant_id=$1 AND site_id=$2 AND membership_id=$3 AND id=$4
            """, r => (Nonce: Convert.ToHexStringLower(r.GetFieldValue<byte[]>(0)), Document: r.GetString(1)),
            tenant, site, membershipId, id);
        if (rows is not [var row]) return GuardUnavailable();
        var disclosed = Decode<DutyDocument>(row.Document);
        if ((disclosed.Tenant, disclosed.Site, disclosed.Membership, disclosed.Id) != (tenant, site, membershipId, id)
            || disclosed.Brief.Stock != null && !await DutyStockAccess(site)) return GuardUnavailable();
        var photos = new List<byte[]>();
        var erased = (await EquipmentRows("""
            SELECT erased FROM secpal.duty_photo_closure WHERE tenant_id=$1 AND site_id=$2 AND declaration=$3
            """, r => GuardInput.Instant(r.GetDateTime(0)), tenant, site, id)).SingleOrDefault();
        if (erased != null && disclosed.Photos is not { Length: > 0 }) return GuardLocked();
        foreach (var original in erased == null ? disclosed.Photos ?? [] : Array.Empty<GuardAttachmentOriginal>())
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
        return Results.Ok(new DutyProof(erased == null ? "secpal-duty-proof-v4" : "secpal-duty-proof-v5",
            tenant, site, row.Nonce, row.Document, [.. photos], offline, erased));
    }
}
