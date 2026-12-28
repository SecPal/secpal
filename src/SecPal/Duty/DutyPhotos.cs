// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using SecPal.GuardLog;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record DutyPhotoRequest(DutyInput Statement, GuardAttachmentInput[] Attachments);
internal sealed record DutyPhotoTarget(Guid Declaration, Guid Photo);

internal sealed partial class TenantWork
{
    private GuardOriginalUpload[]? DutyPhotos(GuardAttachmentInput[]? uploads)
    {
        if (uploads == null) return [];
        var files = DescribeGuardUploads(uploads);
        return files != null && files.All(file => file.Original.Type == "image/jpeg" &&
            (file.Original.Source == "captured" || GuardAttachmentValidation.MediaType(file.Bytes, true) == "image/jpeg")) ? files : null;
    }

    private async Task SaveDutyPhotos(Guid site, Guid id, bool held, GuardOriginalUpload[] files, GuardAttachmentProtection protection)
    {
        foreach (var file in files)
        {
            var (wrapped, encrypted) = protection.Encrypt(tenant, site, id, id, file.Original, file.Bytes);
            await EquipmentSql("""
                INSERT INTO secpal.duty_photo(tenant_id,site_id,membership_id,id,declaration,held_request,original,wrapped_key,ciphertext)
                VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)
                """, tenant, site, membershipId, file.Original.Id, held ? DBNull.Value : id, held ? id : DBNull.Value,
                Encode(file.Original), wrapped, encrypted);
        }
    }

    internal async Task<IResult> ReadDutyPhotoAsync(Guid site, DutyPhotoTarget input, GuardAttachmentProtection protection)
    {
        if (!await CanChangeSiteAsync(site, ReadSites | ReadGuardLog | ReadDuty | DutyEvidence)) return GuardUnavailable();
        if (!await GuardAdmittedAsync()) return GuardLocked();
        await EquipmentSql("SELECT set_config('secpal.duty_site',$1,true),set_config('secpal.duty_photo',$2,true)",
            site.ToString(), input.Photo.ToString());
        var rows = await EquipmentRows("""
            SELECT d.document,p.original,p.wrapped_key,p.ciphertext FROM secpal.duty_photo p
            JOIN secpal.duty_event d ON (d.tenant_id,d.site_id,d.membership_id,d.id)=(p.tenant_id,p.site_id,p.membership_id,p.declaration)
            WHERE p.tenant_id=$1 AND p.site_id=$2 AND p.membership_id=$3 AND p.declaration=$4 AND p.id=$5
                AND NOT EXISTS (SELECT FROM secpal.duty_photo_closure c WHERE
                    (c.tenant_id,c.site_id,c.declaration)=(p.tenant_id,p.site_id,p.declaration))
            """, r => new
        {
            Document = Decode<DutyDocument>(r.GetString(0)),
            Original = Decode<GuardAttachmentOriginal>(r.GetString(1)),
            Key = r.GetFieldValue<byte[]>(2),
            Ciphertext = r.GetFieldValue<byte[]>(3)
        }, tenant, site, membershipId, input.Declaration, input.Photo);
        if (rows is not [var file] || file.Original.Id != input.Photo || file.Original.Type != "image/jpeg"
            || file.Document.Photos?.Contains(file.Original) != true
            || file.Document.Brief.Stock != null && !await DutyStockAccess(site)) return GuardUnavailable();
        try
        {
            var bytes = protection.Decrypt(tenant, site, input.Declaration, input.Declaration, file.Original, file.Key, file.Ciphertext);
            return Results.Ok(new GuardAttachmentContent(file.Original.Type, bytes));
        }
        catch (CryptographicException)
        {
            return GuardLocked();
        }
    }
}
