// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

internal sealed record LabelInput(string Kind, string Value)
{
    internal string? Digest(Guid site)
    {
        if (Value is not { Length: > 0 and <= 256 } || string.IsNullOrWhiteSpace(Value)
            || Value.Any(char.IsControl)) return null;
        var valid = Kind switch
        {
            "qr" => true,
            "barcode" => Value.All(c => c is >= ' ' and <= '~'),
            "ean13" => Value.Length == 13 && Value.All(char.IsAsciiDigit),
            "ean8" => Value.Length == 8 && Value.All(char.IsAsciiDigit),
            "nfc" => Value.Length is 8 or 14 or 16 or 20 && Value.All(char.IsAsciiHexDigitUpper)
                && !(Value.Length == 8 && Value.StartsWith("08", StringComparison.Ordinal)) && Value.Any(c => c != '0'),
            _ => false
        };
        return valid ? Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{site:D}/{Kind}/{Value}"))) : null;
    }
}

internal sealed record EquipmentLabel(Guid Id, Guid Item, string Kind, string Digest, long Starts, long? Ends = null)
{
    internal bool Covers(Guid item, long issued, long first, long last) =>
        Item == item && Starts <= issued && issued <= first && first <= last && (Ends == null || last < Ends);
}

internal sealed partial class TenantWork
{
    private sealed record LabelProof(EquipmentLabel Label, Guid Member, Guid? Replacement, long? Expires);
    private sealed record Assignment(EquipmentLabel Label, Guid RegisteredBy, Guid? RetiredBy, Guid? Replacement);

    private const string LabelQuery = """
        SELECT site_id,id,item_id,kind,digest,starts,ends,registration,retirement,expires
        FROM secpal.equipment_label WHERE tenant_id=$1
        """;

    private static Assignment ReadLabel(NpgsqlDataReader r, IDataProtectionProvider keys, Guid org)
    {
        var site = r.GetGuid(0);
        var label = new EquipmentLabel(r.GetGuid(1), r.GetGuid(2), r.GetString(3), r.GetString(4), r.GetInt64(5),
            r.IsDBNull(6) ? null : r.GetInt64(6));
        LabelProof Open(int column, string purpose) => Decode<LabelProof>(Encoding.UTF8.GetString(
            EquipmentKey(keys, org, site, label.Id, purpose).Unprotect(r.GetFieldValue<byte[]>(column))));
        var registration = Open(7, "registration");
        var retirement = label.Ends == null ? null : Open(8, "retirement");
        if (registration.Label != (label with { Ends = null }) || retirement != null &&
            (retirement.Label != label || retirement.Expires != new DateTimeOffset(r.GetDateTime(9)).ToUnixTimeMilliseconds()))
            throw new CryptographicException("Equipment assignment mismatch");
        return new(label, registration.Member, retirement?.Member, retirement?.Replacement);
    }

    private Task<Assignment[]> Labels(Guid site, IDataProtectionProvider keys, string filter, params object[] args) =>
        EquipmentRows(LabelQuery + " AND site_id=$2 " + filter, r => ReadLabel(r, keys, tenant), [tenant, site, .. args]);

    private async Task<IResult> ChangeLabel(Guid site, EquipmentView view, IDataProtectionProvider keys,
        EquipmentItem item, EquipmentChange input)
    {
        if (!Allows(view.Permissions, ManageEquipment) || input.Label == null && input.Retire == null)
            return GuardUnavailable();
        var stamp = (await EquipmentRows("SELECT statement_timestamp()", r => r.GetDateTime(0))).Single();
        if (!SecPal.Work.OfflineTiming.Reliable(stamp)) return GuardLocked();
        var at = new DateTimeOffset(stamp).ToUnixTimeMilliseconds();
        var previous = view.Labels?.SingleOrDefault(l => l.Item == item.Id && l.Id == input.Retire);
        if (input.Retire.HasValue && (previous == null || previous.Starts >= at || item.Seal?.Label == input.Retire)) return Changed();
        byte[] Seal(LabelProof proof, string purpose) =>
            PartKey(keys, site, proof.Label.Id, purpose).Protect(Encoding.UTF8.GetBytes(Encode(proof)));
        Guid? replacement = null;
        if (input.Label is { } medium)
        {
            var digest = medium.Digest(site);
            if (digest == null) return GuardUnavailable();
            // The existing tenant transaction serializes changes. Never repurpose
            // an identifier still present on an unexpired disconnected endpoint.
            if (await KnownMedium(site, medium.Kind, digest) || (await Labels(site, keys, "AND kind=$3 AND digest=$4 AND (ends IS NULL OR ends >= $5)",
                medium.Kind, digest, at - 86400000)).Length != 0) return Changed();
            var label = new EquipmentLabel(Guid.NewGuid(), item.Id, medium.Kind, digest, at);
            if (await EquipmentSql("""
                INSERT INTO secpal.equipment_label(tenant_id,site_id,item_id,id,kind,digest,starts,registration)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING
                """, tenant, site, item.Id, label.Id, label.Kind, digest, at,
                Seal(new(label, membershipId, null, null), "registration")) != 1) return Changed();
            replacement = label.Id;
        }
        if (previous != null)
        {
            var expires = DateTimeOffset.FromUnixTimeMilliseconds(at).AddDays(view.Policy!.Categories!["movement"]);
            var proof = new LabelProof(previous with { Ends = at }, membershipId, replacement, expires.ToUnixTimeMilliseconds());
            if (await EquipmentSql("""
                UPDATE secpal.equipment_label SET ends=$5,retirement=$6,expires=$7
                WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3 AND id=$4 AND ends IS NULL
                """, tenant, site, item.Id, previous.Id, at, Seal(proof, "retirement"), expires.UtcDateTime) != 1)
                throw new InvalidOperationException("Concurrent equipment retirement");
        }
        return Results.NoContent();
    }
}
