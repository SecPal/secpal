// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using SecPal.Identity;

namespace SecPal.Tenants;

internal static partial class Equipment
{
    internal static bool ShortCount(EquipmentItem item, Movement m) =>
        m.Quantity is int count && count != (item.Members is { Length: > 0 } keys ? keys.Length : 1);

    internal static bool Checks(EquipmentView view, EquipmentItem item, Movement m)
    {
        if (m.Kind is not ("issue" or "found" or "verify" or "return" or "inspect" or "transfer" or "receive"))
            return m.Quantity == null && m.Identity == null && m.CheckedCondition == null
                && (m.Kind == "seal" || m.Seal == null);
        var required = view.Policy?.Checks ?? [];
        if (m.Quantity is < 0 or > 1000000 || m.Quantity == null && required.Contains("quantity")
            || ShortCount(item, m) && (m.Kind == "issue" || m.Reason == null)
            || m.Identity == false || required.Contains("identity") && m.Identity != true
            || m.CheckedCondition is not (null or "good" or "damaged" or "defective")
            || required.Contains("condition") && m.CheckedCondition == null
            || m.CheckedCondition != null && m.Condition != null && m.CheckedCondition != m.Condition
            || m.Kind == "issue" && (item.SealUncertain || m.CheckedCondition == "defective" || item.Seal is { Case: not null }
                || item.Seal is { Status: not ("unchecked" or "intact") } || m.Seal?.Status is "broken" or "missing" or "mismatch"))
            return false;
        if (m.Seal == null) return item.Seal == null || !(required.Contains("integrity") || required.Contains("number"));
        return m.Seal.Action == "check"
            && (!required.Contains("integrity") || m.Seal.Status != "unchecked")
            && (!required.Contains("number") || m.Seal.Status == "missing" || m.Seal.Observed != null);
    }

    internal static bool StandaloneSeal(EquipmentView view, EquipmentItem item, Movement m, long last) =>
        item.Details.Kind != "material" && m.Source == null && !m.Personal && m.Additional == null && m.Seal != null && m.Id != Guid.Empty && m.Confirmed && m.Policy == view.Revision && m.Revision == item.Revision
        && (view.Permissions & (long)Required(m)) == (long)Required(m)
        && Optional(m.Reason, 250) && m.Late == m.Occurred.HasValue
        && (!m.Late || m.Seal.Action == "check" && m.Occurred is > 0 && m.Occurred <= last && m.Reason != null)
        && m.Place == null && m.Condition == null && m.Usable == null && m.Person == null && m.Visitor == null
        && m.Company == null && !m.Affiliation && m.Purpose == null && m.Due == null && !m.Emergency
        && m.Declaration == null && m.Ink == null && m.Target == null && m.Missing == null
        && m.Members == null && m.Inspection == null && m.Absent == null && Checks(view, item, m);

    internal static SealState? ObserveSeal(Guid site, SealState? old, Movement m, long through)
    {
        var input = m.Seal!;
        if (input.Assignment != old?.Id || input.Expected != old?.Number || input.Previous == m.Id) return null;
        if (input.Action is "apply" or "reseal")
        {
            // Native reader mode can compare a static UID twice and supply
            // only its site-scoped digest. It grants no additional authority.
            if (input.NfcDigest is { } uid && (input.Medium != null || uid.Length != 64
                || !uid.All(char.IsAsciiHexDigitLower))) return null;
            var digest = input.NfcDigest ?? input.Medium?.Digest(site);
            if ((input.Action == "apply") != (old == null) || input.Previous != old?.Last
                || !Valid(input.Number) || input.Number == old?.Number || input.Status != null || input.Observed != null
                || digest == null && (input.Medium != null || input.Identify)) return null;
            return new(m.Id, input.Number!, "unchecked", m.Id, through, through,
                Label: input.Identify ? m.Id : null, Kind: input.NfcDigest != null ? "nfc" : input.Medium?.Kind, Digest: digest);
        }
        if (old == null || input.Number != null || input.Identify || input.Medium != null || input.NfcDigest != null
            || input.Action != "check" && (input.Observed != null || input.Status != null || m.Reason == null))
            return null;
        var next = old with { Last = m.Id, Latest = through };
        switch (input.Action)
        {
            case "resolve" when old.Case != null:
                return next with { Case = null };
            case "open" when old.Status is "unchecked" or "intact":
                return next with { Status = "opened", Label = null };
            case "unauthorized":
                return next with { Status = "unauthorized", Case = old.Case ?? m.Id, Label = null };
            case "check":
                var status = input.Status;
                if (status is not ("intact" or "broken" or "missing" or "mismatch" or "unchecked")
                    || !Optional(input.Observed) || status == "missing" && input.Observed != null
                    || (status == "mismatch") != (input.Observed != null && input.Observed != old.Number)) return null;
                if (status == "unchecked") return next;
                if (status == "intact")
                    return old.Status is "unchecked" or "intact" ? next with { Status = status } : null;
                return m.Reason == null ? null : next with { Status = status, Case = old.Case ?? m.Id, Label = null };
            default: return null;
        }
    }
}

internal sealed partial class TenantWork
{
    private sealed record SealProof(Guid Item, SealState State, Guid? Endpoint, long? Ends = null, long? Expires = null);
    private const string SealQuery = """
        SELECT site_id,item_id,id,starts,ends,expires,kind,digest,proof FROM secpal.equipment_seal WHERE tenant_id=$1
        """;

    private static SealProof ReadSeal(NpgsqlDataReader r, IDataProtectionProvider keys, Guid org)
    {
        var id = r.GetGuid(2);
        var proof = Decode<SealProof>(Encoding.UTF8.GetString(EquipmentKey(keys, org, r.GetGuid(0), id, "seal")
            .Unprotect(r.GetFieldValue<byte[]>(8))));
        var s = proof.State;
        if (proof.Item != r.GetGuid(1) || s.Id != id || s.Starts != r.GetInt64(3)
            || proof.Ends != (r.IsDBNull(4) ? (long?)null : r.GetInt64(4))
            || proof.Expires != (r.IsDBNull(5) ? (long?)null : new DateTimeOffset(r.GetDateTime(5)).ToUnixTimeMilliseconds())
            || s.Kind != (r.IsDBNull(6) ? null : r.GetString(6)) || s.Digest != (r.IsDBNull(7) ? null : r.GetString(7)))
            throw new CryptographicException("Unconfirmed seal assignment");
        return proof;
    }

    private Task<SealProof[]> SealRows(Guid site, IDataProtectionProvider keys, string filter, params object[] args) =>
        EquipmentRows(SealQuery + " AND site_id=$2 " + filter, r => ReadSeal(r, keys, tenant), [tenant, site, .. args]);

    private async Task<bool> KnownMedium(Guid site, string kind, string digest) =>
        (await EquipmentRows("""
            SELECT true FROM secpal.equipment_seal WHERE tenant_id=$1 AND site_id=$2 AND kind=$3 AND digest=$4
            UNION ALL SELECT true FROM secpal.equipment_spent WHERE tenant_id=$1 AND site_id=$2
                AND token=sha256(convert_to('seal/' || $4,'UTF8'))
            """, r => r.GetBoolean(0), tenant, site, kind, digest)).Any();

    private sealed record SealPlan(Guid? Reference = null, SealState? Next = null, bool Historical = false,
        string? Error = null, Guid? PriorCase = null);

    private async Task<SealPlan> PlanSeal(Guid site, IDataProtectionProvider keys, EquipmentView view,
        EquipmentItem item, Movement m, long first, long last, long? issued)
    {
        var offline = issued.HasValue;
        var invalid = new SealPlan(Error: "policy-or-evidence");
        var conflict = new SealPlan(Error: "seal-conflict");
        if (m.Kind == "seal" && !Equipment.StandaloneSeal(view, item, m, last)
            || !Equipment.Checks(view, item, m)) return invalid;
        if (m.Seal is not { } input) return new();

        var from = m.Occurred ?? first;
        var through = m.Occurred ?? last;
        var existing = item.Seal;
        var old = existing;
        var historical = false;
        if (input.Assignment != existing?.Id)
        {
            if (input.Action != "check" || input.Assignment is not Guid prior || !(offline || m.Late)) return conflict;
            var assignment = (await SealRows(site, keys, "AND item_id=$3 AND id=$4", item.Id, prior)).SingleOrDefault();
            if (assignment?.Ends is not long end || through >= end || from < assignment.State.Starts) return conflict;
            old = assignment.State;
            historical = true;
        }
        if (old != null && old.Starts > issued && (WorkEndpoint == null
            || (await SealRows(site, keys, "AND item_id=$3 AND id=$4", item.Id, old.Id)).Single().Endpoint != WorkEndpoint))
            return conflict;
        if (old != null && from < old.Starts) return conflict;
        if (input.Previous != old?.Last || old != null && through < old.Latest)
        {
            // A delayed check may refer to a superseded observation. Only a
            // retained, accepted predecessor on this exact seal establishes it.
            if (old == null || input.Action != "check" || !(offline || m.Late)
                || input.Previous is not Guid previous || from <= old.Latest && through >= old.Latest)
                return conflict;
            if (previous != old.Id && !(m.Late && previous == old.Last) && !(await EquipmentRows("""
                SELECT true FROM secpal.equipment_event WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3
                    AND seal_id=$4 AND id=$5 AND state='accepted' AND (document->>'last')::bigint <= $6
                """, r => r.GetBoolean(0), tenant, site, item.Id, old.Id, previous, from)).Any()) return conflict;
            if (through < old.Latest)
            {
                // An earlier report of damage cannot be erased by a later
                // unchecked or intact reading of the same disposable seal.
                if (!historical && (input.Status is "broken" or "missing" or "mismatch")
                    && old.Status is "unchecked" or "intact") return conflict;
                historical = true;
                old = old with { Status = "unchecked" };
            }
            else if (old.Status is not ("unchecked" or "intact") && input.Status == "intact") return conflict;
        }
        if (item.SealUncertain && !historical) return conflict;
        var next = Equipment.ObserveSeal(site, old, m, through);
        if (next == null) return invalid;
        if (historical) return new(old!.Id, Historical: true, PriorCase: old.Case);
        if (next.Id == m.Id && next.Digest != null && (await KnownMedium(site, next.Kind!, next.Digest)
            || (await Labels(site, keys, "AND kind=$3 AND digest=$4 AND (ends IS NULL OR ends >= $5)",
                next.Kind!, next.Digest, first - 86400000)).Length != 0)) return conflict;
        if (old?.Label is Guid label && next.Label != label && through <= old.Starts) return conflict;
        return new(old?.Id ?? next.Id, next, PriorCase: old?.Case);
    }

    private async Task SaveSeal(Guid site, IDataProtectionProvider keys, EquipmentItem item, SealState next,
        long first, int days)
    {
        byte[] Protect(SealProof proof) => PartKey(keys, site, proof.State.Id, "seal").Protect(Encoding.UTF8.GetBytes(Encode(proof)));
        var old = item.Seal;
        var replace = old?.Id != next.Id;
        var at = next.Latest;
        var expires = DateTimeOffset.FromUnixTimeMilliseconds(Math.Max(at, new DateTimeOffset(now).ToUnixTimeMilliseconds())).AddDays(days);
        if (old != null)
        {
            var previous = (await SealRows(site, keys, "AND item_id=$3 AND id=$4 AND ends IS NULL", item.Id, old.Id)).Single();
            var update = replace ? previous with { Ends = Math.Max(first, old.Starts), Expires = expires.ToUnixTimeMilliseconds() }
                : previous with { State = next };
            if (previous.State != old || await EquipmentSql("""
                UPDATE secpal.equipment_seal SET proof=$5,ends=$6,expires=$7
                WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3 AND id=$4 AND ends IS NULL
                """, tenant, site, item.Id, old.Id, Protect(update), PersonnelInput.Db(update.Ends),
                PersonnelInput.Db(replace ? expires.UtcDateTime : (DateTime?)null)) != 1)
                throw new CryptographicException("Concurrent seal change");
        }
        if (replace)
            await EquipmentSql("""
                INSERT INTO secpal.equipment_seal(tenant_id,site_id,item_id,id,starts,kind,digest,proof)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                """, tenant, site, item.Id, next.Id, next.Starts, PersonnelInput.Db(next.Kind), PersonnelInput.Db(next.Digest),
                Protect(new(item.Id, next, WorkEndpoint)));
        if (old?.Label == next.Label) return;
        byte[] LabelKey(LabelProof proof, string purpose) =>
            PartKey(keys, site, proof.Label.Id, purpose).Protect(Encoding.UTF8.GetBytes(Encode(proof)));
        if (old?.Label is Guid removed)
        {
            var prior = (await Labels(site, keys, "AND item_id=$3 AND id=$4 AND ends IS NULL", item.Id, removed)).Single().Label;
            var closed = prior with { Ends = Math.Max(first, prior.Starts + 1) };
            if (await EquipmentSql("""
                UPDATE secpal.equipment_label SET ends=$5,retirement=$6,expires=$7
                WHERE tenant_id=$1 AND site_id=$2 AND item_id=$3 AND id=$4 AND ends IS NULL
                """, tenant, site, item.Id, removed, closed.Ends!.Value,
                LabelKey(new(closed, membershipId, next.Label, expires.ToUnixTimeMilliseconds()), "retirement"), expires.UtcDateTime) != 1)
                throw new CryptographicException("Concurrent seal label change");
        }
        if (next.Label is Guid added)
        {
            var label = new EquipmentLabel(added, item.Id, next.Kind!, next.Digest!, at);
            await EquipmentSql("""
                INSERT INTO secpal.equipment_label(tenant_id,site_id,item_id,id,kind,digest,starts,registration)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                """, tenant, site, item.Id, added, label.Kind, label.Digest, at,
                LabelKey(new(label, membershipId, null, null), "registration"));
        }
    }
}
