// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Fido2NetLib;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Memory;
using SecPal.Identity;
using static SecPal.Tenants.TenantPermission;

namespace SecPal.Tenants;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record ReceiptInput(string Action, Guid Attempt, Movement? Movement = null,
    string? Declaration = null, JsonElement? Assertion = null);

internal sealed record PasskeyReceipt(Guid Attempt, string Declaration, DateTime VerifiedAt,
    byte[] Challenge, byte[] AssertionDigest, ReceiptRecipient Recipient);

internal sealed record ReceiptRecipient(Guid Party, Guid Employee, Guid Link, Guid Membership);

internal sealed partial class TenantWork
{
    // A native client that can keep the selector outside the WebView explicitly
    // opts in. Older clients forward the entire begin response to JavaScript.
    internal static IResult ReceiptOffer(string declaration, string json, Guid account, Guid? endpoint, bool select)
    {
        var options = JsonSerializer.Deserialize<JsonElement>(json);
        if (endpoint.HasValue && select)
            return Results.Ok(new { declaration, options, userHandle = account.ToByteArray() });
        return Results.Ok(new { declaration, options });
    }

    internal string? ReceiptSlot { get; set; }
    private sealed record PendingReceipt(Guid Attempt, byte[] Nonce, string Options, long Started);

    // TenantStore holds the selection lock and the tenant lock across this
    // operation. A failed verification must consume the attempt even when the
    // credential counter and the entire booking roll back. Nothing is restored.
    internal async Task<IResult> ConfirmEquipment(Guid site, IDataProtectionProvider keys,
        Passkeys passkeys, IMemoryCache attempts, ReceiptInput input, bool select)
    {
        if (ReceiptSlot is not { } slot || input.Attempt.Version != 4) return GuardUnavailable();
        var pending = attempts.Get<PendingReceipt>(slot);
        var matches = pending?.Attempt == input.Attempt;
        if (input.Action == "begin" || matches) attempts.Remove(slot);
        if (input.Action == "cancel") return Results.Ok(new { cancelled = true });
        if (input.Action is not ("begin" or "finish") || input.Movement is not { Kind: "issue", Person: Guid party } m
            || m.Additional is { Length: 0 } || m.Additional?.Any(l => l == null) == true)
            return Results.UnprocessableEntity();

        if (!await CanChangeSiteAsync(site, ReadSites | ReadEquipment | IssueEquipment)
            || !await GuardAdmittedAsync()) return GuardUnavailable();
        var mask = await GuardPermissionsAsync(site);
        if (!Allows(mask, ReadEquipment | IssueEquipment)) return GuardUnavailable();
        var view = await EquipmentSnapshot(site, mask, keys, processing: true);
        string? request = null;
        if (input.Action == "finish")
        {
            if (input.Assertion is not { } answer || input.Declaration == null) return Changed();
            request = Encode(new { slot, input.Attempt, input.Declaration, answer });
            if (!matches)
                return await BookEquipment(site, view, keys, m, null, request);
        }

        var recipient = (await EquipmentRows("""
            SELECT r.account_id,r.version,l.employee_id,l.id,l.membership_id
            FROM secpal.equipment_receipt_recipient($1,$2,$3) r
            JOIN secpal.equipment_party p ON (p.tenant_id,p.site_id,p.id)=($1,$2,$3)
            JOIN secpal.employee_membership l ON (l.tenant_id,l.employee_id)=(p.tenant_id,p.employee_id)
                AND l.unlinked_at IS NULL
            """, r => new
        {
            Account = r.GetGuid(0),
            Version = r.GetFieldValue<byte[]>(1),
            Subject = new ReceiptRecipient(party, r.GetGuid(2), r.GetGuid(3), r.GetGuid(4))
        },
            tenant, site, party)).SingleOrDefault();
        if (recipient == null || recipient.Account == actor) return GuardUnavailable();
        view = view with { Blocked = await OwnExceptions(site, membershipId) };
        var location = (await EquipmentRows("""
            SELECT t.legal_name,s.name FROM secpal.tenant t JOIN secpal.customer_site s ON s.tenant_id=t.id
            WHERE t.id=$1 AND s.id=$2
            """, r => (Company: r.GetString(0), Site: r.GetString(1)), tenant, site)).Single();
        var stock = view.Items.ToDictionary(i => i.Id);
        var ids = new HashSet<Guid>();
        var units = new HashSet<Guid>();
        var text = new StringBuilder("Ich bestätige den Empfang aller folgenden Gegenstände mit meinem persönlichen Passkey.\n");
        text.AppendLine($"{location.Company} · {location.Site} · Empfängerreferenz {party:D}");
        Movement[] lines = [m with { Additional = null }, .. m.Additional ?? []];
        foreach (var line in lines)
        {
            if (line.Id.Version != 4 || !ids.Add(line.Id) || !units.Add(line.Item)
                || line.Members?.Any(k => !units.Add(k)) == true || line.Kind != "issue"
                || line.Additional != null || line.Person != party || line.Personal != m.Personal
                || line.Company != null || line.Visitor != null || line.Missing != null || line.Reason != null
                || line.Ink != null || line.Declaration != null || !stock.TryGetValue(line.Item, out var item)
                || Equipment.Decide(view, item, line, view.Now, view.Now, previewPasskey: true)
                    is not { Hold: null, Recipient: { } name }) return Results.UnprocessableEntity();
            if (input.Action == "begin")
            {
                if ((await PlanSeal(site, keys, view, item, line, view.Now, view.Now, null)).Error != null)
                    return Changed();
                if (line.Label is Guid label && !(await Labels(site, keys, "AND item_id=$3 AND id=$4 AND ends IS NULL", item.Id, label))
                    .Any(l => l.Label.Starts <= view.Now)) return Changed();
            }
            text.AppendLine(Equipment.Declaration(item, line, name));
            foreach (var key in item.Members ?? []) text.AppendLine($"  • {stock[key].Details.Name} ({key:D})");
            if (item.Details.Inventory != null) text.AppendLine($"Inventarnummer: {item.Details.Inventory}");
            if (line.Emergency && item.Rules.Emergency?.Review == true) text.AppendLine("Nachprüfung erforderlich.");
            if (line.Quantity != null) text.AppendLine($"Geprüfte Anzahl: {line.Quantity}");
            if (line.Identity == true) text.AppendLine("Identität des Gegenstands geprüft.");
            if (line.CheckedCondition is { } condition)
                text.AppendLine(condition == "good" ? "Zustand: gut" : "Zustand: beschädigt");
            if (line.Seal is { } seal)
                text.AppendLine($"Plombe: {seal.Expected}, abgelesen: {seal.Observed ?? "–"}, " +
                    (seal.Status == "intact" ? "unversehrt" : "ungeprüft"));
        }
        var declaration = text.ToString().TrimEnd();
        var context = Encode(new
        {
            purpose = "secpal-equipment-receipt-v1",
            tenant,
            site,
            WorkEndpoint,
            membershipId,
            actor,
            slot,
            input.Attempt,
            recipient,
            m,
            declaration,
            mask,
            view.Revision,
            stock = units.Order().Select(id => stock[id])
        });
        if (input.Action == "begin")
        {
            if (input.Assertion != null || input.Declaration != null) return Results.UnprocessableEntity();
            var options = AssertionOptions.FromJson(passkeys.CreateLogin());
            var nonce = options.Challenge;
            options.Challenge = EquipmentDigest(nonce, context);
            var json = options.ToJson();
            attempts.Set(slot, new PendingReceipt(input.Attempt, nonce, json, TimeProvider.System.GetTimestamp()),
                TimeSpan.FromSeconds(90));
            return ReceiptOffer(declaration, json, recipient.Account, WorkEndpoint, select);
        }

        var challenge = AssertionOptions.FromJson(pending!.Options).Challenge;
        var assertion = IdentityEndpoints.ReadCredential<AuthenticatorAssertionRawResponse>(input.Assertion!.Value);
        if (assertion == null || input.Declaration != declaration
            || !CryptographicOperations.FixedTimeEquals(challenge, EquipmentDigest(pending.Nonce, context))
            || await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, pending.Options, cancellationToken,
                recipient.Account, ordinary: true) == null
            || TimeProvider.System.GetElapsedTime(pending.Started) >= TimeSpan.FromSeconds(90))
            return Changed();

        var proof = new PasskeyReceipt(input.Attempt, declaration, now, challenge,
            EquipmentDigest(challenge, input.Assertion.Value.GetRawText()), recipient.Subject);
        return await BookEquipment(site, view, keys, m with { Passkey = proof }, null, request);
    }
}
