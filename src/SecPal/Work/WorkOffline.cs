// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using SecPal.GuardLog;
using SecPal.Identity;
using SecPal.Tenants;

namespace SecPal.Work;

internal sealed record OfflineSite(Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy, Guid Admission,
    DateTime IssuedAt, DateTime ExpiresAt, string Name, string TimeZone, OfflineGuardCustody? Custody = null);

internal sealed record OfflineMember(Guid Account, Guid Membership, Guid Epoch, byte[] Credential, byte[] CoseKey,
    long Permissions, DateTime ExpiresAt, string AuthorityRevision, Guid? Badge = null)
{
    internal string Fingerprint => Convert.ToHexStringLower(SHA256.HashData(Credential));
}

internal sealed record OfflineGrantTicket(Guid Id, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy,
    Guid Admission, Guid Account, Guid Membership, Guid IdentityEpoch, string CredentialFingerprint,
    long IssuedAt, long ExpiresAt, long Permissions, string AuthorityRevision, bool Attachments = false,
    OfflineConfidentialAuthority? Confidential = null, ChangeAuthority? Changes = null, ChangeAuthority? PrivateChanges = null, ChangeAuthority? Matters = null, ChangeAuthority? PrivateMatters = null,
    DateTime? Sample = null, ChangeAuthority? Equipment = null, Guid? SealPolicy = null, bool StockEnabled = false, OfflineDutyAuthority? Duty = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? StaticNfcCredential = null);
internal sealed record ChangeAuthority(long Permissions, string Revision, long ExpiresAt, Guid OwnerToken, string? Authority = null);
internal sealed record ConfirmedTarget(Guid Grant, Guid Entry, Guid Version, Guid CreatorAccount, Guid Book, Guid Category, Guid Template,
    Guid? Recipient = null, Guid? OriginalMember = null, bool Matter = false, Guid? BoundMatter = null);

internal sealed record OfflineConfidentialAuthority(Guid Revision, string AuthorRevision, long ExpiresAt, Guid? Primary, Guid? Alternate)
{
    internal bool Allows(OfflineGuardRoute route) => route.Revision == Revision
        && (route.Route == "primary" && route.Recipient == Primary
            || route.Route == "alternate" && route.Recipient == Alternate);
}

internal sealed record OfflineConfidentialOptions(Guid Revision, long ExpiresAt, GuardRouteChoice[] Routes, string Authority);
internal sealed record OfflineRouteOption(Guid Revision, GuardRouteChoice Choice);

internal sealed record OfflineCredentialGrant(Guid Id, Guid Membership, byte[] Credential, byte[] PublicKey,
    byte[] UserHandle, long ExpiresAt, bool CanRead, bool CanWrite, string Ticket, OfflineConfidentialOptions? Confidential,
    ChangeAuthority? Changes, ChangeAuthority? PrivateChanges, ChangeAuthority? Matters, ChangeAuthority? PrivateMatters, Dictionary<Guid, string>? OpeningTargets, ChangeAuthority? Equipment = null, Guid[]? Blocked = null, long? DutyUntil = null, long? ShareUntil = null, bool DutyUnavailable = false, long? DutyStockUntil = null, long? NoticeUntil = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] OfflineDutyHistory? DutyHistory = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] OfflineNfcSelector? StaticNfc = null);
internal sealed record OfflineGrantResponse(Guid Id, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy, string SiteName, string TimeZone, string RpId,
    long IssuedAt, long ExpiresAt, OfflineCredentialGrant[] Credentials, OfflineGuardSnapshot Logbook, bool Attachments, OfflineGuardEntry[] PrivateEntries,
    OfflineMatter[] Matters, bool MattersTruncated, Dictionary<Guid, MatterView> PrivateMatters, Guid TimeChallenge, EquipmentView? Equipment = null, OfflineDutyArea[]? Duty = null, DutyInventory? DutyStock = null);

internal sealed record MatterView(OfflineMatter[] Entries, bool Truncated);

internal sealed record OfflineMatter(Guid Id, Guid BookId, string OccurredAt, GuardContent Content,
    Guid Version, Guid CategoryId, Guid TemplateVersion, Guid Root, string? State, bool Cancelled, GuardForm Form, string? Target, Guid? OriginalMember,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? OwnerToken,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Recipient);

internal sealed record OfflineCapture(Guid Grant, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy, Guid Membership,
    string CredentialFingerprint, long ProofEarliest, long ProofLatest,
    long CaptureEarliest, long CaptureLatest, byte[] Nonce, byte[] ClientDataJson, byte[] AuthenticatorData,
    byte[] AssertionSignature, byte[] UserHandle, GuardRecord Record, OfflineGuardOriginal[]? Originals = null,
    Guid? RouteRevision = null, OfflineAmendment? Amendment = null, string? Target = null, Guid? OriginalMember = null, Guid? MatterAfter = null,
    OfflineTiming? Timing = null, Movement? Movement = null, OfflineDutyInput? Duty = null, string? Method = null);
internal sealed record PrivateProbe(string Ticket, byte[] Digest, byte[] Signature, Guid Request, Guid Recipient, bool Register, string? Target = null);
internal sealed record PrivateReceipt(string State, Guid? Approval, GuardSealedArchive? Decision);

internal sealed partial class WorkOffline(NpgsqlDataSource dataSource, IdentitySettings settings, WorkEndpointStore endpoints,
    IDataProtectionProvider keys, Passkeys passkeys, WorkNfcIdentifier nfcIdentifiers, GuardAttachmentProtection protection, GuardAttachmentStorage storage)
{
    private const int MaxCredentials = 128;
    private const long Write = (long)TenantPermission.CreateGuardEntry;
    private const long Read = (long)TenantPermission.ReadGuardLog;
    private const long WriteConfidential = Write | (long)TenantPermission.CreateConfidentialGuardEntry;
    private IDataProtector TargetProtector => keys.CreateProtector("SecPal.Work.OfflineGuardTarget.v2");
    private IDataProtector TicketProtector => keys.CreateProtector("SecPal.Work.OfflineGuardGrant.v1");

    internal static void Map(WebApplication app)
    {
        var group = app.MapGroup("/api/work/android/offline").AllowAnonymous().RequireRateLimiting("identity-login");
        group.AddEndpointFilter(async (invocation, next) =>
        {
            try
            {
                return await next(invocation);
            }
            catch (BadHttpRequestException exception)
            {
                return Results.StatusCode(exception.StatusCode);
            }
            catch (Exception exception) when (exception is NpgsqlException or IOException or UnauthorizedAccessException or CryptographicException)
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        });
        group.MapGet("/grant", (HttpContext http, WorkOffline offline, Guid timeChallenge, bool attachments = false, bool confidential = false, bool privateChanges = false, bool matters = false, bool privateMatters = false, bool matterChanges = false, bool equipment = false, bool keySets = false, bool seals = false, bool stock = false, bool duty = false, bool dutyPlans = false, bool dutyStock = false, bool dutyFunctions = false, bool dutyJournal = false, bool dutyReports = false, bool dutyBookings = false, bool dutyHistory = false) =>
            offline.GrantAsync(http.Connection.ClientCertificate, timeChallenge, attachments, confidential, confidential && privateChanges, matters, confidential && matters && privateMatters, matters && matterChanges, equipment, keySets, seals, stock && seals && keySets, duty, dutyPlans, dutyStock && stock && seals && keySets && dutyPlans, dutyStock && dutyFunctions, dutyJournal, dutyReports, dutyBookings, dutyHistory, http.RequestAborted)).ExcludeFromDescription();
        group.MapPost("/receipt", (HttpContext http, WorkOffline offline, PrivateProbe probe) =>
            offline.ProbeAsync(http.Connection.ClientCertificate, probe, http.RequestAborted))
            .WithMetadata(new RequestSizeLimitAttribute(8192)).ExcludeFromDescription();
        group.MapPost("/duty-closures", (HttpContext http, WorkOffline offline, DutyClosureProbe probe) =>
            offline.DutyClosuresAsync(http.Connection.ClientCertificate, probe, http.RequestAborted))
            .WithMetadata(new RequestSizeLimitAttribute(12288)).ExcludeFromDescription();
        var uploads = new OfflineUploads();
        group.MapPost("/submit", (HttpContext http, WorkOffline offline, bool custody = false) =>
            uploads.ReceiveAsync(http, (hash, token) => offline.AdmitAsync(hash, custody, token), offline.AuthorizeEnvelopeAsync))
            .WithMetadata(new RequestSizeLimitAttribute(GuardAttachmentLimits.UploadBytes)).ExcludeFromDescription();
    }

    private async Task<OfflineAdmission> AdmitAsync(byte[] hash, bool custodyOnly, CancellationToken token)
    {
        var qualification = await endpoints.FindOfflineAsync(hash, token);
        await using var connection = await dataSource.OpenConnectionAsync(token);
        if (!custodyOnly && qualification.Endpoint is { } live && (await SiteAsync(connection, hash, token))?.Endpoint == live.Id)
        {
            return new(true, live.Id, Live: true);
        }

        // A historical certificate alone cannot open a body. Only current
        // custody windows may admit a transfer without a live operational site.
        await using var recovery = connection.Command("SELECT secpal.guard_recovery_endpoint($1,$2)", settings.Origin, hash);
        return new(qualification.Known, await recovery.ExecuteScalarAsync(token) as Guid?);
    }

    private async Task<IResult> GrantAsync(X509Certificate2? certificate, Guid timeChallenge, bool attachments, bool confidential, bool privateChanges, bool matters, bool privateMatters, bool matterChanges, bool equipment, bool keySets, bool seals, bool stockEnabled, bool duty, bool dutyPlans, bool dutyStock, bool dutyFunctions, bool dutyJournal, bool dutyReports, bool dutyBookings, bool dutyHistory, CancellationToken token)
    {
        if (certificate is null || timeChallenge == Guid.Empty)
        {
            return Results.Unauthorized();
        }

        var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var qualification = await endpoints.FindOfflineAsync(hash, token);
        if (!qualification.Known)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        if (qualification.Endpoint is not { } endpoint)
        {
            return TenantStore.Denied("offline_endpoint");
        }

        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        var site = await LockedSiteAsync(connection, hash, endpoint.Id, token);
        if (site is null)
        {
            return TenantStore.Denied("offline_approval");
        }

        if (!OfflineTiming.Reliable(site.IssuedAt))
            return Results.Json(new TenantDenial("offline_time"), statusCode: StatusCodes.Status412PreconditionFailed);

        var people = await PeopleAsync(connection, hash, null, null, token);
        var recipients = privateChanges ? await PeopleAsync(connection, hash, null, null, token, confidential: true, changes: true) : [];
        var readers = privateMatters ? await PeopleAsync(connection, hash, null, null, token, confidential: true, matters: true) : [];
        // A named recipient need not have shared journal access. Never infer
        // ordinary rights from a private editor's permission mask.
        var operators = equipment ? await PeopleAsync(connection, hash, null, null, token, equipment: true, stock: stockEnabled) : [];
        people = people.Concat(recipients).Concat(readers).Concat(operators).DistinctBy(p => p.Fingerprint).ToArray();
        if (people.Length > MaxCredentials)
        {
            return Results.Conflict(new TenantDenial("offline_roster_limit"));
        }

        attachments = attachments && storage.Available && GuardAttachmentValidation.Available;
        await SetContextAsync(connection, hash, site, null, token);
        var confidentialPeople = confidential
            ? await PeopleAsync(connection, hash, null, null, token, confidential: true) : [];
        var routes = confidentialPeople.Any(CanWriteConfidential) ? await ConfidentialRoutesAsync(connection, token) : [];
        const int limit = 524_000;
        var encoded = await EncodeGrantAsync(connection, hash, site, timeChallenge, people, operators, recipients, readers, confidentialPeople, routes, attachments, matters, privateMatters, matterChanges, keySets, seals, stockEnabled, duty, dutyPlans, dutyStock, dutyFunctions, dutyJournal, dutyReports, dutyBookings, dutyHistory, token);
        if (encoded.Length > limit && duty)
        {
            // An oversized optional briefing must not invalidate prior domains.
            encoded = await EncodeGrantAsync(connection, hash, site, timeChallenge, people, operators, recipients, readers,
                confidentialPeople, routes, attachments, matters, privateMatters, matterChanges, keySets, seals, stockEnabled, duty, dutyPlans, dutyStock, dutyFunctions, dutyJournal, dutyReports, dutyBookings, dutyHistory, token, omitAreas: true);
        }
        if (encoded.Length > limit && routes.Length > 0)
        {
            // Reissue ordinary tickets in the same locked context. Dropping only
            // the catalog would leave private authority inside protected tickets.
            encoded = await EncodeGrantAsync(connection, hash, site, timeChallenge, people, operators, recipients, readers, [], [], attachments, matters, privateMatters, matterChanges, keySets, seals, stockEnabled, duty, dutyPlans, dutyStock, dutyFunctions, dutyJournal, dutyReports, dutyBookings, dutyHistory, token, omitAreas: true);
        }
        return encoded.Length <= limit ? Results.Bytes(encoded, "application/json")
            : Results.Conflict(new TenantDenial("offline_snapshot_limit"));
    }

    private async Task<byte[]> EncodeGrantAsync(NpgsqlConnection connection, byte[] hash, OfflineSite site, Guid timeChallenge, OfflineMember[] people,
        OfflineMember[] operators, OfflineMember[] recipients, OfflineMember[] readers, OfflineMember[] confidentialPeople, OfflineRouteOption[] routes, bool attachments, bool matters, bool privateMatters, bool matterChanges, bool keySets, bool seals, bool stockEnabled, bool duty, bool dutyPlans, bool dutyStock, bool dutyFunctions, bool dutyJournal, bool dutyReports, bool dutyBookings, bool dutyHistory, CancellationToken token, bool omitAreas = false)
    {
        var work = new TenantWork(connection, site.Tenant, Guid.Empty, Guid.Empty, site.IssuedAt, default, false, [], token);
        var inventory = operators.Length == 0 ? null : await work.EquipmentSnapshot(site.Site,
            operators.Aggregate(0L, (mask, member) => mask | member.Permissions), keys);
        // Old WORK clients cannot evaluate membership or combine rules.
        // Leave their original outbox and unrelated stock usable during rollout.
        if (inventory != null)
        {
            inventory = Equipment.OfflineReceipts(inventory);
            if (!stockEnabled) inventory = inventory with
            {
                Items = inventory.Items.Where(i => i.Details.Kind != "material").ToArray(),
                StockEnabled = false
            };
            else if ((inventory.Permissions & (long)TenantPermission.EquipmentHistory) != 0)
                inventory = inventory with { History = await work.StockHistory(site.Site, keys) };
        }
        if (!keySets && inventory != null) inventory = Equipment.StandaloneStock(inventory);
        if (!seals && inventory != null) inventory = Equipment.WithoutSeals(inventory);
        var managers = matters ? await PeopleAsync(connection, hash, null, null, token, matters: true) : [];
        var editors = await PeopleAsync(connection, hash, null, null, token, changes: true);
        var declarants = duty ? await PeopleAsync(connection, hash, null, null, token, duty: true) : [];
        var sharing = declarants.Length == 0 ? [] : await PeopleAsync(connection, hash, null, null, token, duty: true, sharing: true);
        var writers = duty ? await PeopleAsync(connection, hash, null, null, token, duty: true, notice: true) : [];
        var areas = omitAreas || declarants.Length == 0 && writers.Length == 0 ? [] : await work.OfflineDutyAreas(site.Site, site.Name, site.TimeZone, dutyPlans, dutyFunctions, dutyJournal, dutyReports);
        var catalog = dutyStock && areas.Length > 0 && inventory != null ? DutyInventory.Project(inventory, includeRetired: true) : null;
        if (catalog != null && dutyBookings)
        {
            var books = areas.Where(a => a.Revision != null && a.Brief.Plan?.Points.Any(p => p.Journal?.Kind == "entry") == true)
                .Select(a => a.Book).OfType<Guid>().ToArray();
            catalog = await work.WithDutyBookings(site.Site, catalog, books, true, inventory?.Policy?.Journal == true);
        }
        var catalogDigest = catalog?.Digest();
        var inspectors = catalog == null ? [] : await PeopleAsync(connection, hash, null, null, token, duty: true, stock: true);
        var revisions = areas.Select(area => area.Revision).OfType<string>().ToArray();
        var credentials = new List<OfflineCredentialGrant>(people.Length);
        var grantId = Guid.NewGuid();
        // Compare ownership locally without publishing an account identifier.
        // Rotate the aliases even when the same roster refreshes its grant.
        var owners = editors.Concat(recipients).Select(editor => editor.Account).Distinct().ToDictionary(account => account, _ => Guid.NewGuid());
        var badges = new Dictionary<Guid, string>();
        if (people.Any(member => member.Badge.HasValue))
        {
            await using var selectors = connection.Command("""
                SELECT credential_id, protected_identifier FROM secpal.work_nfc_people($1, $2, $3, $4)
                WHERE credential_id = ANY ($5)
                """, settings.Origin, site.Endpoint, site.IssuedAt, site.ExpiresAt,
                people.Where(member => member.Badge.HasValue).Select(member => member.Badge!.Value).ToArray());
            await using var row = await selectors.ExecuteReaderAsync(token);
            while (await row.ReadAsync(token))
                badges.Add(row.GetGuid(0), row.GetString(1));
        }
        foreach (var member in people)
        {
            OfflineNfcSelector? selector = null;
            byte[]? publicKey;
            if (member.Badge is { } badge)
            {
                if (!badges.TryGetValue(badge, out var protectedIdentifier)) continue;
                selector = nfcIdentifiers.OfflineSelector(site.Tenant, badge, protectedIdentifier, member.AuthorityRevision);
                publicKey = [];
            }
            else
            {
                publicKey = OfflinePublicKey(member.CoseKey);
            }
            if (publicKey is null || member.ExpiresAt <= site.IssuedAt)
            {
                continue;
            }

            var expires = member.ExpiresAt < site.ExpiresAt ? member.ExpiresAt : site.ExpiresAt;
            var confidentialMember = confidentialPeople.SingleOrDefault(candidate => candidate.Credential.AsSpan().SequenceEqual(member.Credential));
            var choices = routes.Where(route => route.Choice.MembershipId != member.Membership).ToArray();
            OfflineConfidentialAuthority? confidentialAuthority = null;
            OfflineConfidentialOptions? options = null;
            if (confidentialMember is not null && CanWriteConfidential(confidentialMember) && choices is [{ Revision: var revision }, ..]
                && confidentialMember.ExpiresAt > site.IssuedAt)
            {
                var until = Epoch(confidentialMember.ExpiresAt < expires ? confidentialMember.ExpiresAt : expires);
                var named = choices.Select(option => option.Choice).ToArray();
                confidentialAuthority = new(revision, confidentialMember.AuthorityRevision, until,
                    named.SingleOrDefault(choice => choice.Route == "primary")?.MembershipId,
                    named.SingleOrDefault(choice => choice.Route == "alternate")?.MembershipId);
                // Stable across refreshes of the same authority. This comparison value
                // only gates transmission. The protected ticket still governs acceptance.
                var binding = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    site.Installation,
                    site.Endpoint,
                    site.Tenant,
                    site.Site,
                    site.Policy,
                    site.Admission,
                    member.Account,
                    member.Membership,
                    member.Epoch,
                    member.Fingerprint,
                    member.AuthorityRevision,
                    confidentialAuthority.AuthorRevision,
                    revision,
                });
                options = new(revision, until, named, Convert.ToHexStringLower(SHA256.HashData(binding)));
            }
            var manager = managers.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            var management = manager is null ? null : new ChangeAuthority(manager.Permissions, manager.AuthorityRevision,
                Math.Min(Epoch(expires), Epoch(manager.ExpiresAt)), Guid.Empty);
            var editor = editors.SingleOrDefault(p => p.Credential.AsSpan().SequenceEqual(member.Credential));
            var changes = editor is not null && (editor.Permissions & Read) != 0 && (editor.Permissions & 1006632960) != 0
                ? new ChangeAuthority(editor.Permissions, editor.AuthorityRevision, Math.Min(Epoch(expires), Epoch(editor.ExpiresAt)), owners[editor.Account]) : null;
            ChangeAuthority? PersonalAuthority(OfflineMember[] roster, Guid owner)
            {
                var recipient = roster.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
                if (recipient is null || recipient.ExpiresAt <= site.IssuedAt) return null;
                var binding = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    site.Installation,
                    site.Endpoint,
                    site.Tenant,
                    site.Site,
                    site.Policy,
                    site.Admission,
                    member.Account,
                    member.Membership,
                    member.Epoch,
                    member.Fingerprint,
                    recipient.AuthorityRevision,
                });
                return new(recipient.Permissions, recipient.AuthorityRevision,
                    Math.Min(Epoch(expires), Epoch(recipient.ExpiresAt)), owner,
                    Convert.ToHexStringLower(SHA256.HashData(binding)));
            }
            var privateAuthority = PersonalAuthority(recipients, owners.GetValueOrDefault(member.Account));
            var addressed = PersonalAuthority(readers, Guid.Empty);
            // Before an offline opening has a server ID, bind its sender and
            // recipient to this grant. Only an accepted signed predecessor can
            // turn this reference into a conditional append on a specific root.
            var openingTargets = management is null || options is null || !privateMatters ? null :
                options.Routes.Select(c => c.MembershipId).Distinct().ToDictionary(id => id, id =>
                    TargetProtector.Protect(JsonSerializer.Serialize(new ConfirmedTarget(grantId, Guid.Empty, Guid.Empty,
                        member.Account, Guid.Empty, Guid.Empty, Guid.Empty, id, member.Membership, true), GuardInput.Json)));
            var stock = operators.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            var equipment = stock == null ? null : new ChangeAuthority(stock.Permissions, stock.AuthorityRevision,
                Math.Min(Epoch(stock.ExpiresAt), Epoch(expires)), Guid.Empty);
            var declarant = declarants.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            var writer = writers.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            var share = sharing.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            var inspector = inspectors.SingleOrDefault(p => p.Fingerprint == member.Fingerprint);
            long? Until(OfflineMember? grant) => grant == null || grant.ExpiresAt <= site.IssuedAt
                ? null : Math.Min(Epoch(grant.ExpiresAt), Epoch(expires));
            var dutyAuthority = Until(declarant) == null && Until(writer) == null || (member.Permissions & Read) == 0 ? null
                : new OfflineDutyAuthority(declarant?.AuthorityRevision ?? "", Until(declarant) ?? 0, revisions, Until(share),
                    NoticeRevision: writer?.AuthorityRevision, NoticeUntil: Until(writer));
            if (inspector != null && dutyAuthority != null && equipment != null && catalogDigest != null)
                dutyAuthority = dutyAuthority with
                {
                    Stock = new OfflineDutyStock(inspector.AuthorityRevision,
                        Math.Min(dutyAuthority.ExpiresAt, Math.Min(Epoch(inspector.ExpiresAt), equipment.ExpiresAt)), catalogDigest)
                };
            var ticket = new OfflineGrantTicket(grantId, site.Installation, site.Endpoint, site.Tenant, site.Site,
                site.Policy, site.Admission, member.Account, member.Membership, member.Epoch, member.Fingerprint,
                Epoch(site.IssuedAt), Epoch(expires), member.Permissions, member.AuthorityRevision, attachments, confidentialAuthority, changes, privateAuthority, management, addressed, site.IssuedAt, equipment,
                seals && equipment != null && inventory?.Policy != null ? inventory.Revision : null, stockEnabled, dutyAuthority, member.Badge);
            var encodedTicket = TicketProtector.Protect(JsonSerializer.Serialize(ticket, GuardInput.Json));
            var unavailable = dutyAuthority != null && encodedTicket.Length > 4096;
            if (unavailable)
            {
                // Preserve the established envelope budget for all other domains.
                // No unusable duty original may be confirmed on the device.
                encodedTicket = TicketProtector.Protect(JsonSerializer.Serialize(ticket with { Duty = null }, GuardInput.Json));
            }
            credentials.Add(new OfflineCredentialGrant(ticket.Id, member.Membership, member.Credential, publicKey,
                member.Badge.HasValue ? [] : member.Account.ToByteArray(), ticket.ExpiresAt, (member.Permissions & Read) != 0, (member.Permissions & Write) != 0,
                encodedTicket, options, changes, privateAuthority, management, addressed, openingTargets, equipment, equipment == null ? null : await work.OwnExceptions(site.Site, member.Membership), dutyAuthority?.ExpiresAt > 0 ? dutyAuthority.ExpiresAt : null, dutyAuthority?.ShareUntil, unavailable, dutyAuthority?.Stock?.ExpiresAt, dutyAuthority?.NoticeUntil, StaticNfc: selector));
        }

        (Guid, string) Protect(Guid entry, Guid version, Guid creator, Guid book, Guid category, Guid template,
            Guid? recipient, Guid? originalMember) => (owners.GetValueOrDefault(creator, Guid.NewGuid()),
                TargetProtector.Protect(JsonSerializer.Serialize(
                    new ConfirmedTarget(grantId, entry, version, creator, book, category, template, recipient, originalMember), GuardInput.Json)));
        var snapshot = await work.OfflineGuardSnapshotAsync(site.Site, credentials.Any(c => c.CanRead), credentials.Any(c => c.CanWrite),
            attachments, credentials.Any(c => c.Confidential is not null || c.PrivateMatters is { } a && MayManage(a.Permissions, "linked", true)), Protect, matters);
        var grant = new OfflineGrantResponse(grantId, site.Installation, site.Endpoint, site.Tenant, site.Site, site.Policy, site.Name, site.TimeZone, settings.RpId,
            Epoch(site.IssuedAt), Epoch(site.ExpiresAt), credentials.ToArray(), snapshot, attachments, [], [], false, [], timeChallenge, inventory is { Items.Length: > 0 } ? inventory : null,
            credentials.Any(c => c.DutyUntil.HasValue || c.NoticeUntil.HasValue) ? areas : null, credentials.Any(c => c.DutyStockUntil.HasValue) ? catalog : null);
        // Preserve the bounded envelope and the credential/route roster first.
        var baseline = JsonSerializer.SerializeToUtf8Bytes(grant with { Logbook = snapshot with { Entries = [] } }, GuardInput.Json);
        var eligible = credentials.Where(c => c.PrivateChanges is not null).Select(c => c.Membership).ToHashSet();
        // Reserve room when recipient authority exists. Shared list length
        // must never depend on the presence, count or size of private reports.
        var remaining = 524_000 - baseline.Length;
        if (dutyHistory && remaining > 0)
            remaining -= await PrepareHistoryAsync(work, connection, hash, grant, remaining / 3, token);
        var ordinaryEdits = credentials.Any(c => c.Changes is not null);
        var addressedReaders = credentials.Where(c => c.PrivateMatters is not null).Select(c => c.Membership).Distinct().ToArray();
        var reserve = eligible.Count == 0 && addressedReaders.Length == 0 ? 0 : remaining / 3;
        // Open roots first regardless of shift. Never include a child without its root.
        async Task<MatterView> MatterRows(Guid? recipient, int budget)
        {
            await using var query = recipient is Guid recipientId
                ? connection.Command("SELECT * FROM secpal.guard_private_matters($1,$2,$3)", site.Tenant, site.Site, recipientId)
                : connection.Command("SELECT * FROM secpal.guard_offline_matters($1,$2)", site.Tenant, site.Site);
            await using var reader = await query.ExecuteReaderAsync(token);
            var rows = new List<OfflineMatter>();
            var truncated = false;
            while (await reader.ReadAsync(token))
            {
                var id = reader.GetGuid(0);
                var root = reader.GetGuid(7);
                // Reuse a single protected reference for the root. A linked
                // entry has its own author and version and is never a root.
                var editable = matterChanges && !reader.GetBoolean(9)
                    && (recipient is Guid member ? eligible.Contains(member) : ordinaryEdits);
                Guid? creator = recipient.HasValue && (id == root || editable) ? reader.GetGuid(11) : null;
                var account = editable ? reader.GetGuid(recipient.HasValue ? 12 : 11) : Guid.Empty;
                Guid? owner = editable ? owners.GetValueOrDefault(account, Guid.NewGuid()) : null;
                var target = id == root || editable ? TargetProtector.Protect(JsonSerializer.Serialize(new ConfirmedTarget(
                    grantId, id, reader.GetGuid(4), account, reader.GetGuid(1), reader.GetGuid(5), reader.GetGuid(6),
                    recipient, creator, Matter: id == root, BoundMatter: editable ? root : null), GuardInput.Json)) : null;
                var row = new OfflineMatter(id, reader.GetGuid(1), reader.GetString(2),
                    reader.GetFieldValue<JsonElement>(3).Deserialize<GuardContent>(GuardInput.Json)!,
                    reader.GetGuid(4), reader.GetGuid(5), reader.GetGuid(6), root, reader.IsDBNull(8) ? null : reader.GetString(8),
                    reader.GetBoolean(9), reader.GetFieldValue<JsonElement>(10).Deserialize<GuardForm>(GuardInput.Json)!, target, creator, owner, editable ? recipient : null);
                var size = JsonSerializer.SerializeToUtf8Bytes(row, GuardInput.Json).Length + 1;
                if (rows.Count == 200 || size > budget)
                {
                    truncated = true;
                    break;
                }
                rows.Add(row);
                budget -= size;
            }
            return new(rows.ToArray(), truncated);
        }
        if (matters && credentials.Any(c => c.CanRead))
        {
            var ordinary = await MatterRows(null, (remaining - reserve) * 2 / 3);
            grant = grant with { Matters = ordinary.Entries, MattersTruncated = ordinary.Truncated };
            remaining -= JsonSerializer.SerializeToUtf8Bytes(ordinary.Entries, GuardInput.Json).Length;
        }
        var included = new List<OfflineGuardEntry>();
        foreach (var entry in snapshot.Entries)
        {
            var size = JsonSerializer.SerializeToUtf8Bytes(entry, GuardInput.Json).Length + 1;
            if (remaining - size < reserve) break;
            included.Add(entry);
            remaining -= size;
        }
        // Allocate before reading any private rows. Neither ordinary capacity
        // nor another recipient's limit depends on the number of private events.
        if (addressedReaders.Length > 0)
        {
            var allocation = eligible.Count == 0 ? remaining : remaining / 2;
            var budget = allocation / addressedReaders.Length - 96;
            foreach (var reader in addressedReaders)
                grant.PrivateMatters.Add(reader, await MatterRows(reader, budget));
            remaining -= allocation;
        }
        var personal = eligible.Count == 0 ? [] : (await work.OfflineTargetsAsync(site.Site, true, Protect))
            .Where(entry => entry.Recipient is Guid id && eligible.Contains(id))
            .TakeWhile(entry => (remaining -= JsonSerializer.SerializeToUtf8Bytes(entry, GuardInput.Json).Length + 1) >= 0).ToArray();
        return JsonSerializer.SerializeToUtf8Bytes(grant with
        {
            Logbook = snapshot with { Entries = included.ToArray() },
            PrivateEntries = personal,
        }, GuardInput.Json);
    }

    // No original, bearer session, entry ID or inbox information crosses this
    // boundary. A revoked endpoint can prove exactly what it already holds.
    private async Task<IResult> ProbeAsync(X509Certificate2? certificate, PrivateProbe probe, CancellationToken token)
    {
        if (certificate is null || probe.Ticket is not { Length: > 0 and <= 4096 } || probe.Digest is not { Length: 32 }
            || probe.Signature is not { Length: >= 8 and <= 72 } || probe.Request.Version != 4)
        {
            return Results.Unauthorized();
        }
        OfflineGrantTicket? ticket;
        try
        {
            using var key = certificate.GetECDsaPublicKey();
            if (key?.VerifyHash(probe.Digest, probe.Signature, DSASignatureFormat.Rfc3279DerSequence) != true)
            {
                return Results.Unauthorized();
            }
            ticket = JsonSerializer.Deserialize<OfflineGrantTicket>(TicketProtector.Unprotect(probe.Ticket), GuardInput.Json);
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
        {
            return Results.Unauthorized();
        }
        if (probe.Recipient == Guid.Empty && ticket is not null && (ticket.Changes is not null || ticket.Matters is not null))
        {
            await using var lookup = await dataSource.OpenConnectionAsync(token);
            await using var tx = await lookup.BeginTransactionAsync(token);
            await lookup.LockLifecycleAsync(token, shared: true);
            await TenantStore.LockAsync(lookup, "tenant", ticket.Tenant.ToByteArray(bigEndian: true), token);
            var state = await AmendmentReceiptAsync(lookup, certificate.GetCertHash(HashAlgorithmName.SHA256),
                ticket, probe.Request, probe.Digest, probe.Signature, token);
            return state is null ? Results.Unauthorized() : Results.Ok(new { state, probe.Request, probe.Digest });
        }
        if (ticket is null) return Results.Unauthorized();
        Guid? originalMember = null;
        if (probe.Target is not null)
        {
            try
            {
                var target = ReadTarget(probe.Target);
                if (target is null || (target.Matter ? ticket.PrivateMatters : ticket.PrivateChanges) is null || target.Grant != ticket.Id || target.Recipient != ticket.Membership
                    || probe.Recipient != ticket.Membership || target.OriginalMember is null) return Results.Unauthorized();
                originalMember = target.OriginalMember;
            }
            catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
            {
                return Results.Unauthorized();
            }
        }
        else if (ticket.Confidential is not { } allowed || probe.Recipient == Guid.Empty
            || probe.Recipient != allowed.Primary && probe.Recipient != allowed.Alternate)
        {
            return Results.Unauthorized();
        }

        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        await TenantStore.LockAsync(connection, "tenant", ticket.Tenant.ToByteArray(bigEndian: true), token);
        var receipt = await ReceiptAsync(connection, certificate.GetCertHash(HashAlgorithmName.SHA256), ticket,
            probe.Request, probe.Recipient, probe.Digest, probe.Signature, probe.Register, token, originalMember);
        if (receipt is null)
        {
            return Results.Unauthorized();
        }
        await transaction.CommitAsync(token);
        return Results.Ok(new { receipt.State, receipt.Approval, probe.Request, probe.Digest });
    }

    private async Task<string?> AmendmentReceiptAsync(NpgsqlConnection connection, byte[] hash, OfflineGrantTicket ticket,
        Guid request, byte[] digest, byte[] signature, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT secpal.guard_amendment_receipt($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            """, settings.Origin, hash, ticket.Tenant, ticket.Site, ticket.Endpoint, ticket.Membership, request, ticket.Id,
            Convert.ToHexStringLower(digest), Convert.ToBase64String(signature));
        return await command.ExecuteScalarAsync(token) as string;
    }

    private async Task<PrivateReceipt?> ReceiptAsync(NpgsqlConnection connection, byte[] certificate, OfflineGrantTicket ticket,
        Guid request, Guid recipient, byte[] digest, byte[] signature, bool register, CancellationToken token, Guid? originalMember = null)
    {
        await using var command = connection.Command("""
            SELECT * FROM secpal.private_receipt($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::uuid)
            """, settings.Origin, certificate, ticket.Tenant, ticket.Site, ticket.Endpoint, ticket.Membership, recipient,
            request, ticket.Id, Convert.ToHexStringLower(digest), Convert.ToBase64String(signature), register, PersonnelInput.Db(originalMember));
        await using var row = await command.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token))
        {
            return null;
        }
        var decision = row.IsDBNull(1) ? null : new GuardSealedArchive(row.GetGuid(1), row.GetGuid(2),
            GuardInput.Instant(row.GetDateTime(3)), row.GetString(4));
        return new(row.GetString(0), decision?.Approval, decision);
    }

    private async Task<OfflineUploadPermit?> AuthorizeEnvelopeAsync(X509Certificate2 certificate, OfflineAdmission admission,
        OfflineSubmission header, CancellationToken token)
    {
        var digest = SHA256.HashData(header.Payload);
        OfflineGrantTicket? ticket;
        OfflineCapture? capture;
        try
        {
            using var key = certificate.GetECDsaPublicKey();
            if (key?.VerifyHash(digest, header.Signature, DSASignatureFormat.Rfc3279DerSequence) != true)
            {
                return null;
            }
            ticket = JsonSerializer.Deserialize<OfflineGrantTicket>(TicketProtector.Unprotect(header.Ticket), GuardInput.Json);
            capture = JsonSerializer.Deserialize<OfflineCapture>(header.Payload, GuardInput.Json);
        }
        catch (CryptographicException)
        {
            return null;
        }
        if (ticket is null || ticket.Endpoint != admission.Endpoint || capture is null || !ValidCapture(ticket, capture))
        {
            return null;
        }
        var total = 0;
        if (capture.Originals is { Length: > 0 } originals)
        {
            if (!ticket.Attachments || originals.Length > GuardAttachmentLimits.Count)
            {
                return null;
            }
            foreach (var original in originals)
            {
                if (original is null || original.Type is not ("image/jpeg" or "application/pdf") || original.Sha256 is not { Length: 64 }
                    || !int.TryParse(original.Length, out var length) || length is <= 0 or > GuardAttachmentLimits.FileBytes
                    || (total += length) > GuardAttachmentLimits.TotalBytes)
                {
                    return null;
                }
            }
            if (!await MayReceiveOriginalsAsync(certificate, ticket, capture, digest, header.Signature, admission.Live, token))
            {
                return null;
            }
        }
        return new OfflineUploadPermit(total, submission => SubmitAsync(certificate, submission, ticket, capture, digest, admission.Live, token));
    }

    private async Task<bool> MayReceiveOriginalsAsync(X509Certificate2 certificate, OfflineGrantTicket ticket, OfflineCapture capture,
        byte[] digest, byte[] signature, bool live, CancellationToken token)
    {
        // Release all database resources before receiving the originals. Check
        // authority again under the tenant lock when committing the evidence.
        var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
        await using var connection = await dataSource.OpenConnectionAsync(token);
        var credential = await HistoricalCredentialAsync(connection, ticket, token);
        if (credential is null || !await VerifyProofAsync(ticket, capture, credential, token))
        {
            return false;
        }
        var site = live ? await SiteAsync(connection, hash, token) : null;
        if (site is not null && (site.Installation, site.Endpoint, site.Tenant, site.Site)
            == (ticket.Installation, ticket.Endpoint, ticket.Tenant, ticket.Site))
        {
            return true;
        }
        if (capture.Record.Confidential != true)
        {
            return await RecoverySiteAsync(connection, hash, ticket, token) is not null;
        }
        if (capture.Record.ExpectedRecipient is not { } recipient)
        {
            return false;
        }
        await using var transaction = await connection.BeginTransactionAsync(token);
        return (await ReceiptAsync(connection, hash, ticket, capture.Record.RequestId, recipient,
            digest, signature, false, token, capture.OriginalMember))?.Decision is not null;
    }

    private ConfirmedTarget? ReadTarget(string? value) => value is { Length: > 0 and <= 2048 }
        ? JsonSerializer.Deserialize<ConfirmedTarget>(TargetProtector.Unprotect(value), GuardInput.Json) : null;

    private async Task<IResult> SubmitAsync(X509Certificate2 certificate, OfflineSubmission submission, OfflineGrantTicket ticket,
        OfflineCapture capture, byte[] payloadHash, bool admittedLive, CancellationToken token)
    {
        ConfirmedTarget? target = null;
        try
        {
            target = ReadTarget(capture.Target);
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
        {
            return Results.BadRequest();
        }

        if ((capture.Originals?.Length ?? 0) != (submission.Attachments?.Count ?? 0))
        {
            return Results.BadRequest();
        }
        var amendment = capture.Amendment;
        var personal = amendment is not null && amendment.Kind != "opened" && capture.Record.Confidential == true;
        var matter = amendment?.Kind is "opened" or "linked" or "closed" or "reopened";
        var changes = personal ? (matter ? ticket.PrivateMatters : ticket.PrivateChanges)
            : matter ? ticket.Matters : ticket.Changes;
        if (!matter && capture.MatterAfter.HasValue) return Results.BadRequest();
        if (matter)
        {
            if (!ValidMatter(ticket, capture, target, submission.Attachments is not null)) return Results.BadRequest();
        }
        else if (amendment is not null)
        {
            var record = capture.Record;
            if (changes is not { } authority || target is null || capture.CaptureLatest >= authority.ExpiresAt
                || target.BoundMatter != amendment.MatterId || target.Matter != (amendment.MatterId == amendment.EntryId)
                || target.CreatorAccount == Guid.Empty || amendment.MatterId == Guid.Empty
                || (target.Grant, target.Entry, target.Version, target.Book, target.Category, target.Template)
                    != (ticket.Id, amendment.EntryId, amendment.ExpectedVersion, record.BookId, record.CategoryId, record.TemplateVersion)
                || record.Confidential != personal || record.MatterId is not null || record.OpenMatter
                || (target.Recipient, target.OriginalMember) != (record.ExpectedRecipient, capture.OriginalMember)
                || (personal ? target.Recipient != ticket.Membership || target.OriginalMember is null
                    || record.Route != "entry" || capture.RouteRevision != amendment.ExpectedVersion
                    : target.Recipient is not null || target.OriginalMember is not null || record.Route is not null)
                || record.RequestId.Version != 4
                || record.Content?.IsValid() != true || !GuardInput.Timestamp(record.CapturedAt, out _)
                || !GuardInput.Timestamp(record.OccurredAt, out _) || amendment.Kind != "supplemented" && submission.Attachments is not null
                || amendment.Kind is "cancelled" or "flagged" && (!string.IsNullOrEmpty(record.Content.Notes)
                    || record.Content.Answers.ValueKind != JsonValueKind.Object || record.Content.Answers.EnumerateObject().Any())
                || !GuardInput.Text(amendment.Reason, 2000, amendment.Kind != "supplemented")
                || !TenantWork.MayAmend(authority.Permissions, amendment.Kind, ticket.Account == target.CreatorAccount, personal))
            {
                return Results.BadRequest();
            }
        }
        else if (capture.Target is not null || capture.OriginalMember is not null)
        {
            return Results.BadRequest();
        }
        OfflineGuardRoute? confidentialRoute = null;
        if (personal)
        {
            // This identifies a confirmed stream version, never a new-report route.
            confidentialRoute = new(amendment!.ExpectedVersion, matter ? "matter" : "entry", ticket.Membership);
        }
        else if (capture.Record.Confidential == true)
        {
            if (capture.RouteRevision is not { } revision || capture.Record.ExpectedRecipient is not { } recipient
                || capture.Record.Route is not ("primary" or "alternate"))
            {
                return Results.BadRequest();
            }
            confidentialRoute = new(revision, capture.Record.Route, recipient);
            if (ticket.Confidential is not { } authorized || !authorized.Allows(confidentialRoute)
                || capture.CaptureLatest >= authorized.ExpiresAt)
            {
                return Results.BadRequest();
            }
        }
        else if (capture.RouteRevision is not null || submission.Archive is not null)
        {
            return Results.BadRequest();
        }

        var hash = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var qualification = await endpoints.FindOfflineAsync(hash, token);
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        await TenantStore.LockAsync(connection, "tenant", ticket.Tenant.ToByteArray(bigEndian: true), token);
        if (amendment is not null && confidentialRoute is null)
        {
            var state = await AmendmentReceiptAsync(connection, hash, ticket, capture.Record.RequestId, payloadHash, submission.Signature, token);
            if (state is null) return Results.Conflict();
            if (state != "unconfirmed") return Results.Ok(new { state });
        }
        var duty = capture.Duty == null ? null : ticket.Duty;
        var inspection = capture.Duty?.Stock != null ? duty?.Stock : null;
        var notice = capture.Duty?.IsNotice == true;
        var dutyRevision = notice ? duty!.NoticeRevision : inspection?.Revision ?? duty?.Revision;
        var dutyDeadline = notice ? duty!.NoticeUntil : inspection?.ExpiresAt ?? duty?.ExpiresAt;
        GuardSealedArchive? archive = null;
        if (confidentialRoute is not null)
        {
            var receipt = await ReceiptAsync(connection, hash, ticket, capture.Record.RequestId, confidentialRoute.Recipient,
                payloadHash, submission.Signature, false, token, capture.OriginalMember);
            if (receipt is null || receipt.Approval != submission.Archive || receipt.State is "accepted" or "archived" or "purged")
            {
                // A concurrent commit or a changed approval requires a new digest-only probe.
                return Results.Conflict(new TenantDenial("offline_receipt"));
            }
            archive = receipt.Decision;
            if (archive is not null)
            {
                await using var activate = connection.Command("""
                    SELECT set_config('secpal.private_approval',$1::uuid::text,true),
                        set_config('secpal.offline_certificate',encode($2,'hex'),true)
                    """, archive.Approval, hash);
                await activate.ExecuteNonQueryAsync(token);
                var historical = await HistoricalCredentialAsync(connection, ticket, token);
                if (historical is null || !await VerifyProofAsync(ticket, capture, historical, token))
                {
                    return Results.BadRequest();
                }
                await using var clock = connection.Command("SELECT statement_timestamp()");
                var stamp = (DateTime)(await clock.ExecuteScalarAsync(token))!;
                if (!OfflineTiming.Reliable(stamp)) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                return await StoreAsync(stamp, historical, null, null);
            }
        }
        // Historical reconciliation can only narrow admission. A policy change
        // during transfer must never turn custody into ordinary publication.
        var site = admittedLive && qualification.Endpoint?.Id == ticket.Endpoint ? await SiteAsync(connection, hash, token) : null;
        if (confidentialRoute is null && (site is null || (site.Installation, site.Endpoint, site.Tenant, site.Site)
            != (ticket.Installation, ticket.Endpoint, ticket.Tenant, ticket.Site)))
        {
            site = await RecoverySiteAsync(connection, hash, ticket, token);
        }
        if (site is null || (site.Installation, site.Endpoint, site.Tenant, site.Site)
            != (ticket.Installation, ticket.Endpoint, ticket.Tenant, ticket.Site))
        {
            return qualification.Known ? TenantStore.Denied(qualification.Endpoint is null ? "offline_endpoint" : "offline_approval")
                : Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        // A failed clock check is retryable. Never make a permanent decision
        // from an unhealthy server clock or refresh the historical sample.
        if (!OfflineTiming.Reliable(site.IssuedAt))
            return Results.Json(new TenantDenial("offline_time"), statusCode: StatusCodes.Status503ServiceUnavailable);

        var credential = await HistoricalCredentialAsync(connection, ticket, token);
        if (credential is null || credential.Account != ticket.Account || !await VerifyProofAsync(ticket, capture, credential, token))
        {
            return Results.BadRequest();
        }

        await SetContextAsync(connection, hash, site, ticket.Membership, token);
        await using var custody = connection.Command("""
            SELECT set_config('secpal.offline_custody_site', $1::uuid::text, true),
                set_config('secpal.offline_custodian_author', $2::uuid::text, true),
                set_config('secpal.offline_custody_recovery', $3, true)
            """, ticket.Site, ticket.Membership, site.Custody?.Approval.ToString("D") ?? "");
        await custody.ExecuteNonQueryAsync(token);
        var received = Epoch(site.IssuedAt);
        var equipment = capture.Movement == null ? null : ticket.Equipment;
        var deadline = dutyDeadline ?? equipment?.ExpiresAt ?? EffectiveDeadline(ticket, amendment, changes, confidentialRoute, personal);
        var late = received >= deadline;
        var uncertain = capture.CaptureEarliest > received + 1000
            || !GuardInput.Timestamp(capture.Record.CapturedAt, out var wall)
            || wall.ToUnixTimeMilliseconds() < capture.CaptureEarliest - 300_000
            || wall.ToUnixTimeMilliseconds() > capture.CaptureLatest + 300_000;
        var useCaptureAuthority = late && !uncertain && site.Custody is null && ticket.Sample is not null
            && site.Policy == ticket.Policy && site.Admission == ticket.Admission;
        if (useCaptureAuthority)
        {
            // The grant is protected by the installation. Only this verified
            // operation may use its original evaluation instant under RLS.
            var binding = JsonSerializer.Serialize(new
            {
                ticket.Installation,
                ticket.Endpoint,
                ticket.Tenant,
                ticket.Site,
                ticket.Policy,
                ticket.Admission,
                ticket.Account,
                ticket.Membership,
                ticket.IdentityEpoch,
                ticket.CredentialFingerprint,
                authorityRevision = dutyRevision ?? equipment?.Revision ?? ticket.AuthorityRevision,
                changeRevision = amendment is null ? null : changes!.Revision,
                authorRevision = ticket.Confidential?.AuthorRevision,
                issued = ticket.Sample,
                earliest = FromEpoch(capture.CaptureEarliest),
                latest = FromEpoch(capture.CaptureLatest),
                deadline = FromEpoch(deadline),
                grant = ticket.Id,
                request = capture.Record.RequestId,
                digest = Convert.ToHexStringLower(payloadHash),
            }, GuardInput.Json);
            await using var bind = connection.Command("SELECT set_config($1,$2,true)",
                duty != null ? "secpal.duty_capture" : equipment == null ? "secpal.offline_capture" : "secpal.equipment_capture", binding);
            await bind.ExecuteNonQueryAsync(token);
        }
        var people = site.Custody is null && (!late || useCaptureAuthority) ? await PeopleAsync(connection, hash, ticket.Membership, ticket.CredentialFingerprint, token,
            confidential: personal, changes: personal && !matter, matters: personal && matter, equipment: equipment != null, stock: duty == null ? ticket.StockEnabled : inspection != null || duty.Change?.Stock == true,
            duty: duty != null, notice: notice, purpose: duty?.Change == null ? "shared" : "amend") : [];
        var matches = people is [var person] && person.Account == ticket.Account && person.Epoch == ticket.IdentityEpoch
            && person.Badge == ticket.StaticNfcCredential && site.Policy == ticket.Policy && site.Admission == ticket.Admission;
        if (matches && duty != null)
        {
            matches = people[0].AuthorityRevision == dutyRevision && people[0].Permissions == (notice ? 5 : duty.Change != null ? 17 : 3);
        }
        else if (matches && equipment != null)
        {
            matches = people[0].AuthorityRevision == equipment.Revision && people[0].Permissions == equipment.Permissions;
        }
        else if (matches && !personal)
        {
            matches = (people[0].Permissions & (amendment is null || amendment.Kind == "opened" ? Write : Read)) != 0
                && people[0].AuthorityRevision == ticket.AuthorityRevision;
        }
        if (matches && amendment is not null)
        {
            var editors = personal ? people : await PeopleAsync(connection, hash, ticket.Membership, ticket.CredentialFingerprint, token, changes: !matter, matters: matter);
            matches = editors is [var editor] && editor.AuthorityRevision == changes!.Revision
                && (matter ? MayManage(editor.Permissions, amendment.Kind, personal)
                    : TenantWork.MayAmend(editor.Permissions, amendment.Kind, ticket.Account == target!.CreatorAccount, personal));
        }
        if (personal)
        {
            if (!matches || uncertain)
                return Results.Conflict(new TenantDenial("offline_confidential_custody"));
            if (matter)
            {
                await using var routing = connection.Command("""
                    SELECT set_config('secpal.offline_route_revision',$1::uuid::text,true),
                        set_config('secpal.offline_route','matter',true)
                    """, amendment!.ExpectedVersion);
                await routing.ExecuteNonQueryAsync(token);
            }
        }
        else if (confidentialRoute is not null)
        {
            var author = ticket.Confidential!;
            var currentAuthor = await PeopleAsync(connection, hash, ticket.Membership, ticket.CredentialFingerprint, token, confidential: true);
            if (!matches || uncertain || currentAuthor is not [var eligible]
                || !CanWriteConfidential(eligible) || eligible.AuthorityRevision != author.AuthorRevision
                || !(await ConfidentialRoutesAsync(connection, token)).Any(route => route.Revision == confidentialRoute.Revision
                    && (route.Choice.Route, route.Choice.MembershipId) == (confidentialRoute.Route, confidentialRoute.Recipient)))
            {
                return Results.Conflict(new TenantDenial("offline_confidential_custody"));
            }
            await using var routing = connection.Command("""
                SELECT set_config('secpal.offline_route_revision', $1::uuid::text, true), set_config('secpal.offline_route', $2, true)
                """, confidentialRoute.Revision, confidentialRoute.Route);
            await routing.ExecuteNonQueryAsync(token);
        }
        var reason = (uncertain, matches, late && ticket.Sample is null) switch
        {
            (true, _, _) => "capture-time",
            (_, true, _) => null,
            (_, _, true) => "expired",
            _ => "authority-changed",
        };
        return await StoreAsync(site.IssuedAt, credential, site.Custody, reason);

        async Task<IResult> StoreAsync(DateTime stamp, OfflineMember verified, OfflineGuardCustody? recovery, string? withholding)
        {
            var provenance = new OfflineGuardProvenance(ticket.Installation, ticket.Id, ticket.Policy, capture.Method ?? "fido2-uv",
                ticket.CredentialFingerprint, FromEpoch(capture.CaptureEarliest), FromEpoch(capture.CaptureLatest),
                FromEpoch(capture.ProofLatest), Convert.ToHexStringLower(payloadHash), Convert.ToBase64String(submission.Payload),
                Convert.ToBase64String(submission.Signature), Convert.ToBase64String(certificate.PublicKey.ExportSubjectPublicKeyInfo()),
                verified.Badge.HasValue ? null : Convert.ToBase64String(verified.CoseKey))
            {
                WithholdingReason = withholding,
                Authority = new OfflineGuardAuthority(ticket.Admission, ticket.IdentityEpoch,
                    amendment is null ? ticket.AuthorityRevision : changes!.Revision, FromEpoch(ticket.IssuedAt),
                    FromEpoch(EffectiveDeadline(ticket, amendment, changes, confidentialRoute, personal))),
                Custody = recovery,
                SealedArchive = archive,
                ConfidentialRoute = confidentialRoute,
                Amendment = amendment,
                MatterAfter = capture.MatterAfter,
                OriginalMember = capture.OriginalMember,
            };
            var work = new TenantWork(connection, ticket.Tenant, ticket.Membership, ticket.Account, stamp, default, false, [], token)
            {
                WorkEndpoint = ticket.Endpoint,
            };
            if (capture.Duty is { } declaration)
            {
                var dutyResult = await work.StoreOfflineDuty(ticket.Site, declaration, keys, protection, storage,
                    submission.Attachments?.ToArray(), capture.Originals, provenance with
                {
                    Authority = new OfflineGuardAuthority(ticket.Admission, ticket.IdentityEpoch,
                        dutyRevision!, FromEpoch(ticket.IssuedAt), FromEpoch(dutyDeadline!.Value))
                });
                if (dutyResult is IStatusCodeHttpResult { StatusCode: 200 }) await transaction.CommitAsync(token);
                return dutyResult;
            }
            if (capture.Movement is { } movement)
            {
                var authority = ticket.Equipment!;
                var snapshot = await work.EquipmentSnapshot(ticket.Site, authority.Permissions, keys, processing: true);
                // Bind operational label creation to a seal-capable stock grant.
                // Preserve an original with unresolved policy in protected review.
                var stockAction = movement.Stock != null || Equipment.QuantityAction(movement.Kind)
                    || movement.Kind is "receive" or "transfer" or "retire" or "inspect";
                if (stockAction && !ticket.StockEnabled || (stockAction || movement.Seal != null || movement.Personal || movement.Additional != null)
                    && ticket.SealPolicy != movement.Policy)
                    withholding ??= "policy-or-evidence";
                var outcome = await work.BookEquipment(ticket.Site, snapshot, keys, movement, provenance with
                {
                    WithholdingReason = withholding,
                    Authority = new OfflineGuardAuthority(ticket.Admission, ticket.IdentityEpoch, authority.Revision,
                        FromEpoch(ticket.IssuedAt), FromEpoch(authority.ExpiresAt))
                });
                if (outcome is IStatusCodeHttpResult { StatusCode: 200 }) await transaction.CommitAsync(token);
                return outcome;
            }
            var result = amendment is null || archive is not null
                ? await work.RecordGuardEntryAsync(ticket.Site, capture.Record, submission.Attachments?.ToArray(),
                    protection, storage, provenance, capture.Originals)
                : await work.AmendOfflineAsync(ticket.Site, capture.Record, submission.Attachments?.ToArray(), protection, storage,
                    provenance, capture.Originals, changes!.Permissions);
            if (result is not IStatusCodeHttpResult { StatusCode: >= 400 })
            {
                if (archive is not null)
                {
                    await using var finish = connection.Command("SELECT secpal.finish_private_archive()");
                    if (await finish.ExecuteScalarAsync(token) is not true)
                    {
                        return Results.Conflict(new TenantDenial("offline_receipt"));
                    }
                    await transaction.CommitAsync(token);
                    return Results.Ok(new { state = "archived", archive.Approval });
                }
                await transaction.CommitAsync(token);
            }
            if (!submission.ReviewReceipt && result is IValueHttpResult { Value: GuardReceipt { State: "withheld" or "clarification" or "declined" } })
            {
                return Results.Conflict(new TenantDenial("offline_disposition"));
            }
            return result;
        }
    }

    private static long EffectiveDeadline(OfflineGrantTicket ticket, OfflineAmendment? amendment,
        ChangeAuthority? changes, OfflineGuardRoute? route, bool personal)
    {
        var deadline = amendment is null ? ticket.ExpiresAt : changes!.ExpiresAt;
        return route is not null && !personal ? Math.Min(deadline, ticket.Confidential!.ExpiresAt) : deadline;
    }

    private async Task<OfflineMember?> HistoricalCredentialAsync(NpgsqlConnection connection, OfflineGrantTicket ticket, CancellationToken token)
    {
        if (ticket.StaticNfcCredential is { } badge)
        {
            await using var author = connection.Command("SELECT secpal.work_offline_nfc_author($1, $2, $3, $4)",
                settings.Origin, ticket.Tenant, ticket.Membership, badge);
            return await author.ExecuteScalarAsync(token) is Guid account && account == ticket.Account
                ? new OfflineMember(account, ticket.Membership, ticket.IdentityEpoch, badge.ToByteArray(bigEndian: true),
                    [], 0, default, ticket.AuthorityRevision, badge) : null;
        }

        await using var command = connection.Command("""
            SELECT id, public_key FROM secpal.identity_credential
            WHERE account_id = $1 AND account_kind = 'user' AND NOT backup_eligible AND encode(sha256(id), 'hex') = $2
            """, ticket.Account, ticket.CredentialFingerprint);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new OfflineMember(ticket.Account, ticket.Membership, ticket.IdentityEpoch,
            row.GetFieldValue<byte[]>(0), row.GetFieldValue<byte[]>(1), 0, default, ticket.AuthorityRevision) : null;
    }

    private static bool MayManage(long permissions, string kind, bool personal = false)
    {
        var required = (long)TenantPermission.ManageGuardMatters | (kind switch
        {
            "opened" => Write,
            "linked" when personal => WriteConfidential | (long)TenantPermission.ReadConfidentialGuardEntry,
            _ when personal => (long)TenantPermission.ReadConfidentialGuardEntry,
            "linked" => Write | Read,
            _ => Read,
        });
        return (permissions & required) == required;
    }

    private static bool ValidMatter(OfflineGrantTicket ticket, OfflineCapture capture, ConfirmedTarget? target, bool hasUploads)
    {
        var op = capture.Amendment!;
        var record = capture.Record;
        var personal = record.Confidential == true && op.Kind != "opened";
        if ((personal ? ticket.PrivateMatters : ticket.Matters) is not { } authority || capture.CaptureLatest >= authority.ExpiresAt
            || !MayManage(authority.Permissions, op.Kind, personal) || record.Confidential is null || record.MatterId.HasValue
            || record.OpenMatter || op.MatterId.HasValue || !personal && capture.OriginalMember.HasValue
            || record.Confidential == false && (record.Route is not null || record.ExpectedRecipient.HasValue)
            || record.RequestId.Version != 4 || op.EntryId == Guid.Empty || op.ExpectedVersion == Guid.Empty
            || record.Content?.IsValid() != true || !GuardInput.Timestamp(record.CapturedAt, out _)
            || !GuardInput.Timestamp(record.OccurredAt, out _)) return false;
        if (op.Kind is "opened" or "linked")
        {
            if (op.Reason is not null) return false;
        }
        else if (hasUploads || !GuardInput.Text(op.Reason, 2000, false) || !string.IsNullOrEmpty(record.Content.Notes)
            || record.Content.Answers.ValueKind != JsonValueKind.Object || record.Content.Answers.EnumerateObject().Any())
            return false;

        if (op.Kind == "opened")
            return capture.Target is null && capture.MatterAfter is null
                && op.EntryId == record.RequestId && op.ExpectedVersion == record.RequestId;
        if (record.RequestId == op.EntryId || record.RequestId == op.ExpectedVersion) return false;
        if (personal)
        {
            if (record.Route != "matter" || record.ExpectedRecipient != ticket.Membership
                || capture.RouteRevision != op.ExpectedVersion || target is not { Matter: true, OriginalMember: not null }
                || target.Grant != ticket.Id || target.Recipient != ticket.Membership || capture.OriginalMember != target.OriginalMember)
                return false;
            return capture.MatterAfter is Guid previous
                ? previous.Version == 4 && previous != record.RequestId && (target.Entry == Guid.Empty || target.Entry == op.EntryId)
                : target.Entry == op.EntryId && target.Version == op.ExpectedVersion;
        }
        // A signed local predecessor is checked against accepted evidence under the tenant lock.
        if (capture.MatterAfter is Guid after)
            return capture.Target is null && after.Version == 4 && after != record.RequestId;
        return target is { Matter: true, Recipient: null, OriginalMember: null }
            && (target.Grant, target.Entry, target.Version) == (ticket.Id, op.EntryId, op.ExpectedVersion);
    }

    private static bool ValidCapture(OfflineGrantTicket ticket, OfflineCapture capture) =>
        (capture.Grant, capture.Installation, capture.Endpoint, capture.Tenant, capture.Site, capture.Policy, capture.Membership)
            == (ticket.Id, ticket.Installation, ticket.Endpoint, ticket.Tenant, ticket.Site, ticket.Policy, ticket.Membership)
        && capture.CredentialFingerprint == ticket.CredentialFingerprint
        && capture.Record is not null
        && (ticket.Duty?.Change == null || capture.Duty?.Change != null)
        && (capture.Duty is { } declaration
            ? ticket.Sample != null && ticket.Duty is { } duty
                && capture.Record.Confidential == false && capture.Movement == null && capture.Amendment == null
                && (capture.Originals == null || capture.Originals is { Length: > 0 } photos
                    && !declaration.IsNotice && declaration.Change == null && ticket.Attachments && photos.All(p => p is { Source: "captured", Type: "image/jpeg" }))
                && capture.RouteRevision == null && capture.MatterAfter == null
                && capture.Target == null && capture.OriginalMember == null
                && declaration.Valid(duty, capture.Record.RequestId, capture.CaptureLatest)
            : capture.Movement is { } movement
            ? ticket.Sample != null && ticket.Equipment is { } stock && capture.CaptureLatest < stock.ExpiresAt
                && movement.Kind is not ("decline" or "resolve") && movement.Seal?.Action != "resolve"
                && capture.Record.RequestId == movement.Id && movement.Id.Version == 4 && capture.Record.Confidential == false
                && capture.Amendment == null && capture.Originals == null && capture.RouteRevision == null
                && (stock.Permissions & (long)Equipment.Required(movement)) == (long)Equipment.Required(movement)
            : capture.Amendment is not null && capture.Record.Confidential == true
            ? capture.Amendment.Kind switch
            {
                "opened" => ticket.Confidential is not null && ticket.Matters is not null,
                "linked" or "closed" or "reopened" => ticket.PrivateMatters is not null,
                _ => ticket.PrivateChanges is not null,
            } : (ticket.Permissions & (capture.Amendment is null || capture.Amendment.Kind == "opened" ? Write : Read)) != 0)
        && capture.ProofEarliest >= ticket.IssuedAt && capture.ProofLatest >= capture.ProofEarliest
        && capture.CaptureEarliest >= capture.ProofEarliest && capture.CaptureLatest >= capture.ProofLatest
        && capture.CaptureLatest < ticket.ExpiresAt && capture.CaptureLatest >= capture.CaptureEarliest
        && (ticket.Sample is { } sample
            ? sample.Kind == DateTimeKind.Utc && Epoch(sample) == ticket.IssuedAt
                && capture.Timing?.Matches(ticket.IssuedAt, ticket.ExpiresAt, capture.ProofEarliest, capture.ProofLatest,
                    capture.CaptureEarliest, capture.CaptureLatest) == true
            : capture.Timing is null && capture.CaptureLatest - capture.CaptureEarliest == capture.ProofLatest - capture.ProofEarliest)
        && (ticket.StaticNfcCredential is { } badge
            ? capture.Method == WorkNfcIdentifier.Method && ticket.Sample.HasValue
                && ticket.CredentialFingerprint == WorkNfcIdentifier.Fingerprint(badge)
                && capture.Nonce is null or { Length: 0 } && capture.ClientDataJson is null or { Length: 0 }
                && capture.AuthenticatorData is null or { Length: 0 } && capture.AssertionSignature is null or { Length: 0 }
                && capture.UserHandle is null or { Length: 0 }
            : capture.Method is null && capture.Nonce is { Length: 32 } && capture.ClientDataJson is { Length: > 0 and <= 1024 }
                && capture.AuthenticatorData is { Length: 37 } && capture.AuthenticatorData[32] == 5
                && capture.AssertionSignature is { Length: >= 8 and <= 72 } && capture.UserHandle is { Length: 16 });

    private async Task<bool> VerifyProofAsync(OfflineGrantTicket ticket, OfflineCapture capture, OfflineMember person, CancellationToken token)
    {
        // The signed endpoint envelope and the protected grant attest only
        // presentation. Never treat a missing FIDO assertion as a badge.
        if (person.Badge is { } badge)
            return ticket.StaticNfcCredential == badge && capture.Method == WorkNfcIdentifier.Method
                && person.Fingerprint == ticket.CredentialFingerprint;
        if (ticket.StaticNfcCredential.HasValue || capture.Method is not null) return false;

        var options = AssertionOptions.FromJson(passkeys.CreateTenantHardwareAssertion([person.Credential]));
        var context = Encoding.UTF8.GetBytes($"SecPal WORK offline assertion v1\n{ticket.Id:D}\n");
        options.Challenge = SHA256.HashData([.. context, .. capture.Nonce]);
        var assertion = new AuthenticatorAssertionRawResponse
        {
            Id = WebEncoders.Base64UrlEncode(person.Credential),
            RawId = person.Credential,
            Type = PublicKeyCredentialType.PublicKey,
            ClientExtensionResults = new(),
            Response = new AuthenticatorAssertionRawResponse.AssertionResponse
            {
                ClientDataJson = capture.ClientDataJson,
                AuthenticatorData = capture.AuthenticatorData,
                Signature = capture.AssertionSignature,
                UserHandle = capture.UserHandle,
            },
        };
        // This is a proof from a previously established offline session. The
        // same assertion can support several records or arrive out of order.
        // It must never advance or reset the ordinary online sign-in counter.
        return await passkeys.VerifyLoginAsync(assertion, options.ToJson(), person.Account, person.CoseKey, 0, token) is not null;
    }

    private static byte[]? OfflinePublicKey(byte[] cose)
    {
        try
        {
            var credential = new CredentialPublicKey(cose);
            if (!credential.IsSameAlg(COSE.Algorithm.ES256))
            {
                return null;
            }
            using var key = credential.CreateECDsa();
            return key.ExportSubjectPublicKeyInfo();
        }
        catch (Exception exception) when (exception is Fido2VerificationException or InvalidOperationException
            or CryptographicException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    private async Task<OfflineSite?> LockedSiteAsync(NpgsqlConnection connection, byte[] hash, Guid endpoint, CancellationToken token)
    {
        var before = await SiteAsync(connection, hash, token);
        if (before is null || before.Endpoint != endpoint)
        {
            return null;
        }
        await TenantStore.LockAsync(connection, "tenant", before.Tenant.ToByteArray(bigEndian: true), token);
        var after = await SiteAsync(connection, hash, token);
        return after?.Tenant == before.Tenant && after.Endpoint == endpoint ? after : null;
    }

    private async Task<OfflineSite?> SiteAsync(NpgsqlConnection connection, byte[] hash, CancellationToken token)
    {
        await using var command = connection.Command("SELECT * FROM secpal.work_offline_site($1, $2)", settings.Origin, hash);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new OfflineSite(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3),
            row.GetGuid(4), row.GetGuid(5), row.GetDateTime(6), row.GetDateTime(7), row.GetString(8), row.GetString(9)) : null;
    }

    private async Task<OfflineSite?> RecoverySiteAsync(NpgsqlConnection connection, byte[] hash, OfflineGrantTicket ticket, CancellationToken token)
    {
        await using var command = connection.Command("SELECT * FROM secpal.guard_offline_recovery($1, $2, $3, $4)",
            settings.Origin, hash, ticket.Tenant, ticket.Site);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new OfflineSite(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3),
            row.GetGuid(4), row.GetGuid(5), row.GetDateTime(6), row.GetDateTime(7), row.GetString(8), row.GetString(9),
            new(row.GetGuid(10), row.GetGuid(11), GuardInput.Instant(row.GetDateTime(12)))) : null;
    }

    private static bool CanWriteConfidential(OfflineMember member) => (member.Permissions & WriteConfidential) == WriteConfidential;

    private static async Task<OfflineRouteOption[]> ConfidentialRoutesAsync(NpgsqlConnection connection, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT revision, route, recipient, name FROM secpal.work_offline_confidential_routes() ORDER BY route DESC
            """);
        return await TenantStore.ReadAsync(command, row => new OfflineRouteOption(row.GetGuid(0),
            new(row.GetString(1), row.GetGuid(2), row.GetString(3))), token);
    }

    private async Task<OfflineMember[]> PeopleAsync(NpgsqlConnection connection, byte[] hash, Guid? membership, string? fingerprint,
        CancellationToken token, bool confidential = false, bool changes = false, bool matters = false, bool equipment = false, bool stock = false, bool duty = false, bool sharing = false, bool notice = false, string purpose = "shared")
    {
        await using var command = duty ? connection.Command("""
            SELECT * FROM secpal.work_offline_duty_people($1, $2, $5, $6, $7, $8) WHERE
                ($3::uuid IS NULL OR membership_id = $3) AND ($4::text IS NULL OR encode(sha256(credential_id), 'hex') = $4)
            LIMIT 129
            """, settings.Origin, hash, PersonnelInput.Db(membership), PersonnelInput.Db(fingerprint), sharing, stock, notice, purpose)
            : connection.Command("""
            SELECT * FROM secpal.work_offline_people($1, $2, $5, $6, $7, $8, $9) WHERE
                ($3::uuid IS NULL OR membership_id = $3) AND ($4::text IS NULL OR encode(sha256(credential_id), 'hex') = $4)
            LIMIT 129
            """, settings.Origin, hash, PersonnelInput.Db(membership), PersonnelInput.Db(fingerprint), confidential, changes, matters, equipment, stock);
        return await TenantStore.ReadAsync(command, row => new OfflineMember(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
            row.GetFieldValue<byte[]>(3), row.IsDBNull(4) ? [] : row.GetFieldValue<byte[]>(4),
            row.GetInt64(5), row.GetDateTime(6), row.GetString(7),
            row.IsDBNull(4) ? new Guid(row.GetFieldValue<byte[]>(3), bigEndian: true) : null), token);
    }

    private async Task SetContextAsync(NpgsqlConnection connection, byte[] hash, OfflineSite site, Guid? membership, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT set_config('secpal.offline_origin', $1, true), set_config('secpal.offline_certificate', encode($2, 'hex'), true),
                set_config('secpal.offline_policy', $3::uuid::text, true), set_config('secpal.offline_member', $4, true)
            """, settings.Origin, hash, site.Policy, membership?.ToString("D") ?? "");
        await command.ExecuteNonQueryAsync(token);
    }

    private static long Epoch(DateTime time) => new DateTimeOffset(time).ToUnixTimeMilliseconds();
    private static string FromEpoch(long time) => GuardInput.Instant(DateTimeOffset.FromUnixTimeMilliseconds(time).UtcDateTime);
}
#endif
