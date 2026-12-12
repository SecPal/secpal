// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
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
    long Permissions, DateTime ExpiresAt, string AuthorityRevision)
{
    internal string Fingerprint => Convert.ToHexStringLower(SHA256.HashData(Credential));
}

internal sealed record OfflineNfcMember(Guid Account, Guid Membership, Guid Epoch, Guid Credential, string ProtectedIdentifier,
    long Permissions, DateTime ExpiresAt, string AuthorityRevision, Guid Policy);

internal sealed record OfflineGrantTicket(Guid Id, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy,
    Guid Admission, Guid Account, Guid Membership, Guid IdentityEpoch, string CredentialFingerprint,
    long IssuedAt, long ExpiresAt, long Permissions, string AuthorityRevision, bool Attachments = false,
    OfflineConfidentialAuthority? Confidential = null, Guid? StaticNfcCredential = null, Guid? StaticNfcPolicy = null);

internal sealed record OfflineConfidentialAuthority(Guid Revision, string AuthorRevision, long ExpiresAt, Guid? Primary, Guid? Alternate)
{
    internal bool Allows(OfflineGuardRoute route) => route.Revision == Revision
        && (route.Route == "primary" && route.Recipient == Primary
            || route.Route == "alternate" && route.Recipient == Alternate);
}

internal sealed record OfflineConfidentialOptions(Guid Revision, long ExpiresAt, GuardRouteChoice[] Routes, string Authority);
internal sealed record OfflineRouteOption(Guid Revision, GuardRouteChoice Choice);

internal sealed record OfflineCredentialGrant(Guid Id, Guid Membership, byte[] Credential, byte[] PublicKey,
    byte[] UserHandle, long ExpiresAt, bool CanRead, bool CanWrite, string Ticket, OfflineConfidentialOptions? Confidential = null,
    OfflineNfcSelector? StaticNfc = null);
internal sealed record OfflineGrantResponse(Guid Id, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy, string SiteName, string TimeZone, string RpId,
    long IssuedAt, long ExpiresAt, OfflineCredentialGrant[] Credentials, OfflineGuardSnapshot Logbook, bool Attachments);

internal sealed record OfflineCapture(Guid Grant, Guid Installation, Guid Endpoint, Guid Tenant, Guid Site, Guid Policy, Guid Membership,
    string CredentialFingerprint, long ProofEarliest, long ProofLatest,
    long CaptureEarliest, long CaptureLatest, byte[] Nonce, byte[] ClientDataJson, byte[] AuthenticatorData,
    byte[] AssertionSignature, byte[] UserHandle, GuardRecord Record, OfflineGuardOriginal[]? Originals = null,
    Guid? RouteRevision = null, string? Method = null);
internal sealed record OfflineSubmission(string Ticket, byte[] Payload, byte[] Signature, bool ReviewReceipt = false,
    GuardAttachmentInput[]? Attachments = null, Guid? Archive = null);
internal sealed record PrivateProbe(string Ticket, byte[] Digest, byte[] Signature, Guid Request, Guid Recipient, bool Register);
internal sealed record PrivateReceipt(string State, Guid? Approval, GuardSealedArchive? Decision);

internal sealed class WorkOffline(NpgsqlDataSource dataSource, IdentitySettings settings, WorkEndpointStore endpoints,
    IDataProtectionProvider keys, Passkeys passkeys, WorkNfcIdentifier nfcIdentifiers, GuardAttachmentProtection protection, GuardAttachmentStorage storage)
{
    private const int MaxCredentials = 128;
    private const long Write = (long)TenantPermission.CreateGuardEntry;
    private const long Read = (long)TenantPermission.ReadGuardLog;
    private const long WriteConfidential = Write | (long)TenantPermission.CreateConfidentialGuardEntry;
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
        group.MapGet("/grant", (HttpContext http, WorkOffline offline, bool attachments = false, bool confidential = false) =>
            offline.GrantAsync(http.Connection.ClientCertificate, attachments, confidential, http.RequestAborted)).ExcludeFromDescription();
        group.MapPost("/receipt", (HttpContext http, WorkOffline offline, PrivateProbe probe) =>
            offline.ProbeAsync(http.Connection.ClientCertificate, probe, http.RequestAborted))
            .WithMetadata(new RequestSizeLimitAttribute(8192)).ExcludeFromDescription();
        group.MapPost("/submit", async (HttpContext http, WorkOffline offline) =>
        {
            // A request without an endpoint certificate cannot allocate an upload body.
            if (http.Connection.ClientCertificate is not { } certificate)
            {
                return Results.Unauthorized();
            }
            if (!http.Request.HasJsonContentType())
            {
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            }
            OfflineSubmission? submission;
            try
            {
                submission = await http.Request.ReadFromJsonAsync<OfflineSubmission>(http.RequestAborted);
            }
            catch (JsonException)
            {
                return Results.BadRequest();
            }
            if (submission is null)
            {
                return Results.BadRequest();
            }
            try
            {
                return await offline.SubmitAsync(certificate, submission, http.RequestAborted);
            }
            finally
            {
                foreach (var upload in submission.Attachments ?? [])
                {
                    if (upload?.Bytes is { } bytes)
                    {
                        CryptographicOperations.ZeroMemory(bytes);
                    }
                }
            }
        }).WithMetadata(new RequestSizeLimitAttribute(GuardAttachmentLimits.UploadBytes)).ExcludeFromDescription();
    }

    private async Task<IResult> GrantAsync(X509Certificate2? certificate, bool attachments, bool confidential, CancellationToken token)
    {
        if (certificate is null)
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

        var people = await PeopleAsync(connection, hash, null, null, token);
        var badges = await NfcPeopleAsync(connection, hash, null, null, token);
        if (people.Length + badges.Length > MaxCredentials)
        {
            return Results.Conflict(new TenantDenial("offline_roster_limit"));
        }

        attachments = attachments && storage.Available && GuardAttachmentValidation.Available;
        await SetContextAsync(connection, hash, site, null, token);
        var confidentialPeople = confidential
            ? await PeopleAsync(connection, hash, null, null, token, confidential: true) : [];
        var routes = confidentialPeople.Any(CanWriteConfidential) ? await ConfidentialRoutesAsync(connection, token) : [];
        const int limit = 524_000;
        var encoded = await EncodeGrantAsync(connection, site, people, badges, confidentialPeople, routes, attachments, token);
        if (encoded.Length > limit && routes.Length > 0)
        {
            // Reissue ordinary tickets in the same locked context. Dropping only
            // the catalog would leave private authority inside protected tickets.
            encoded = await EncodeGrantAsync(connection, site, people, badges, [], [], attachments, token);
        }
        return encoded.Length <= limit ? Results.Bytes(encoded, "application/json")
            : Results.Conflict(new TenantDenial("offline_snapshot_limit"));
    }

    private async Task<byte[]> EncodeGrantAsync(NpgsqlConnection connection, OfflineSite site, OfflineMember[] people,
        OfflineNfcMember[] badges, OfflineMember[] confidentialPeople, OfflineRouteOption[] routes, bool attachments, CancellationToken token)
    {
        var credentials = new List<OfflineCredentialGrant>(people.Length + badges.Length);
        var grantId = Guid.NewGuid();
        foreach (var member in people)
        {
            if (OfflinePublicKey(member.CoseKey) is not { } publicKey || member.ExpiresAt <= site.IssuedAt)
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
                    site.Installation, site.Endpoint, site.Tenant, site.Site, site.Policy, site.Admission,
                    member.Account, member.Membership, member.Epoch, member.Fingerprint, member.AuthorityRevision,
                    confidentialAuthority.AuthorRevision, revision,
                });
                options = new(revision, until, named, Convert.ToHexStringLower(SHA256.HashData(binding)));
            }
            var ticket = new OfflineGrantTicket(grantId, site.Installation, site.Endpoint, site.Tenant, site.Site,
                site.Policy, site.Admission, member.Account, member.Membership, member.Epoch, member.Fingerprint,
                Epoch(site.IssuedAt), Epoch(expires), member.Permissions, member.AuthorityRevision, attachments, confidentialAuthority);
            credentials.Add(new OfflineCredentialGrant(ticket.Id, member.Membership, member.Credential, publicKey,
                member.Account.ToByteArray(), ticket.ExpiresAt, (member.Permissions & Read) != 0, (member.Permissions & Write) != 0,
                TicketProtector.Protect(JsonSerializer.Serialize(ticket, GuardInput.Json)), options));
        }

        foreach (var member in badges)
        {
            var expires = member.ExpiresAt < site.ExpiresAt ? member.ExpiresAt : site.ExpiresAt;
            if (expires <= site.IssuedAt)
            {
                continue;
            }

            var ticket = new OfflineGrantTicket(grantId, site.Installation, site.Endpoint, site.Tenant, site.Site,
                site.Policy, site.Admission, member.Account, member.Membership, member.Epoch,
                WorkNfcIdentifier.Fingerprint(member.Credential), Epoch(site.IssuedAt), Epoch(expires), member.Permissions,
                member.AuthorityRevision, attachments, StaticNfcCredential: member.Credential, StaticNfcPolicy: member.Policy);
            credentials.Add(new OfflineCredentialGrant(ticket.Id, member.Membership, member.Credential.ToByteArray(bigEndian: true), [], [],
                ticket.ExpiresAt, (member.Permissions & Read) != 0, (member.Permissions & Write) != 0,
                TicketProtector.Protect(JsonSerializer.Serialize(ticket, GuardInput.Json)),
                StaticNfc: nfcIdentifiers.OfflineSelector(site.Tenant, member.Credential, member.ProtectedIdentifier, member.AuthorityRevision)));
        }

        var work = new TenantWork(connection, site.Tenant, Guid.Empty, Guid.Empty, site.IssuedAt, default, false, [], token);
        var snapshot = await work.OfflineGuardSnapshotAsync(site.Site, credentials.Any(c => c.CanRead), credentials.Any(c => c.CanWrite),
            attachments, credentials.Any(c => c.Confidential is not null));
        var grant = new OfflineGrantResponse(grantId, site.Installation, site.Endpoint, site.Tenant, site.Site, site.Policy, site.Name, site.TimeZone, settings.RpId,
            Epoch(site.IssuedAt), Epoch(site.ExpiresAt), credentials.ToArray(), snapshot, attachments);
        return JsonSerializer.SerializeToUtf8Bytes(grant, GuardInput.Json);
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
        if (ticket?.Confidential is not { } allowed || probe.Recipient == Guid.Empty
            || probe.Recipient != allowed.Primary && probe.Recipient != allowed.Alternate)
        {
            return Results.Unauthorized();
        }

        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var transaction = await connection.BeginTransactionAsync(token);
        await connection.LockLifecycleAsync(token, shared: true);
        await TenantStore.LockAsync(connection, "tenant", ticket.Tenant.ToByteArray(bigEndian: true), token);
        var receipt = await ReceiptAsync(connection, certificate.GetCertHash(HashAlgorithmName.SHA256), ticket,
            probe.Request, probe.Recipient, probe.Digest, probe.Signature, probe.Register, token);
        if (receipt is null)
        {
            return Results.Unauthorized();
        }
        await transaction.CommitAsync(token);
        return Results.Ok(new { receipt.State, receipt.Approval, probe.Request, probe.Digest });
    }

    private async Task<PrivateReceipt?> ReceiptAsync(NpgsqlConnection connection, byte[] certificate, OfflineGrantTicket ticket,
        Guid request, Guid recipient, byte[] digest, byte[] signature, bool register, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT * FROM secpal.private_receipt($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
            """, settings.Origin, certificate, ticket.Tenant, ticket.Site, ticket.Endpoint, ticket.Membership, recipient,
            request, ticket.Id, Convert.ToHexStringLower(digest), Convert.ToBase64String(signature), register);
        await using var row = await command.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token))
        {
            return null;
        }
        var decision = row.IsDBNull(1) ? null : new GuardSealedArchive(row.GetGuid(1), row.GetGuid(2),
            GuardInput.Instant(row.GetDateTime(3)), row.GetString(4));
        return new(row.GetString(0), decision?.Approval, decision);
    }

    private async Task<IResult> SubmitAsync(X509Certificate2 certificate, OfflineSubmission submission, CancellationToken token)
    {
        if (submission.Ticket is not { Length: > 0 and <= 4096 } || submission.Signature is not { Length: >= 8 and <= 72 }
            || submission.Payload is not { Length: > 0 and <= 65_536 })
        {
            return Results.BadRequest();
        }

        OfflineGrantTicket? ticket;
        OfflineCapture? capture;
        var payloadHash = SHA256.HashData(submission.Payload);
        try
        {
            using var publicKey = certificate.GetECDsaPublicKey();
            if (publicKey?.VerifyHash(payloadHash, submission.Signature, DSASignatureFormat.Rfc3279DerSequence) != true)
            {
                return Results.Unauthorized();
            }
            ticket = JsonSerializer.Deserialize<OfflineGrantTicket>(TicketProtector.Unprotect(submission.Ticket), GuardInput.Json);
            capture = JsonSerializer.Deserialize<OfflineCapture>(submission.Payload, GuardInput.Json);
        }
        catch (Exception exception) when (exception is CryptographicException or JsonException or FormatException)
        {
            return Results.BadRequest();
        }

        if (ticket is null || capture is null || !ValidCapture(ticket, capture)
            || (capture.Originals?.Length ?? 0) != (submission.Attachments?.Length ?? 0)
            || capture.Originals is { Length: > 0 } && !ticket.Attachments)
        {
            return Results.BadRequest();
        }
        OfflineGuardRoute? confidentialRoute = null;
        if (capture.Record.Confidential == true)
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
        GuardSealedArchive? archive = null;
        if (confidentialRoute is not null)
        {
            var receipt = await ReceiptAsync(connection, hash, ticket, capture.Record.RequestId, confidentialRoute.Recipient,
                payloadHash, submission.Signature, false, token);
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
                return await StoreAsync(stamp, Convert.ToBase64String(historical.CoseKey), null, null);
            }
        }
        var site = qualification.Endpoint?.Id == ticket.Endpoint ? await SiteAsync(connection, hash, token) : null;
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

        var current = false;
        string? personalPublicKey = null;
        if (ticket.StaticNfcCredential is { } badge)
        {
            var badges = site.Custody is null ? await NfcPeopleAsync(connection, hash, ticket.Membership, badge, token) : [];
            current = badges is [var member] && member.Account == ticket.Account && member.Epoch == ticket.IdentityEpoch
                && (member.Permissions & Write) != 0 && member.AuthorityRevision == ticket.AuthorityRevision
                && member.Policy == ticket.StaticNfcPolicy;
            if (!current && !await IsHistoricalNfcCredentialAsync(connection, ticket, badge, token))
            {
                return Results.BadRequest();
            }
        }
        else
        {
            var people = site.Custody is null ? await PeopleAsync(connection, hash, ticket.Membership, ticket.CredentialFingerprint, token) : [];
            current = people is [var person] && person.Account == ticket.Account && person.Epoch == ticket.IdentityEpoch
                && (person.Permissions & Write) != 0 && person.AuthorityRevision == ticket.AuthorityRevision;
            var credential = people.SingleOrDefault() ?? await HistoricalCredentialAsync(connection, ticket, token);
            if (credential is null || credential.Account != ticket.Account || !await VerifyProofAsync(ticket, capture, credential, token))
            {
                return Results.BadRequest();
            }
            personalPublicKey = Convert.ToBase64String(credential.CoseKey);
        }
        current = current && site.Policy == ticket.Policy && site.Admission == ticket.Admission;

        await SetContextAsync(connection, hash, site, ticket.Membership, token);
        await using var custody = connection.Command("""
            SELECT set_config('secpal.offline_custody_site', $1::uuid::text, true),
                set_config('secpal.offline_custodian_author', $2::uuid::text, true),
                set_config('secpal.offline_custody_recovery', $3, true)
            """, ticket.Site, ticket.Membership, site.Custody?.Approval.ToString("D") ?? "");
        await custody.ExecuteNonQueryAsync(token);
        var received = Epoch(site.IssuedAt);
        var uncertain = capture.CaptureLatest > received || !GuardInput.Timestamp(capture.Record.CapturedAt, out var wall)
            || wall.ToUnixTimeMilliseconds() < capture.CaptureEarliest - 300_000
            || wall.ToUnixTimeMilliseconds() > capture.CaptureLatest + 300_000;
        if (confidentialRoute is not null)
        {
            var author = ticket.Confidential!;
            var currentAuthor = await PeopleAsync(connection, hash, ticket.Membership, ticket.CredentialFingerprint, token, confidential: true);
            if (!current || uncertain || received >= author.ExpiresAt || currentAuthor is not [var eligible]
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
        return await StoreAsync(site.IssuedAt, personalPublicKey, site.Custody,
            !current ? "authority-changed" : received >= ticket.ExpiresAt ? "expired" : uncertain ? "capture-time" : null);

        async Task<IResult> StoreAsync(DateTime stamp, string? verifiedKey, OfflineGuardCustody? recovery, string? withholding)
        {
            var provenance = new OfflineGuardProvenance(ticket.Installation, ticket.Id, ticket.Policy, capture.Method ?? "fido2-uv",
                ticket.CredentialFingerprint, FromEpoch(capture.CaptureEarliest), FromEpoch(capture.CaptureLatest),
                FromEpoch(capture.ProofLatest), Convert.ToHexStringLower(payloadHash), Convert.ToBase64String(submission.Payload),
                Convert.ToBase64String(submission.Signature), Convert.ToBase64String(certificate.PublicKey.ExportSubjectPublicKeyInfo()),
                verifiedKey)
            {
                WithholdingReason = withholding,
                Authority = new OfflineGuardAuthority(ticket.Admission, ticket.IdentityEpoch, ticket.AuthorityRevision,
                    FromEpoch(ticket.IssuedAt), FromEpoch(ticket.ExpiresAt)),
                Custody = recovery,
                SealedArchive = archive,
                ConfidentialRoute = confidentialRoute,
            };
            var work = new TenantWork(connection, ticket.Tenant, ticket.Membership, ticket.Account, stamp, default, false, [], token)
            {
                WorkEndpoint = ticket.Endpoint,
            };
            var result = await work.RecordGuardEntryAsync(ticket.Site, capture.Record, submission.Attachments,
                protection, storage, provenance, capture.Originals);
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

    private static async Task<OfflineMember?> HistoricalCredentialAsync(NpgsqlConnection connection, OfflineGrantTicket ticket, CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT id, public_key FROM secpal.identity_credential
            WHERE account_id = $1 AND account_kind = 'user' AND NOT backup_eligible AND encode(sha256(id), 'hex') = $2
            """, ticket.Account, ticket.CredentialFingerprint);
        await using var row = await command.ExecuteReaderAsync(token);
        return await row.ReadAsync(token) ? new OfflineMember(ticket.Account, ticket.Membership, ticket.IdentityEpoch,
            row.GetFieldValue<byte[]>(0), row.GetFieldValue<byte[]>(1), 0, default, ticket.AuthorityRevision) : null;
    }

    private static bool ValidCapture(OfflineGrantTicket ticket, OfflineCapture capture) =>
        (capture.Grant, capture.Installation, capture.Endpoint, capture.Tenant, capture.Site, capture.Policy, capture.Membership)
            == (ticket.Id, ticket.Installation, ticket.Endpoint, ticket.Tenant, ticket.Site, ticket.Policy, ticket.Membership)
        && capture.CredentialFingerprint == ticket.CredentialFingerprint
        && (ticket.Permissions & Write) != 0 && capture.Record is not null
        && capture.ProofEarliest >= ticket.IssuedAt && capture.ProofLatest >= capture.ProofEarliest
        && capture.CaptureEarliest >= capture.ProofEarliest && capture.CaptureLatest >= capture.ProofLatest
        && capture.CaptureLatest < ticket.ExpiresAt && capture.CaptureLatest >= capture.CaptureEarliest
        && capture.CaptureLatest - capture.CaptureEarliest == capture.ProofLatest - capture.ProofEarliest
        && (ticket.StaticNfcCredential is { } badge
            ? ticket.StaticNfcPolicy.HasValue && ticket.Confidential is null && capture.Method == WorkNfcIdentifier.Method
                && ticket.CredentialFingerprint == WorkNfcIdentifier.Fingerprint(badge)
                && capture.Nonce is null or { Length: 0 } && capture.ClientDataJson is null or { Length: 0 }
                && capture.AuthenticatorData is null or { Length: 0 } && capture.AssertionSignature is null or { Length: 0 }
                && capture.UserHandle is null or { Length: 0 }
            : ticket.StaticNfcPolicy is null && capture.Method is null
                && capture.Nonce is { Length: 32 } && capture.ClientDataJson is { Length: > 0 and <= 1024 }
                && capture.AuthenticatorData is { Length: 37 } && capture.AuthenticatorData[32] == 5
                && capture.AssertionSignature is { Length: >= 8 and <= 72 } && capture.UserHandle is { Length: 16 });

    private async Task<bool> VerifyProofAsync(OfflineGrantTicket ticket, OfflineCapture capture, OfflineMember person, CancellationToken token)
    {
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
        CancellationToken token, bool confidential = false)
    {
        await using var command = connection.Command("""
            SELECT * FROM secpal.work_offline_people($1, $2, $5) WHERE
                ($3::uuid IS NULL OR membership_id = $3) AND ($4::text IS NULL OR encode(sha256(credential_id), 'hex') = $4)
            LIMIT 129
            """, settings.Origin, hash, PersonnelInput.Db(membership), PersonnelInput.Db(fingerprint), confidential);
        return await TenantStore.ReadAsync(command, row => new OfflineMember(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
            row.GetFieldValue<byte[]>(3), row.GetFieldValue<byte[]>(4), row.GetInt64(5), row.GetDateTime(6), row.GetString(7)), token);
    }

    private async Task<OfflineNfcMember[]> NfcPeopleAsync(NpgsqlConnection connection, byte[] hash, Guid? membership, Guid? badge,
        CancellationToken token)
    {
        await using var command = connection.Command("""
            SELECT account_id, membership_id, identity_epoch, credential_id, protected_identifier, permissions, expires_at,
                authority_revision, policy_authority
            FROM secpal.work_offline_nfc_people($1, $2) WHERE
                ($3::uuid IS NULL OR membership_id = $3) AND ($4::uuid IS NULL OR credential_id = $4)
            LIMIT 129
            """, settings.Origin, hash, PersonnelInput.Db(membership), PersonnelInput.Db(badge));
        return await TenantStore.ReadAsync(command, row => new OfflineNfcMember(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2),
            row.GetGuid(3), row.GetString(4), row.GetInt64(5), row.GetDateTime(6), row.GetString(7), row.GetGuid(8)), token);
    }

    private async Task<bool> IsHistoricalNfcCredentialAsync(NpgsqlConnection connection, OfflineGrantTicket ticket, Guid badge,
        CancellationToken token)
    {
        await using var command = connection.Command("SELECT secpal.work_offline_nfc_author($1, $2, $3, $4)",
            settings.Origin, ticket.Tenant, ticket.Membership, badge);
        return await command.ExecuteScalarAsync(token) is Guid account && account == ticket.Account;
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
