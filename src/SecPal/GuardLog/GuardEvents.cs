// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;
using NpgsqlTypes;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private sealed record GuardStream(Guid Id, Guid Book, Guid Category, Guid Template, Guid CreatorAccount, Guid? Recipient,
        Guid Latest, Guid? Matter, string? MatterState, bool Cancelled, bool Held, string Occurred, GuardContent Content, GuardForm Form);

    private sealed record GuardEvidence(Guid Id, long Position, byte[] Nonce, byte[] Leaf, byte[] Root, byte[] Prior,
        byte[] Checkpoint, JsonElement Document, string ActorName);

    private const int GuardReason = 20;
    private const int GuardBody = 21;
    private const int GuardSchema = 22;
    private const string GuardStreamJoin = """
        FROM secpal.guard_entry e JOIN secpal.guard_evidence content
            ON (content.tenant_id, content.site_id, content.entry_id, content.id) = (e.tenant_id, e.site_id, e.id, e.last_change)
        JOIN secpal.guard_evidence original ON (original.tenant_id, original.site_id, original.entry_id, original.position)
            = (e.tenant_id, e.site_id, e.id, 1)
        JOIN secpal.guard_evidence latest
            ON (latest.tenant_id, latest.site_id, latest.entry_id, latest.id) = (e.tenant_id, e.site_id, e.id, e.last_event)
        """;

    internal async Task<IResult> RecordGuardEntryAsync(Guid site, GuardRecord input,
        GuardAttachmentInput[]? uploads = null, GuardAttachmentProtection? protection = null, GuardAttachmentStorage? storage = null,
        OfflineGuardProvenance? offline = null, OfflineGuardOriginal[]? signedOriginals = null)
    {
        if (offline is null && !await CanChangeSiteAsync(site, TenantPermission.ReadSites | TenantPermission.CreateGuardEntry))
        {
            return GuardUnavailable();
        }

        if (offline is null && !await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        if (!(offline is null ? GuardInput.FreshRequest(input.RequestId, now) : input.RequestId.Version == 4)
            || input.Content?.IsValid() != true || input.Confidential is null
            || !GuardInput.Timestamp(input.OccurredAt, out var occurred)
            || input.CapturedAt is not null && !GuardInput.Timestamp(input.CapturedAt, out _)
            || input.OpenMatter && input.MatterId.HasValue)
        {
            return Results.BadRequest();
        }

        var confidentialOffline = offline?.ConfidentialRoute;
        var matterEvent = offline?.Amendment?.Kind is "opened" or "linked";
        if (offline is not null && (WorkEndpoint is null || input.OpenMatter
            || input.MatterId.HasValue || input.CapturedAt is null
            || (input.Confidential == true) != (confidentialOffline is not null)
            || confidentialOffline is not null && (offline.WithholdingReason is not null || offline.Custody is not null
                || (input.Route, input.ExpectedRecipient) != (confidentialOffline.Route, (Guid?)confidentialOffline.Recipient))))
        {
            return Results.BadRequest();
        }

        if (input.Confidential == true && offline is null
            && !await CanChangeSiteAsync(site, TenantPermission.ReadSites | TenantPermission.CreateConfidentialGuardEntry))
        {
            return GuardUnavailable();
        }

        if (input.Content is { } submitted && !ValidGuardAnswersShape(submitted))
        {
            return Results.BadRequest();
        }

        var files = uploads is null ? [] : DescribeGuardUploads(uploads, legacyPdf: offline is not null && LegacyPdfTicket);
        if (files is null || offline is not null && ((signedOriginals?.Length ?? 0) != files.Length
            || files.Where((file, index) => signedOriginals![index]?.Matches(file.Original) != true).Any()))
        {
            return Results.UnprocessableEntity(new TenantDenial("guard_attachment_invalid"));
        }
        var onlineRequest = GuardRequestDocument(input, files);
        var request = offline is null ? onlineRequest : JsonSerializer.SerializeToElement(
            new { record = onlineRequest, offline.EndpointPayloadDigest }, GuardInput.Json);
        if (await GuardReplayAsync(site, null, input.RequestId, request, offline is not null) is { } replay)
        {
            return replay;
        }

        await using var book = connection.Command("""
            SELECT archived_at IS NULL FROM secpal.guard_book WHERE tenant_id = $1 AND site_id = $2 AND id = $3
            """, tenant, site, input.BookId);
        var bookState = await book.ExecuteScalarAsync(cancellationToken);
        if (bookState is null || offline is null && bookState is not true)
        {
            return GuardUnavailable();
        }

        var template = (await GuardTemplatesAsync(site)).SingleOrDefault(option => option.CategoryId == input.CategoryId && option.Enabled);
        if (confidentialOffline is not null && offline?.SealedArchive is null && (bookState is not true || template?.Version != input.TemplateVersion))
        {
            return Changed();
        }
        if (offline is not null && (offline.SealedArchive is not null || offline.Amendment is not null && !matterEvent || confidentialOffline is null && (bookState is not true || template?.Version != input.TemplateVersion
            || template.ConfidentialDefault)))
        {
            if (offline.SealedArchive is null)
            {
                offline = offline with { WithholdingReason = offline.WithholdingReason ?? "logbook-changed" };
            }
            await using var original = connection.Command("""
                SELECT t.category_id, t.site_id, t.version, t.enabled, t.confidential_default, t.configuration
                FROM secpal.guard_template t JOIN secpal.guard_category c ON (c.tenant_id, c.id) = (t.tenant_id, t.category_id)
                WHERE t.tenant_id = $1 AND t.category_id = $2 AND t.version = $3
                    AND (t.site_id IS NULL OR t.site_id = $4) AND (c.site_id IS NULL OR c.site_id = $4)
                """, tenant, input.CategoryId, input.TemplateVersion, site);
            await using var row = await original.ExecuteReaderAsync(cancellationToken);
            template = await row.ReadAsync(cancellationToken) ? ReadGuardTemplate(row) : null;
        }
        if (template is null || offline is { Amendment: null } && (!template.Enabled || confidentialOffline is null && template.ConfidentialDefault))
        {
            return GuardUnavailable();
        }

        if (template.Version != input.TemplateVersion)
        {
            return Changed();
        }

        if ((offline?.Amendment is null || matterEvent) && !template.Form.Accepts(input.Content.Answers))
        {
            return Results.BadRequest();
        }
        if ((offline?.Amendment is null || matterEvent) && template.Form.AttachmentsRequired && files.Length == 0)
        {
            return Results.UnprocessableEntity(new TenantDenial("guard_attachment_required"));
        }

        await using var rule = connection.Command("SELECT secpal.guard_retention_days($1, $2, $3)", tenant, site, input.CategoryId);
        if (await rule.ExecuteScalarAsync(cancellationToken) is not int)
        {
            if (offline is null || confidentialOffline is not null)
            {
                return Results.Json(new TenantDenial("guard_retention"), statusCode: StatusCodes.Status409Conflict);
            }
            offline = offline with { WithholdingReason = offline.WithholdingReason ?? "logbook-changed" };
        }

        var access = offline is null ? await GuardPermissionsAsync(site) : 0;
        if ((input.OpenMatter || input.MatterId.HasValue) && !Allows(access, TenantPermission.ManageGuardMatters))
        {
            return GuardUnavailable();
        }

        GuardStream? parent = null;
        if (input.MatterId is { } related)
        {
            parent = await ReadGuardStreamAsync(site, related, access);
            if (parent?.MatterState is null || (parent.Recipient.HasValue != input.Confidential))
            {
                return GuardUnavailable();
            }
        }

        Guid? recipient = null;
        if (input.Confidential == true)
        {
            if (parent is not null)
            {
                if (input.Route != "matter" || input.ExpectedRecipient != parent.Recipient)
                {
                    return GuardUnavailable();
                }
            }
            else if (confidentialOffline is null)
            {
                if (input.Route is not ("primary" or "alternate") || input.ExpectedRecipient is null)
                {
                    return Results.BadRequest();
                }

                var routes = await GuardChoicesAsync(site, await GuardRouteCandidatesAsync(site));
                if (!routes.Any(choice => choice.Route == input.Route && choice.MembershipId == input.ExpectedRecipient))
                {
                    return Changed();
                }
            }
            recipient = input.ExpectedRecipient;
        }
        else if (input.Route is not null || input.ExpectedRecipient is not null)
        {
            return Results.BadRequest();
        }

        if (CheckGuardUploads(site, input.RequestId, files, storage) is { } validationError)
        {
            return validationError;
        }

        // Withheld proposals are separate streams, never members of the live cohort.
        var publishMatter = matterEvent && offline is { WithholdingReason: null, SealedArchive: null };
        var opening = publishMatter && offline!.Amendment!.Kind == "opened";
        var entry = opening ? input.RequestId : Guid.NewGuid();
        var version = publishMatter ? input.RequestId : Guid.NewGuid();
        var matterId = publishMatter ? offline!.Amendment!.EntryId : input.OpenMatter ? entry : input.MatterId;
        var state = input.OpenMatter || opening ? "open" : null;
        var review = offline?.WithholdingReason is null ? null : "withheld";
        await using var insert = connection.Command("""
            INSERT INTO secpal.guard_entry (tenant_id, site_id, id, book_id, category_id, template_version,
                creator_membership, recipient_membership, occurred_at, last_event, last_change, last_received, matter_id, matter_state, offline_review)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, $12, $13, $14)
            """, tenant, site, entry, input.BookId, input.CategoryId, input.TemplateVersion, membershipId, PersonnelInput.Db(recipient),
            occurred.UtcDateTime, version, now, PersonnelInput.Db(matterId), PersonnelInput.Db(state), PersonnelInput.Db(review));
        await insert.ExecuteNonQueryAsync(cancellationToken);

        var captured = GuardInput.Timestamp(input.CapturedAt, out var client) ? GuardInput.WithOffset(client) : null;
        var stream = new GuardStream(entry, input.BookId, input.CategoryId, template.Version, actor, recipient,
            version, matterId, state, false, false, GuardInput.WithOffset(occurred), input.Content, template.Form);
        await AppendGuardEvidenceAsync(site, stream, version, [], "recorded", captured, null, input.Content, input.RequestId, request, files, offline);
        await SaveGuardUploadsAsync(site, entry, version, files, protection, storage);
        return Results.Created("", new GuardReceipt(entry, version, review));
    }

    internal async Task<IResult> ChangeGuardEntryAsync(Guid site, Guid entry, GuardChange input,
        GuardAttachmentInput[]? uploads = null, GuardAttachmentProtection? protection = null, GuardAttachmentStorage? storage = null)
    {
        var access = await GuardPermissionsAsync(site);
        if ((access & (long)TenantPermission.GuardLog) == 0)
        {
            return GuardUnavailable();
        }
        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }
        if (await ReadGuardStreamAsync(site, entry, access) is not { } current)
        {
            return GuardUnavailable();
        }

        return await ApplyGuardChangeAsync(site, entry, current, access, input, uploads, protection, storage);
    }

    private static TenantPermission? GuardChangePermission(string kind, bool own) => kind switch
    {
        "corrected" or "supplemented" => own ? TenantPermission.CorrectOwnGuardEntry : TenantPermission.CorrectOtherGuardEntry,
        "cancelled" => TenantPermission.CancelGuardEntry,
        "flagged" when !own => TenantPermission.FlagGuardEntry,
        "closed" or "reopened" => TenantPermission.ManageGuardMatters,
        "held" or "released" => TenantPermission.ManageGuardRetention,
        _ => null
    };

#if SECPAL_ANDROID_WORK_QUALIFICATION
    internal static bool MayAmend(long access, string kind, bool own, bool confidential = false) =>
        kind is "corrected" or "supplemented" or "cancelled" or "flagged"
        && GuardChangePermission(kind, own) is { } required
        && Allows(access, TenantPermission.ReadSites | required |
            (confidential ? TenantPermission.ReadConfidentialGuardEntry : TenantPermission.ReadGuardLog));

    internal async Task<IResult> AmendOfflineAsync(Guid site, GuardRecord record, GuardAttachmentInput[]? uploads,
        GuardAttachmentProtection protection, GuardAttachmentStorage storage, OfflineGuardProvenance evidence,
        OfflineGuardOriginal[]? originals, long access)
    {
        var change = evidence.Amendment!;
        var recipient = evidence.ConfidentialRoute?.Recipient;
        if (evidence.WithholdingReason is null)
        {
            await using var scope = connection.Command("""
                SELECT set_config('secpal.amend_entry',$1::uuid::text,true),
                    set_config('secpal.amend_base',$2::uuid::text,true),set_config('secpal.amend_kind',$3,true),
                    set_config('secpal.amend_private',$4,true),set_config('secpal.amend_creator',$5,true),
                    set_config('secpal.matter_after',$6,true),set_config('secpal.matter_grant',$7::uuid::text,true),
                    set_config('secpal.amend_matter',$8,true)
                """, change.EntryId, change.ExpectedVersion, change.Kind, recipient.HasValue ? "true" : "false",
                evidence.OriginalMember?.ToString("D") ?? "", evidence.MatterAfter?.ToString("D") ?? "", evidence.Grant,
                change.MatterId?.ToString("D") ?? "");
            await scope.ExecuteNonQueryAsync(cancellationToken);
            await using var allowed = connection.Command("SELECT EXISTS (SELECT FROM secpal.guard_amendable())");
            var eligible = change.Kind == "opened" || await allowed.ExecuteScalarAsync(cancellationToken) is true;
            if (eligible && change.Kind is "opened" or "linked")
                return await RecordGuardEntryAsync(site, record, uploads, protection, storage, evidence, originals);
            if (eligible && await ReadGuardStreamAsync(site, change.EntryId, access, recipient == membershipId) is { } current
                && current.Latest == change.ExpectedVersion && !current.Cancelled
                && current.Recipient == recipient && (current.Book, current.Category, current.Template)
                    == (record.BookId, record.CategoryId, record.TemplateVersion)
                && current.Matter == (change.Kind is "closed" or "reopened" ? change.EntryId : change.MatterId))
            {
                var content = change.Kind is "corrected" or "supplemented" ? record.Content : null;
                var input = new GuardChange(record.RequestId, change.ExpectedVersion, change.Kind, change.Reason,
                    content, change.Kind == "corrected" ? record.OccurredAt : null);
                if (change.Kind != "corrected" && (record.Content.Title != current.Content.Title
                    || !GuardInput.Timestamp(record.OccurredAt, out var time)
                    || !GuardInput.Timestamp(current.Occurred, out var prior) || time != prior))
                {
                    return Results.BadRequest();
                }
                return await ApplyGuardChangeAsync(site, change.EntryId, current, access, input, uploads, protection,
                    storage, evidence, originals, record.CapturedAt);
            }
            evidence = evidence with { WithholdingReason = "target-changed" };
        }
        if (recipient.HasValue)
        {
            // A confidential conflict must never become an ordinary review proposal.
            return Results.Conflict(new TenantDenial("offline_confidential_custody"));
        }
        // Keep a separately reviewable proposal. Never rebase it onto another
        // version, publish it as an entry or mutate the target during review.
        return await RecordGuardEntryAsync(site, record, uploads, protection, storage, evidence, originals);
    }
#endif

    private async Task<IResult> ApplyGuardChangeAsync(Guid site, Guid entry, GuardStream current, long access,
        GuardChange input, GuardAttachmentInput[]? uploads, GuardAttachmentProtection? protection,
        GuardAttachmentStorage? storage, OfflineGuardProvenance? offline = null, OfflineGuardOriginal[]? originals = null,
        string? captured = null)
    {
        var permission = GuardChangePermission(input.Kind, current.CreatorAccount == actor);
        if (permission is null || !Allows(access, permission.Value) || uploads is not null && input.Kind != "supplemented")
        {
            return GuardUnavailable();
        }

        if (input.Kind == "released" && !GuardCriticalHardwareVerified)
        {
            return GuardHardwareRequired();
        }

        var contentChange = input.Kind is "corrected" or "supplemented";
        if (offline is null && !GuardInput.FreshRequest(input.RequestId, now) || input.ExpectedVersion == Guid.Empty
            || !GuardInput.Text(input.Reason, 2000, input.Kind is "corrected" or "cancelled" or "flagged" or "held" or "released")
            || (contentChange && (uploads is null || input.Content is not null)
                ? input.Content?.IsValid() != true : input.Content is not null)
            || (input.OccurredAt is not null && (input.Kind != "corrected" || !GuardInput.Timestamp(input.OccurredAt, out _))))
        {
            return Results.BadRequest();
        }

        if (input.Content is { } submitted && !ValidGuardAnswersShape(submitted))
        {
            return Results.BadRequest();
        }

        var files = uploads is null ? [] : DescribeGuardUploads(uploads, legacyPdf: offline is not null && LegacyPdfTicket);
        if (files is null || offline is not null && ((originals?.Length ?? 0) != files.Length
            || files.Where((file, index) => originals![index]?.Matches(file.Original) != true).Any()))
        {
            return Results.UnprocessableEntity(new TenantDenial("guard_attachment_invalid"));
        }
        var request = GuardRequestDocument(input, files);
        if (offline is null && await GuardReplayAsync(site, entry, input.RequestId, request) is { } replay)
        {
            return replay;
        }

        if (current.Latest != input.ExpectedVersion || current.Cancelled && (contentChange || input.Kind == "cancelled")
            || input.Kind == "closed" && current.MatterState != "open" || input.Kind == "reopened" && current.MatterState != "closed"
            || input.Kind == "held" && current.Held || input.Kind == "released" && !current.Held)
        {
            return Changed();
        }

        var content = input.Content;
        if (input.Kind == "supplemented")
        {
            content = content is null ? current.Content : SupplementGuardContent(current.Content, content, files.Length > 0);
        }
        if (contentChange && (content is null || !current.Form.Accepts(content.Answers)))
        {
            return Results.BadRequest();
        }
        if (CheckGuardUploads(site, input.RequestId, files, storage) is { } validationError)
        {
            return validationError;
        }

        if (GuardInput.Timestamp(input.OccurredAt, out var occurred))
        {
            current = current with { Occurred = GuardInput.WithOffset(occurred) };
        }
        else
        {
            GuardInput.Timestamp(current.Occurred, out occurred);
        }

        current = input.Kind switch
        {
            "cancelled" => current with { Cancelled = true },
            "closed" => current with { MatterState = "closed" },
            "reopened" => current with { MatterState = "open" },
            "held" => current with { Held = true },
            "released" => current with { Held = false },
            _ => current
        };
        var version = offline is not null && input.Kind is "closed" or "reopened" ? input.RequestId : Guid.NewGuid();
        var history = await GuardEvidenceAsync(site, entry);
        await AppendGuardEvidenceAsync(site, current, version, history, input.Kind, captured, input.Reason, content, input.RequestId, request, files, offline);
        await SaveGuardUploadsAsync(site, entry, version, files, protection, storage);
        if (offline is not null)
        {
            await using var advance = connection.Command("SELECT secpal.guard_finish_amendment($1)", version);
            return await advance.ExecuteScalarAsync(cancellationToken) is true
                ? Results.Ok(new GuardReceipt(entry, version)) : Changed();
        }
        await using var update = connection.Command("""
            UPDATE secpal.guard_entry SET last_event = $4, last_change = CASE WHEN $5 THEN $4 ELSE last_change END,
                last_received = $6, occurred_at = $7, cancelled = $8, hold = $9, matter_state = $10
            WHERE tenant_id = $1 AND site_id = $2 AND id = $3
            """, tenant, site, entry, version, contentChange, now, occurred.UtcDateTime, current.Cancelled, current.Held,
            PersonnelInput.Db(current.MatterState));
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1
            ? Results.Ok(new GuardReceipt(entry, version)) : GuardUnavailable();
    }

    private static bool ValidGuardAnswersShape(GuardContent content)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return content.Answers.EnumerateObject().All(entry => GuardInput.Key(entry.Name) && seen.Add(entry.Name)
            && (entry.Value.ValueKind == JsonValueKind.String || entry.Value.ValueKind == JsonValueKind.Array
                && entry.Value.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String)));
    }

    private static GuardContent? SupplementGuardContent(GuardContent current, GuardContent addition, bool hasAttachments)
    {
        if (addition.Answers.ValueKind != JsonValueKind.Object || !string.Equals(current.Title, addition.Title, StringComparison.Ordinal))
        {
            return null;
        }

        var answers = current.Answers.EnumerateObject().ToDictionary(property => property.Name, property => property.Value);
        var supplied = addition.Answers.EnumerateObject().ToArray();
        if (!hasAttachments && supplied.Length == 0 && string.IsNullOrWhiteSpace(addition.Notes))
        {
            return null;
        }

        if (supplied.Any(answer => !answers.TryAdd(answer.Name, answer.Value)))
        {
            return null;
        }

        var notes = string.IsNullOrWhiteSpace(addition.Notes) ? current.Notes
            : string.IsNullOrEmpty(current.Notes) ? addition.Notes : current.Notes + "\n" + addition.Notes;
        var merged = new GuardContent(current.Title, notes, JsonSerializer.SerializeToElement(answers));
        return merged.IsValid() ? merged : null;
    }

    private async Task<IResult?> GuardReplayAsync(Guid site, Guid? entry, Guid requestId, JsonElement request, bool offline = false)
    {
        await using var query = offline ? connection.Command("SELECT * FROM secpal.guard_offline_receipt($1)", requestId)
            : connection.Command("""
            SELECT site_id, entry_id, event_id, nonce, fingerprint FROM secpal.guard_request
            WHERE tenant_id = $1 AND membership_id = $2 AND request_id = $3
            """, tenant, membershipId, requestId);
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken))
        {
            if (offline) return null;
            await row.CloseAsync();
            return await SubmittedGuardReceiptAsync(site, entry, requestId, request);
        }

        try
        {
            return row.GetGuid(0) == site && (!entry.HasValue || row.GetGuid(1) == entry)
                && CryptographicOperations.FixedTimeEquals(row.GetFieldValue<byte[]>(4),
                    GuardIntegrity.RequestFingerprint(request, row.GetFieldValue<byte[]>(3)))
                ? Results.Ok(new GuardReceipt(row.GetGuid(1), row.GetGuid(2), offline && !row.IsDBNull(5) ? row.GetString(5) : null))
                : Changed();
        }
        catch (JsonException)
        {
            return Results.BadRequest();
        }
    }

    private async Task<IResult?> SubmittedGuardReceiptAsync(Guid site, Guid? entry, Guid requestId, JsonElement request)
    {
        // The sender has no recipient read authority. Do not relax entry or
        // attachment RLS to acknowledge an identical private submission.
        await using var lookup = connection.Command(
            "SELECT nonce FROM secpal.guard_submission_receipt($1, $2, NULL)", site, requestId);
        if (await lookup.ExecuteScalarAsync(cancellationToken) is not byte[] nonce) return null;
        if (entry.HasValue) return Changed();

        await using var confirm = connection.Command(
            "SELECT entry_id, event_id FROM secpal.guard_submission_receipt($1, $2, $3)",
            site, requestId, GuardIntegrity.RequestFingerprint(request, nonce));
        await using var row = await confirm.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) && !row.IsDBNull(0) && !row.IsDBNull(1)
            ? Results.Ok(new GuardReceipt(row.GetGuid(0), row.GetGuid(1))) : Changed();
    }

    private async Task AppendGuardEvidenceAsync(Guid site, GuardStream stream, Guid version, GuardEvidence[] history, string kind,
        string? captured, string? reason, GuardContent? content, Guid requestId, JsonElement request, GuardOriginalUpload[] files,
        OfflineGuardProvenance? offline = null, bool equipment = false)
    {
        var position = history.LongLength + 1;
        var format = offline is not null
            ? files.Length == 0 ? GuardIntegrity.OfflineFormat : GuardIntegrity.OfflineAttachmentFormat
            : files.Length == 0 ? GuardIntegrity.Format : GuardIntegrity.AttachmentFormat;
        var source = equipment ? "equipment" : offline is not null ? "android-work-offline" : WorkEndpoint.HasValue ? "android-work" : "synthetic-browser-work";
        object?[] fields =
        [
            format,
            tenant, site, stream.Book, stream.Id, version, position.ToString(CultureInfo.InvariantCulture),
            kind, actor, membershipId, WorkEndpoint, source,
            stream.Occurred, captured, GuardInput.Instant(now), stream.Category, stream.Template, stream.Recipient, stream.Matter,
            stream.MatterState, reason, content, stream.Form, requestId
        ];
        if (offline is not null)
        {
            // The admission decision becomes effective only if the entire
            // transaction (including any originals) commits. Keep intake at [14].
            if (offline is { WithholdingReason: null, SealedArchive: null })
            {
                await using var clock = connection.Command("SELECT statement_timestamp()");
                var accepted = (DateTime)(await clock.ExecuteScalarAsync(cancellationToken))!;
                if (accepted < now || !SecPal.Work.OfflineTiming.Reliable(accepted))
                    throw new IOException("Unconfirmed offline acceptance time");
                offline = offline with { AcceptedAt = GuardInput.Instant(accepted) };
            }
            fields = [.. fields, offline];
        }
        if (files.Length != 0)
        {
            fields = [.. fields, files.Select(file => file.Original).ToArray()];
        }
        var document = JsonSerializer.SerializeToElement(fields, GuardInput.Json);
        var nonce = RandomNumberGenerator.GetBytes(32);
        var leaf = GuardIntegrity.Leaf(document, nonce);
        var root = GuardIntegrity.Root([.. history.Select(item => item.Leaf), leaf]);
        var prior = history.LastOrDefault()?.Checkpoint ?? GuardIntegrity.Genesis;
        var checkpoint = GuardIntegrity.Checkpoint(stream.Id, position, root, prior);
        await using var evidence = connection.Command("""
            INSERT INTO secpal.guard_evidence
                (tenant_id, site_id, entry_id, id, recipient_membership, position, received_at, kind, document, nonce, leaf, root, predecessor, checkpoint)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            """, tenant, site, stream.Id, version, PersonnelInput.Db(stream.Recipient), position, now, kind,
            document, nonce, leaf, root, prior, checkpoint);
        evidence.Parameters[8].NpgsqlDbType = NpgsqlDbType.Jsonb;
        await evidence.ExecuteNonQueryAsync(cancellationToken);

        if (equipment) return;
        var requestNonce = RandomNumberGenerator.GetBytes(32);
        await using var registration = connection.Command("""
            INSERT INTO secpal.guard_request (tenant_id, membership_id, request_id, site_id, entry_id, event_id, nonce, fingerprint)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """, tenant, membershipId, requestId, site, stream.Id, version, requestNonce, GuardIntegrity.RequestFingerprint(request, requestNonce));
        await registration.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<GuardStream?> ReadGuardStreamAsync(Guid site, Guid entry, long access, bool offlineRecipient = false)
    {
        await using var command = connection.Command($"""
            SELECT e.id, e.book_id, e.category_id, e.template_version, (original.document->>8)::uuid, e.recipient_membership,
                e.last_event, e.matter_id, e.matter_state, e.cancelled, e.hold, content.document
            {GuardStreamJoin}
            WHERE e.tenant_id = $1 AND e.site_id = $2 AND e.id = $3
                AND (e.recipient_membership IS NULL AND $4 OR e.recipient_membership = $5 AND $6)
            """, tenant, site, entry, Allows(access, TenantPermission.ReadGuardLog), membershipId, offlineRecipient || MayReadConfidential(site));
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        if (!await row.ReadAsync(cancellationToken))
        {
            return null;
        }

        var document = row.GetFieldValue<JsonElement>(11);
        return new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), row.GetGuid(4), GuardNullableGuid(row, 5),
            row.GetGuid(6), GuardNullableGuid(row, 7), Text(row, 8), row.GetBoolean(9), row.GetBoolean(10),
            document[12].GetString()!, document[GuardBody].Deserialize<GuardContent>(GuardInput.Json)!,
            document[GuardSchema].Deserialize<GuardForm>(GuardInput.Json)!);
    }

    private async Task<GuardEvidence[]> GuardEvidenceAsync(Guid site, Guid entry)
    {
        await using var query = connection.Command("""
            SELECT v.id, v.position, v.nonce, v.leaf, v.root, v.predecessor, v.checkpoint, v.document,
                coalesce(u.display_name, '')
            FROM secpal.guard_evidence v LEFT JOIN secpal.user_identity u ON u.account_id = (v.document->>8)::uuid
            WHERE v.tenant_id = $1 AND v.site_id = $2 AND v.entry_id = $3 ORDER BY v.position
            """, tenant, site, entry);
        return await TenantStore.ReadAsync(query, row => new GuardEvidence(row.GetGuid(0), row.GetInt64(1), row.GetFieldValue<byte[]>(2),
            row.GetFieldValue<byte[]>(3), row.GetFieldValue<byte[]>(4), row.GetFieldValue<byte[]>(5), row.GetFieldValue<byte[]>(6),
            row.GetFieldValue<JsonElement>(7), row.GetString(8)), cancellationToken);
    }

    private static Guid? GuardNullableGuid(NpgsqlDataReader row, int field) => row.IsDBNull(field) ? null : row.GetGuid(field);

    internal async Task<IResult> GuardEntriesAsync(Guid site, GuardQuery input)
    {
        var permissions = await GuardPermissionsAsync(site);
        var visible = input.Confidential ? MayReadConfidential(site) : Allows(permissions, TenantPermission.ReadGuardLog);
        if (!visible || input.Changed && !Allows(permissions, TenantPermission.ReadGuardHistory))
        {
            return GuardUnavailable();
        }
        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        var from = default(DateTimeOffset);
        var until = default(DateTimeOffset);
        var cursorTime = default(DateTimeOffset);
        var cursorId = Guid.Empty;
        if (!GuardInput.Text(input.Search, 120)
            || input.From is not null && !GuardInput.Timestamp(input.From, out from)
            || input.Until is not null && !GuardInput.Timestamp(input.Until, out until)
            || input.From is not null && input.Until is not null && until <= from
            || input.Cursor is { } encoded && !ParseGuardCursor(encoded, out cursorTime, out cursorId))
        {
            return Results.BadRequest();
        }

        await using var query = connection.Command($"""
            SELECT e.id, e.book_id, e.category_id, e.template_version, e.creator_membership, coalesce(u.display_name, ''),
                original.received_at, e.last_event, latest.kind, e.cancelled, e.hold, e.matter_id, e.matter_state, content.document,
                e.occurred_at, content.kind, (original.document->>8)::uuid
            {GuardStreamJoin}
            JOIN secpal.tenant_membership m ON (m.tenant_id, m.id) = (e.tenant_id, e.creator_membership)
            LEFT JOIN secpal.user_identity u ON u.account_id = m.account_id
            WHERE e.tenant_id = $1 AND e.site_id = $2
                AND (NOT $3 AND e.recipient_membership IS NULL OR $3 AND e.recipient_membership = $4)
                AND ($5::uuid IS NULL OR e.book_id = $5)
                AND ($6::uuid IS NULL OR e.category_id = $6)
                AND ($7::timestamptz IS NULL OR e.occurred_at >= $7)
                AND ($8::timestamptz IS NULL OR e.occurred_at < $8)
                AND ($9::timestamptz IS NULL OR (e.occurred_at, e.id) < ($9, $10))
                AND ($11 = '' OR strpos(lower((content.document->21)::text), lower($11)) > 0)
                AND (NOT $12 OR latest.position > 1)
                AND (NOT $13 OR e.matter_state = 'open')
                AND ($14::uuid IS NULL OR e.matter_id = $14)
            ORDER BY e.occurred_at DESC, e.id DESC LIMIT 26
            """, tenant, site, input.Confidential, membershipId, PersonnelInput.Db(input.BookId), PersonnelInput.Db(input.CategoryId),
            PersonnelInput.Db(input.From is null ? null : from.UtcDateTime), PersonnelInput.Db(input.Until is null ? null : until.UtcDateTime),
            PersonnelInput.Db(input.Cursor is null ? null : cursorTime.UtcDateTime), cursorId, input.Search ?? "", input.Changed,
            input.OpenMatters, PersonnelInput.Db(input.MatterId));
        var entries = await TenantStore.ReadAsync(query, row =>
        {
            var document = row.GetFieldValue<JsonElement>(13);
            return (Entry: new GuardEntry(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), row.GetGuid(4),
                row.GetString(5), row.GetGuid(16) == actor, document[12].GetString()!, row.GetDateTime(6), row.GetGuid(7), row.GetString(8), row.GetString(15), row.GetBoolean(9),
                row.GetBoolean(10), GuardNullableGuid(row, 11), Text(row, 12), document[GuardSchema].Deserialize<GuardForm>(GuardInput.Json)!,
                document[GuardBody].Deserialize<GuardContent>(GuardInput.Json)!), Time: row.GetDateTime(14));
        }, cancellationToken);
        var next = entries.Length == 26 ? WebEncoders.Base64UrlEncode(System.Text.Encoding.ASCII.GetBytes(
            GuardInput.Instant(entries[24].Time) + "|" + entries[24].Entry.Id.ToString("D"))) : null;
        return Results.Ok(new GuardPage(entries.Take(25).Select(row => row.Entry).ToArray(), next));
    }

    private static bool ParseGuardCursor(string encoded, out DateTimeOffset timestamp, out Guid entry)
    {
        timestamp = default;
        entry = default;
        if (encoded.Length != 86)
        {
            return false;
        }

        try
        {
            var parts = System.Text.Encoding.ASCII.GetString(WebEncoders.Base64UrlDecode(encoded)).Split('|');
            return parts.Length == 2 && GuardInput.Timestamp(parts[0], out timestamp) && Guid.TryParseExact(parts[1], "D", out entry);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    internal async Task<IResult> CheckGuardMatterAsync(Guid site, Guid entry, bool confidential)
    {
        var access = await GuardPermissionsAsync(site);
        if (!Allows(access, TenantPermission.CreateGuardEntry | TenantPermission.ManageGuardMatters)
            || confidential && !Allows(access, TenantPermission.CreateConfidentialGuardEntry))
        {
            return GuardUnavailable();
        }
        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }

        return await ReadGuardStreamAsync(site, entry, access) is { MatterState: not null } current
            && current.Recipient.HasValue == confidential ? Results.NoContent() : GuardUnavailable();
    }

    internal async Task<IResult> GuardHistoryAsync(Guid site, Guid entry, Guid? proofVersion, bool export, bool checkOnly = false)
    {
        var access = await GuardPermissionsAsync(site);
        var permissions = TenantPermission.ReadGuardHistory | (export ? TenantPermission.ExportGuardEvidence : 0);
        if (!Allows(access, permissions))
        {
            return GuardUnavailable();
        }
        if (!await GuardAdmittedAsync())
        {
            return GuardLocked();
        }
        if (await ReadGuardStreamAsync(site, entry, access) is not { })
        {
            return GuardUnavailable();
        }

        var history = await GuardEvidenceAsync(site, entry);
        var canViewReviewReasons = GuardCriticalHardwareVerified && Allows(access, TenantPermission.ReviewOfflineGuardEntry);
        if (!export)
        {
            var after = proofVersion is null ? 0 : Array.FindIndex(history, item => item.Id == proofVersion) + 1;
            if (proofVersion is not null && after == 0)
            {
                return GuardUnavailable();
            }
            var page = history.Skip(after).Take(11).ToArray();
            return Results.Ok(new GuardHistoryPage(page.Take(10).Select(item => new GuardHistoryItem(item.Id, item.Document[7].GetString()!,
                item.Document[8].GetGuid(), item.ActorName, item.Document[14].GetDateTime(), item.Document[12].GetString()!,
                item.Document[13].GetString(),
                canViewReviewReasons || !IsOfflineReviewDecision(item) ? item.Document[GuardReason].GetString() : null,
                item.Document[GuardBody].Deserialize<GuardContent>(GuardInput.Json),
                item.Document.GetArrayLength() > GuardManifest ? GuardAttachmentViews(item.Document) : null))
                .ToArray(), page.Length > 10 ? page[9].Id : null));
        }

        var index = proofVersion is null ? Array.FindLastIndex(history, item => canViewReviewReasons || !IsOfflineReviewDecision(item))
            : Array.FindIndex(history, item => item.Id == proofVersion);
        if (index < 0 || !canViewReviewReasons && IsOfflineReviewDecision(history[index]))
        {
            return GuardUnavailable();
        }
        if (checkOnly)
        {
            return Results.NoContent();
        }
        var target = history[index];
        var checkpoint = history[^1];
        await using var anchorCommand = connection.Command("""
            SELECT nonce, proof FROM secpal.guard_ots_export
            WHERE tenant_id = $1 AND site_id = $2 AND entry_id = $3 AND event_id = $4 AND checkpoint = $5
            """, tenant, site, entry, checkpoint.Id, checkpoint.Checkpoint);
        GuardExternalAnchor? anchor = null;
        await using (var row = await anchorCommand.ExecuteReaderAsync(cancellationToken))
        {
            if (await row.ReadAsync(cancellationToken))
            {
                anchor = new("secpal-guard-opentimestamps-v1", Hex(row.GetFieldValue<byte[]>(0)),
                    Convert.ToBase64String(row.GetFieldValue<byte[]>(1)));
            }
        }

        return Results.Ok(new GuardProof(target.Document[0].GetString()!, GuardIntegrity.Algorithm, target.Document, Hex(target.Nonce),
            GuardIntegrity.Inclusion(history.Select(item => item.Leaf).ToArray(), index).Select(Hex).ToArray(),
            new(checkpoint.Position.ToString(CultureInfo.InvariantCulture), Hex(checkpoint.Root), Hex(checkpoint.Prior), Hex(checkpoint.Checkpoint)), anchor));
    }

    private static bool IsOfflineReviewDecision(GuardEvidence evidence) =>
        evidence.Document[7].GetString() is "offline-clarification" or "offline-accepted" or "offline-declined";

    private static string Hex(byte[] value) => Convert.ToHexStringLower(value);
}
