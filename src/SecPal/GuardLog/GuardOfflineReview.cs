// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using SecPal.GuardLog;
using SecPal.Identity;

namespace SecPal.Tenants;

internal sealed partial class TenantWork
{
    private const TenantPermission OfflineReviewPermissions = TenantPermission.ReadSites | TenantPermission.ReadGuardLog
        | TenantPermission.ReadGuardHistory | TenantPermission.ReviewOfflineGuardEntry;

    internal async Task<IResult> ApproveOfflineGuardRecoveryAsync(Guid site, GuardOfflineRecoveryInput input)
    {
        if (!await BeginOfflineGuardReviewAsync(site))
        {
            return GuardUnavailable();
        }

        await using var command = connection.Command("SELECT secpal.approve_guard_offline_custody($1, $2)", site, input.Endpoint);
        return await command.ExecuteScalarAsync(cancellationToken) is Guid approval
            ? Results.Ok(new GuardOfflineRecoveryApproval(approval)) : GuardUnavailable();
    }

    // The remaining decision concerns the sealed evidence, not whether the
    // PDF submission can still be booked. Preserve pre-cutover decisions.
    private const string ReviewState = """
        CASE WHEN e.pdf_aborted THEN 'pdf-declined'
             WHEN e.offline_review IN ('withheld','clarification')
                AND first.document->25 @> '[{"type":"application/pdf"}]' THEN 'pdf-aborted'
             ELSE e.offline_review END
        """;

    internal async Task<IResult> ListOfflineGuardReviewsAsync(Guid site, bool resolved, int offset)
    {
        if (!await BeginOfflineGuardReviewAsync(site))
        {
            return GuardUnavailable();
        }
        if (offset is < 0 or > 100_000)
        {
            return Results.BadRequest();
        }

        await using var query = connection.Command($"""
            SELECT e.id, {ReviewState}, e.occurred_at, first.received_at,
                first.document->21->>'title', coalesce(u.display_name, '')
            FROM secpal.guard_entry e
            JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
            LEFT JOIN secpal.user_identity u ON u.account_id = (first.document->>8)::uuid
            WHERE e.tenant_id = $1 AND e.site_id = $2 AND e.offline_review IS NOT NULL
                AND (e.offline_review IN ('accepted', 'declined')) = $3
            ORDER BY first.received_at DESC, e.id DESC OFFSET $4 LIMIT 31
            """, tenant, site, resolved, offset);
        var items = await TenantStore.ReadAsync(query, row => new GuardOfflineReviewSummary(row.GetGuid(0), row.GetString(1),
            row.GetDateTime(2), row.GetDateTime(3), row.GetString(4), row.GetString(5)), cancellationToken);
        return Results.Ok(new GuardOfflineReviewPage(items.Take(30).ToArray(), items.Length > 30));
    }

    internal async Task<IResult> ReadOfflineGuardReviewAsync(Guid site, Guid entry)
    {
        if (!await BeginOfflineGuardReviewAsync(site) || await OfflineGuardReviewStateAsync(site, entry) is not { } state)
        {
            return GuardUnavailable();
        }

        var history = await GuardEvidenceAsync(site, entry);
        var original = history[0];
        var document = original.Document;
        var evidence = document[24].Deserialize<OfflineGuardProvenance>(GuardInput.Json)!;
        var decisions = history.Where(IsOfflineReviewDecision)
            .Select(item => new GuardOfflineReviewDecision(item.Document[7].GetString()!,
                item.Document[8].GetGuid(), item.ActorName, item.Document[14].GetString()!, item.Document[20].GetString()!))
            .ToArray();
        return Results.Ok(new GuardOfflineReviewDetail(entry, history[^1].Id, original.Id, document[23].GetGuid(), state,
            document[8].GetGuid(), original.ActorName, document[10].GetGuid(), document[12].GetString()!,
            document[13].GetString()!, document[14].GetString()!, evidence.WithholdingReason!, evidence.Method,
            evidence.Grant, evidence.Policy, evidence.CaptureEarliest, evidence.CaptureLatest, evidence.PersonalProofAt,
            evidence.CredentialFingerprint, evidence.Authority, evidence.Custody, document[21].Deserialize<GuardContent>(GuardInput.Json)!,
            document[22].Deserialize<GuardForm>(GuardInput.Json)!, decisions,
            (state is "withheld" or "clarification" or "pdf-aborted") && document[8].GetGuid() != actor, GuardAttachmentViews(document), evidence.Amendment));
    }

    internal async Task<IResult> DecideOfflineGuardReviewAsync(Guid site, Guid entry, GuardOfflineReviewInput input,
        GuardAttachmentProtection protection, GuardAttachmentStorage storage)
    {
        if (!await BeginOfflineGuardReviewAsync(site) || await OfflineGuardReviewStateAsync(site, entry) is not { } state)
        {
            return GuardUnavailable();
        }
        if (!GuardInput.FreshRequest(input.RequestId, now) || !GuardInput.Text(input.Reason, 1000, required: true)
            || input.Outcome is not ("clarification" or "accepted" or "declined"))
        {
            return Results.BadRequest();
        }

        var request = JsonSerializer.SerializeToElement(input, GuardInput.Json);
        if (await GuardReplayAsync(site, entry, input.RequestId, request) is { } replay)
        {
            return replay is IValueHttpResult { Value: GuardReceipt receipt }
                ? Results.Ok(receipt with { State = input.Outcome }) : replay;
        }

        var history = await GuardEvidenceAsync(site, entry);
        if (history[0].Document[8].GetGuid() == actor)
        {
            return GuardUnavailable();
        }
        if (state is not ("withheld" or "clarification" or "pdf-aborted") || state == input.Outcome
            || state == "pdf-aborted" && input.Outcome != "declined" || history[^1].Id != input.ExpectedVersion)
        {
            return Changed();
        }

        var stream = await ReadGuardStreamAsync(site, entry, (long)OfflineReviewPermissions);
        if (stream is null)
        {
            return GuardUnavailable();
        }
        var files = ReadGuardManifest(history[0].Document);
        if (input.Outcome != "declined" && files.Any(file => file.Type == "application/pdf"))
            return Changed();
        if (input.Outcome == "accepted")
        {
            var original = history[0];
            // An amendment in custody is never an independent journal entry.
            // Any later correction needs a new, authorized decision on the live version.
            if (original.Document[24].TryGetProperty("amendment", out _))
            {
                return Changed();
            }
            if (!await CanPublishReviewedOfflineEntryAsync(site, stream, files.Length != 0))
            {
                return Results.Conflict(new TenantDenial("offline_review_logbook"));
            }
            foreach (var file in files)
            {
                var result = await ReadGuardOriginalAsync(site, new(entry, original.Id, file.Id, OfflineReview: true), protection, storage, checkOnly: true);
                if (result is not IStatusCodeHttpResult { StatusCode: 204 })
                {
                    return GuardLocked();
                }
            }
        }

        var version = Guid.NewGuid();
        await AppendGuardEvidenceAsync(site, stream, version, history, "offline-" + input.Outcome, null, input.Reason,
            null, input.RequestId, request, []);
        await using var update = connection.Command("""
            UPDATE secpal.guard_entry SET offline_review = $4, last_event = $5, last_received = $6
            WHERE tenant_id = $1 AND site_id = $2 AND id = $3 AND last_event = $7
            """, tenant, site, entry, input.Outcome, version, now, input.ExpectedVersion);
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1
            ? Results.Ok(new GuardReceipt(entry, version, input.Outcome)) : Changed();
    }

    private async Task<bool> BeginOfflineGuardReviewAsync(Guid site)
    {
        if (!GuardCriticalHardwareVerified || !await CanChangeSiteAsync(site, OfflineReviewPermissions) || !await GuardAdmittedAsync())
        {
            return false;
        }

        await using var context = connection.Command("SELECT set_config('secpal.guard_offline_review_site', $1::uuid::text, true)", site);
        await context.ExecuteNonQueryAsync(cancellationToken);
        return true;
    }

    private async Task<string?> OfflineGuardReviewStateAsync(Guid site, Guid entry)
    {
        await using var query = connection.Command($"""
            SELECT {ReviewState} FROM secpal.guard_entry e
            JOIN secpal.guard_evidence first ON (first.tenant_id, first.site_id, first.entry_id, first.position) = (e.tenant_id, e.site_id, e.id, 1)
            WHERE e.tenant_id = $1 AND e.site_id = $2 AND e.id = $3 AND e.recipient_membership IS NULL AND e.offline_review IS NOT NULL
            """, tenant, site, entry);
        return await query.ExecuteScalarAsync(cancellationToken) as string;
    }

    private async Task<bool> CanPublishReviewedOfflineEntryAsync(Guid site, GuardStream stream, bool hasAttachments)
    {
        var template = (await GuardTemplatesAsync(site)).SingleOrDefault(option => option.CategoryId == stream.Category);
        if (template is not { Enabled: true, ConfidentialDefault: false } || template.Form.AttachmentsRequired && !hasAttachments
            || !template.Form.Accepts(stream.Content.Answers))
        {
            return false;
        }

        await using var book = connection.Command("""
            SELECT archived_at IS NULL AND secpal.guard_retention_days($1, $2, $4) IS NOT NULL
            FROM secpal.guard_book WHERE tenant_id = $1 AND site_id = $2 AND id = $3
            """, tenant, site, stream.Book, stream.Category);
        return await book.ExecuteScalarAsync(cancellationToken) is true;
    }
}
