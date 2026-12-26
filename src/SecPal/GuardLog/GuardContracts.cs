// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Buffers.Binary;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecPal.GuardLog;

internal sealed record GuardLabel(string Original, string? De = null, string? En = null)
{
    internal bool IsValid(int limit) => Valid(Original, limit)
        && (De is null || Valid(De, limit)) && (En is null || Valid(En, limit));

    private static bool Valid(string? label, int limit) =>
        label is { Length: > 0 } && label.Length <= limit && !string.IsNullOrWhiteSpace(label) && !label.Any(char.IsControl);
}

internal sealed record GuardChoice(string Key, GuardLabel Label);
internal sealed record GuardField(string Key, GuardLabel Label, string Kind, bool Required, GuardChoice[] Choices);
internal sealed record GuardForm(GuardLabel Label, GuardField[] Fields)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool AttachmentsRequired { get; init; }

    internal bool IsValid() => Label?.IsValid(100) == true && Fields is { Length: <= 30 }
        && Fields.All(field => field is not null && GuardInput.Key(field.Key) && field.Label?.IsValid(120) == true
            && field.Choices is { Length: <= 30 }
            && (field.Kind switch
            {
                "single" or "multiple" => field.Choices.Length > 0,
                "short" or "long" or "ternary" or "number" or "date" or "time" => field.Choices.Length == 0,
                _ => false
            })
            && field.Choices.All(choice => choice is not null && GuardInput.Key(choice.Key) && choice.Label?.IsValid(120) == true)
            && field.Choices.Select(choice => choice.Key).Distinct(StringComparer.Ordinal).Count() == field.Choices.Length)
        && Fields.Select(field => field.Key).Distinct(StringComparer.Ordinal).Count() == Fields.Length
        && JsonSerializer.SerializeToUtf8Bytes(this, GuardInput.Json).Length <= 24576;

    internal bool Accepts(JsonElement answers)
    {
        if (answers.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var fields = Fields.ToDictionary(field => field.Key, StringComparer.Ordinal);
        foreach (var answer in answers.EnumerateObject())
        {
            if (!fields.Remove(answer.Name, out var field) || !GuardInput.Answer(field, answer.Value))
            {
                return false;
            }
        }

        return fields.Values.All(field => !field.Required);
    }
}

internal sealed record GuardBook(Guid Id, string Name, bool General, bool Archived);
internal sealed record GuardBookInput(string? Name, bool Archived = false);
internal sealed record GuardTemplate(Guid CategoryId, Guid? SiteId, Guid Version, bool Enabled, bool ConfidentialDefault, GuardForm Form);
internal sealed record GuardTemplateInput(Guid? CategoryId, Guid? PreviousVersion, bool Enabled, bool ConfidentialDefault, GuardForm Form);
internal sealed record GuardRoute(Guid MembershipId, string Name);
internal sealed record GuardRouteInput(Guid Primary, Guid Alternate);
internal sealed record GuardRouteChoice(string Route, Guid MembershipId, string Name);
internal sealed record GuardRouteDirectory(GuardRouteChoice[] Routes, GuardRoute[] Candidates);
internal sealed record GuardCatalog(GuardTemplate[] Templates);
internal sealed record GuardSetup(long Permissions, long CompanyPermissions, int DutyPermissions, Guid MembershipId, bool CanReadConfidential, bool CriticalHardwareVerified, GuardBook[] Books, GuardTemplate[] Templates);
internal sealed record GuardRecord(Guid RequestId, Guid BookId, Guid CategoryId, Guid TemplateVersion,
    string OccurredAt, string? CapturedAt, GuardContent Content, bool? Confidential, string? Route, Guid? ExpectedRecipient,
    bool OpenMatter, Guid? MatterId);
internal sealed record GuardContent(string Title, string? Notes, JsonElement Answers)
{
    internal bool IsValid() => GuardInput.Text(Title, 160, required: true) && GuardInput.Text(Notes, 8000)
        && Answers.ValueKind == JsonValueKind.Object
        && JsonSerializer.SerializeToUtf8Bytes(this, GuardInput.Json).Length <= 40960;
}

internal sealed record GuardChange(Guid RequestId, Guid ExpectedVersion, string Kind, string? Reason, GuardContent? Content, string? OccurredAt);
internal static class GuardAttachmentLimits
{
    internal const int Count = 3;
    internal const int FileBytes = 4 * 1024 * 1024;
    internal const int TotalBytes = 8 * 1024 * 1024;
    // Android JSONObject can escape base64 slashes on the wire.
    internal const int UploadBytes = (TotalBytes * 8 / 3) + 256 * 1024;
}
internal sealed record GuardAttachmentInput(string Source, byte[] Bytes, string? CapturedAt = null)
{
    // Request-local only. Never accepted from either wire format.
    internal string? ValidatedPngDigest { get; set; }
}
internal sealed record OfflineGuardOriginal(string Type, string Length, string Sha256, string Source, string? CapturedAt)
{
    internal bool Matches(GuardAttachmentOriginal original) =>
        (Type, Length, Sha256, Source) == (original.Type, original.Length, original.Sha256, original.Source)
        && (CapturedAt is null && original.CapturedAt is null || GuardInput.Timestamp(CapturedAt, out var time)
            && GuardInput.Timestamp(original.CapturedAt, out var recorded) && time == recorded);
}
internal sealed record GuardRecordAttachments(GuardRecord Record, GuardAttachmentInput[] Attachments);
internal sealed record GuardSupplementAttachments(Guid EntryId, GuardChange Change, GuardAttachmentInput[] Attachments);
internal sealed record GuardAttachmentOriginal(Guid Id, string Type, string Length, string Sha256, string Source, string? CapturedAt);
internal sealed record GuardAttachmentTarget(Guid EntryId, Guid Version, Guid AttachmentId, bool OfflineReview = false);
[JsonNumberHandling(JsonNumberHandling.Strict)]
internal sealed record GuardAttachmentPageTarget(Guid EntryId, Guid Version, Guid AttachmentId, int Page, bool OfflineReview = false);
[JsonNumberHandling(JsonNumberHandling.Strict)]
internal sealed record GuardAttachmentPage(int Page, int PageCount, int Width, int Height, byte[] Bytes);
internal sealed record GuardAttachmentContent(string Type, byte[] Bytes)
{
    internal GuardAttachmentOriginal? Original { get; init; }
}
internal sealed record GuardAttachmentView(Guid Id, string Type, string Source, string? CapturedAt);
internal sealed record EquipmentOutcome(Guid Id, string State);
internal sealed record GuardReceipt(Guid EntryId, Guid Version,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? State = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] EquipmentOutcome[]? Outcomes = null);
internal sealed record OfflineAmendment(Guid EntryId, Guid ExpectedVersion, string Kind, string? Reason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? MatterId = null);
internal sealed record OfflineGuardProvenance(Guid Installation, Guid Grant, Guid Policy, string Method,
    string CredentialFingerprint, string CaptureEarliest, string CaptureLatest, string PersonalProofAt,
    string EndpointPayloadDigest, string EndpointPayload, string EndpointSignature, string EndpointPublicKey, string PersonalPublicKey)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AcceptedAt { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OfflineAmendment? Amendment { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? MatterAfter { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? OriginalMember { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WithholdingReason { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WithheldAt { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OfflineGuardAuthority? Authority { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OfflineGuardCustody? Custody { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public OfflineGuardRoute? ConfidentialRoute { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public GuardSealedArchive? SealedArchive { get; init; }
}
internal sealed record GuardSealedArchive(Guid Approval, Guid Reviewer, string ApprovedAt, string Reason);
internal sealed record PrivateCase(Guid Reference, DateTime Activity, string State, Guid? Version);
internal sealed record PrivateDecision(Guid Reference, Guid? Version, string Action, string Reason);
internal sealed record OfflineGuardRoute(Guid Revision, string Route, Guid Recipient);
internal sealed record OfflineGuardAuthority(Guid Admission, Guid IdentityEpoch, string Revision, string IssuedAt, string ExpiresAt);
internal sealed record OfflineGuardCustody(Guid Approval, Guid Reviewer, string ApprovedAt);
internal sealed record GuardOfflineRecoveryInput(Guid Endpoint);
internal sealed record GuardOfflineRecoveryApproval(Guid Approval);
internal sealed record GuardOfflineReviewSummary(Guid EntryId, string State, DateTime OccurredAt, DateTime ReceivedAt,
    string Title, string Author);
internal sealed record GuardOfflineReviewPage(GuardOfflineReviewSummary[] Entries, bool HasMore);
internal sealed record GuardOfflineReviewDecision(string Kind, Guid Actor, string Reviewer, string At, string Reason);
internal sealed record GuardOfflineReviewDetail(Guid EntryId, Guid Version, Guid OriginalVersion, Guid RequestId, string State,
    Guid Actor, string Author, Guid Endpoint, string OccurredAt, string CapturedAt, string ReceivedAt, string WithholdingReason,
    string Method, Guid Grant, Guid Policy, string CaptureEarliest, string CaptureLatest, string PersonalProofAt,
    string CredentialFingerprint, OfflineGuardAuthority? Authority, OfflineGuardCustody? Custody, GuardContent Content, GuardForm Form,
    GuardOfflineReviewDecision[] Decisions, bool CanDecide, GuardAttachmentView[] Attachments, OfflineAmendment? Amendment);
internal sealed record GuardOfflineReviewInput(Guid RequestId, Guid ExpectedVersion, string Outcome, string Reason);
internal sealed record GuardQuery(Guid? BookId, string? Search, Guid? CategoryId, string? From, string? Until, string? Cursor,
    bool Confidential = false, bool Changed = false, bool OpenMatters = false, Guid? MatterId = null);
internal sealed record GuardEntry(Guid Id, Guid BookId, Guid CategoryId, Guid TemplateVersion, Guid CreatorMembership, string Creator, bool Own,
    string OccurredAt, DateTime ReceivedAt, Guid Version, string Change, string Edition, bool Cancelled, bool Held, Guid? MatterId,
    string? MatterState, GuardForm Form, GuardContent Content);
internal sealed record GuardPage(GuardEntry[] Entries, string? Next);
internal sealed record GuardHistoryItem(Guid Version, string Kind, Guid Actor, string ActorName, DateTime ReceivedAt,
    string OccurredAt, string? CapturedAt, string? Reason, GuardContent? Content,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] GuardAttachmentView[]? Attachments = null);
internal sealed record GuardHistoryPage(GuardHistoryItem[] Changes, Guid? Next);
internal sealed record GuardCheckpoint(string Position, string Root, string Predecessor, string Digest);
internal sealed record GuardProof(string Format, string Algorithm, JsonElement Document, string Nonce, string[] Siblings,
    GuardCheckpoint Checkpoint, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] GuardExternalAnchor? ExternalAnchor = null);

internal sealed record GuardExternalAnchor(string Format, string Nonce, string Proof);
internal sealed record GuardRetentionRule(Guid? CategoryId, int Days);
internal sealed record GuardRetentionRules(GuardRetentionRuleView[] Rules);
internal sealed record GuardRetentionRuleView(Guid? SiteId, Guid? CategoryId, int Days);

internal static partial class GuardInput
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [GeneratedRegex(@"\A[a-z][a-z0-9_-]{0,39}\z", RegexOptions.CultureInvariant)]
    private static partial Regex StableKey();

    [GeneratedRegex(@"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})\z", RegexOptions.CultureInvariant)]
    private static partial Regex ZonedTimestamp();

    [GeneratedRegex(@"\A-?(0|[1-9][0-9]{0,19})(\.[0-9]{1,8})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ExactNumber();

    internal static bool Key(string? value) => value is not null && StableKey().IsMatch(value);

    internal static bool Text(string? value, int limit, bool required = false) => value is null ? !required
        : value.Length <= limit && (!required || !string.IsNullOrWhiteSpace(value)) && !value.Contains('\0');

    internal static bool Timestamp(string? value, out DateTimeOffset timestamp)
    {
        timestamp = default;
        return value is not null && ZonedTimestamp().IsMatch(value)
            && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out timestamp)
            && timestamp.Year is >= 1900 and <= 9998;
    }

    internal static bool FreshRequest(Guid id, DateTime now)
    {
        if (id.Version != 7)
        {
            return false;
        }
        Span<byte> data = stackalloc byte[16];
        id.TryWriteBytes(data, bigEndian: true, out _);
        if ((data[8] & 0xC0) != 0x80)
        {
            return false;
        }
        var issued = (long)(BinaryPrimitives.ReadUInt64BigEndian(data) >> 16);
        var current = new DateTimeOffset(now).ToUnixTimeMilliseconds();
        return issued >= current - (long)TimeSpan.FromHours(12).TotalMilliseconds
            && issued <= current + (long)TimeSpan.FromMinutes(5).TotalMilliseconds;
    }

    internal static string Instant(DateTime stamp) => stamp.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    internal static string WithOffset(DateTimeOffset stamp) =>
        stamp.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffffzzz", CultureInfo.InvariantCulture);

    internal static bool Answer(GuardField field, JsonElement value)
    {
        if (field.Kind == "multiple")
        {
            if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() is 0 or > 30)
            {
                return false;
            }

            var keys = field.Choices.Select(choice => choice.Key).ToHashSet(StringComparer.Ordinal);
            return value.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String && keys.Remove(item.GetString()!));
        }

        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 } text)
        {
            return false;
        }

        return field.Kind switch
        {
            "short" => Text(text, 160, required: true),
            "long" => Text(text, 4000, required: true),
            "ternary" => text is "yes" or "no" or "unknown",
            "single" => field.Choices.Any(choice => choice.Key == text),
            "number" => ExactNumber().IsMatch(text),
            "date" => DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
            "time" => TimeOnly.TryParseExact(text, ["HH:mm", "HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
            _ => false
        };
    }
}
