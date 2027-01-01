// SPDX-FileCopyrightText: 2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Buffers.Binary;
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;
using SecPal.Work;

namespace SecPal.Tenants;

internal sealed record MandateActor(Guid Endpoint, Guid Membership);
internal sealed record MandateTarget(Guid MemberId, Guid EstablishmentId, DateTime ValidUntil)
{
    internal bool Valid => MemberId != Guid.Empty && EstablishmentId != Guid.Empty &&
        ValidUntil is { Kind: DateTimeKind.Utc, Year: <= 9997 } && ValidUntil.Ticks % TimeSpan.TicksPerSecond == 0;
}

internal sealed record MandateReview(Guid RequestId, string Fingerprint, bool Checked = false)
{
    internal bool Valid() => RequestId != Guid.Empty && Fingerprint is { Length: 64 } &&
        Fingerprint.All(char.IsAsciiHexDigitLower);
}

internal sealed record QualificationMandate(Guid RequestId, string Fingerprint, Guid TenantId, string TenantName,
    Guid RequesterId, string RequesterName, Guid MemberId, string MemberName, Guid EstablishmentId,
    string EstablishmentName, DateTime ValidUntil, string State, DateTime? ApproveUntil)
{
    internal MandateTarget Target() => new(MemberId, EstablishmentId, ValidUntil);
    internal MandateReview Review() => new(RequestId, Fingerprint);
}

internal sealed record MandateAction(string Action, QualificationMandate Mandate, bool Checked)
{
    internal bool ValidFor(Guid membership) => Checked && Mandate is { } m && m.Review().Valid() &&
        m.Target().Valid && (Action switch
        {
            "request" => m.State == "draft" && m.RequesterId == membership && m.MemberId != membership,
            "revoke" => m.State is "active" or "pending",
            _ => false
        });
}

internal sealed record MandateChange(MandateActor Actor, MandateAction Request)
{
    internal string Purpose() => Request.Action + "-qualification-mandate";
}

internal sealed partial class TenantHardware
{
    internal const string ApproveMandate = "approve-qualification-mandate";
    private sealed record Choice(Guid Id, string Name);

    private object[] WorkParameters(ManagedSession session, MandateActor actor, params object[] args) =>
        [session.Hash, process.Id, settings.Origin, actor.Endpoint, actor.Membership, .. args];

    private static QualificationMandate ReadMandate(NpgsqlDataReader row) => new(
        row.GetGuid(0), row.GetString(1), row.GetGuid(2), row.GetString(3), row.GetGuid(4), row.GetString(5),
        row.GetGuid(6), row.GetString(7), row.GetGuid(8), row.GetString(9), row.GetDateTime(10), row.GetString(11),
        row.IsDBNull(12) ? null : row.GetDateTime(12));

    private async Task<QualificationMandate[]> MandatesAsync(NpgsqlConnection connection, ManagedSession session,
        MandateActor actor, Guid? after, CancellationToken token)
    {
        await using var command = connection.Command("SELECT * FROM secpal.qualification_mandates($1,$2,$3,$4,$5,$6)",
            WorkParameters(session, actor, PersonnelInput.Db(after)));
        return await TenantStore.ReadAsync(command, ReadMandate, token);
    }

    internal async Task<IResult> ListMandatesAsync(ManagedSession session, MandateActor actor, string? kind,
        Guid? after, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        if (kind is null)
            return await PageAsync(await MandatesAsync(connection, session, actor, after, token), m => m.RequestId);

        await using var command = connection.Command("SELECT * FROM secpal.qualification_mandate_choices($1,$2,$3,$4,$5,$6,$7)",
            WorkParameters(session, actor, kind, PersonnelInput.Db(after)));
        return await PageAsync(await TenantStore.ReadAsync(command, r => new Choice(r.GetGuid(0), r.GetString(1)), token), c => c.Id);

        async Task<IResult> PageAsync<T>(T[] rows, Func<T, Guid> id)
        {
            // SQL returns no rows on denial. Every tenant has a company unit
            // (012), so its unfiltered directory distinguishes denial from an
            // empty page without duplicating personnel or hardware policy.
            if (rows.Length == 0)
            {
                await using var access = connection.Command("""
                    SELECT EXISTS (SELECT FROM secpal.qualification_mandate_choices($1,$2,$3,$4,$5,'units',NULL))
                    """, WorkParameters(session, actor));
                if (await access.ExecuteScalarAsync(token) is not true) return TenantStore.Denied("mandate");
            }
            return Results.Ok(new { items = rows.Take(25), next = rows.Length > 25 ? id(rows[24]) : (Guid?)null });
        }
    }

    internal async Task<QualificationMandate?> PreviewMandateAsync(ManagedSession session, MandateActor actor,
        Guid id, MandateTarget target, CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var command = connection.Command("""
            SELECT * FROM secpal.preview_qualification_mandate($1,$2,$3,$4,$5,$6,$7,$8,$9)
            """, WorkParameters(session, actor, id, target.MemberId, target.EstablishmentId, target.ValidUntil));
        return (await TenantStore.ReadAsync(command, ReadMandate, token)).SingleOrDefault();
    }

    internal async Task<bool> MatchesMandateAsync(ManagedSession session, MandateChange change, CancellationToken token)
    {
        var mandate = change.Request.Mandate;
        if (change.Request.Action == "request")
            return await PreviewMandateAsync(session, change.Actor, mandate.RequestId, mandate.Target(), token) == mandate;

        // Seek directly to this request using the directory's exclusive UUID cursor.
        // Never accept client-supplied names, scope or status as the reviewed record.
        var bytes = mandate.RequestId.ToByteArray(bigEndian: true);
        BinaryPrimitives.WriteUInt128BigEndian(bytes, BinaryPrimitives.ReadUInt128BigEndian(bytes) - 1);
        await using var connection = await dataSource.OpenConnectionAsync(token);
        var page = await MandatesAsync(connection, session, change.Actor, new Guid(bytes, bigEndian: true), token);
        return page.FirstOrDefault() == mandate;
    }

    internal async Task<QualificationMandate?> ReviewMandateAsync(ManagedSession session, MandateReview review,
        CancellationToken token)
    {
        await using var connection = await dataSource.OpenConnectionAsync(token);
        await using var command = connection.Command("SELECT * FROM secpal.review_qualification_mandate($1,$2,$3,$4,$5)",
            session.Hash, process.Id, settings.Origin, review.RequestId, review.Fingerprint);
        return (await TenantStore.ReadAsync(command, ReadMandate, token)).SingleOrDefault();
    }

    internal Task<MandateReview?> ChangeMandateAsync(ManagedSession session, MandateChange change,
        AuthenticatorAssertionRawResponse? assertion, CancellationToken token)
    {
        var m = change.Request.Mandate;
        return CompleteAuthorityAsync(session, change.Purpose(), change, false, assertion, async connection =>
        {
            await using var command = change.Request.Action == "request"
                ? connection.Command("SELECT secpal.request_qualification_mandate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                    WorkParameters(session, change.Actor, m.RequestId, m.MemberId, m.EstablishmentId, m.ValidUntil, m.Fingerprint))
                : connection.Command("SELECT secpal.revoke_qualification_mandate($1,$2,$3,$4,$5,$6,$7)",
                    WorkParameters(session, change.Actor, m.RequestId, m.Fingerprint));
            return await command.ExecuteScalarAsync(token) is true ? m.Review() : null;
        }, token, m.Fingerprint);
    }

    internal async Task<MandateReview?> ApproveMandateAsync(ManagedSession session, MandateReview review,
        WorkEndpointStore endpoints, AuthenticatorAssertionRawResponse? assertion, CancellationToken token)
    {
        // Refresh outside the exclusive lock. Even on failure consume the
        // challenge; the transaction must not commit without current evidence.
        var known = await endpoints.RefreshStatusAsync(token);
        return await CompleteAuthorityAsync(session, ApproveMandate, review, true, assertion, async connection =>
        {
            object[] args = [session.Hash, process.Id, settings.Origin, review.RequestId, review.Fingerprint];
            await using var device = connection.Command("SELECT * FROM secpal.qualification_mandate_endpoint($1,$2,$3,$4,$5)", args);
            if (!known || await endpoints.ReadCurrentAsync(device, token) is not { } endpoint) return null;

            await using var command = connection.Command("SELECT secpal.approve_qualification_mandate($1,$2,$3,$4,$5)", args);
            // Roll back if the status or evidence expired while SQL acquired
            // the tenant lock and repeated its own live authorization checks.
            return await command.ExecuteScalarAsync(token) is true && endpoints.IsCurrent(endpoint) ? review : null;
        }, token, review.Fingerprint);
    }
}
#endif
