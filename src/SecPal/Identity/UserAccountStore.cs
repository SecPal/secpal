// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Fido2NetLib;
using Npgsql;

namespace SecPal.Identity;

internal sealed record UserPasskey(Guid Reference, string? Label, DateTime RegisteredAt, bool SyncEligible, bool Current, bool Hardware);
internal sealed record PersonalAccount(Guid AccountId, string DisplayName, UserPasskey[] Passkeys);
internal sealed record UserEnrollmentSummary(Guid RequestId, string Purpose, DateTime ExpiresAt, bool Ready);
internal sealed record UserIdentitySummary(Guid AccountId, string DisplayName, string State, bool HasPasskey,
    UserEnrollmentSummary? Enrollment);
internal sealed record IssuedUserEnrollment(Guid RequestId, string Code);
internal sealed record UserActionResult(string Action, IssuedUserEnrollment? Authorization);
internal sealed record UserAction(string Action, Guid? Target = null, string? Name = null, Guid? RequestId = null,
    string? Fingerprint = null, bool IdentityVerified = false)
{
    internal bool IsValid(bool administration) => (administration, Action) switch
    {
        (true, "invite") => RequestId is null && Fingerprint is null && IdentityVerified
            && (Target is null ? ValidName(Name) : Name is null),
        (true, "recover") => Target.HasValue && IdentityVerified && Name is null && RequestId is null && Fingerprint is null,
        (true, "approve") => Target.HasValue && IdentityVerified && Name is null && RequestId.HasValue
            && Fingerprint is { Length: 64 } && Fingerprint.All(Uri.IsHexDigit),
        (true, "suspend" or "reactivate") or (false, "revoke") =>
            Target.HasValue && Name is null && RequestId is null && Fingerprint is null && !IdentityVerified,
        (false, "rename") => Target.HasValue && ValidName(Name) && RequestId is null && Fingerprint is null && !IdentityVerified,
        (false, "add") => Target is null && Name is null && RequestId is null && Fingerprint is null && !IdentityVerified,
        _ => false
    };

    private static bool ValidName(string? name) =>
        name is { Length: > 0 and <= 80 } && !string.IsNullOrWhiteSpace(name) && !name.Any(char.IsControl);
}

internal sealed class UserAccountStore(NpgsqlDataSource dataSource, IdentitySettings settings,
    IdentityProcess process, SessionStore sessions, Passkeys passkeys)
{
    internal async Task<PersonalAccount?> ReadAsync(ManagedSession session, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var command = connection.Command("""
            SELECT s.display_name, c.reference, c.label, c.attested_at, c.backup_eligible, c.id = s.credential_id, c.aaguid IS NOT NULL
            FROM secpal.live_user_session s JOIN secpal.identity_credential c ON c.account_id = s.account_id
            WHERE s.hash = $1 AND s.account_id = $2 AND s.process_id = $3 AND s.origin = $4 AND c.revoked_at IS NULL
            ORDER BY c.attested_at, c.reference
            """, session.Hash, session.AccountId, process.Id, settings.Origin);
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        string? name = null;
        var credentials = new List<UserPasskey>();
        while (await rows.ReadAsync(cancellationToken))
        {
            name = rows.GetString(0);
            credentials.Add(new(rows.GetGuid(1), rows.IsDBNull(2) ? null : rows.GetString(2),
                rows.GetDateTime(3), rows.GetBoolean(4), rows.GetBoolean(5), rows.GetBoolean(6)));
        }

        return name is null ? null : new PersonalAccount(session.AccountId, name, credentials.ToArray());
    }

    internal async Task<UserIdentitySummary[]?> ListAsync(ManagedSession session, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await CanActAsync(connection, session, administration: true, cancellationToken))
        {
            return null;
        }

        await using var command = connection.Command("""
            SELECT u.account_id, u.display_name, u.state, EXISTS (SELECT 1 FROM secpal.identity_credential
                WHERE account_id = u.account_id AND revoked_at IS NULL AND aaguid IS NULL),
                r.id, r.purpose, r.expires_at, r.approval IS NOT NULL
            FROM secpal.live_user_identity u
            LEFT JOIN secpal.live_user_enrollment r ON r.account_id = u.account_id AND r.purpose <> 'add' AND r.completed_at IS NULL
            WHERE u.origin = $1 ORDER BY u.display_name, u.account_id
            """, settings.Origin);
        await using var rows = await command.ExecuteReaderAsync(cancellationToken);
        var users = new List<UserIdentitySummary>();
        while (await rows.ReadAsync(cancellationToken))
        {
            users.Add(new(rows.GetGuid(0), rows.GetString(1), rows.GetString(2), rows.GetBoolean(3),
                rows.IsDBNull(4) ? null : new(rows.GetGuid(4), rows.GetString(5), rows.GetDateTime(6), rows.GetBoolean(7))));
        }

        return users.ToArray();
    }

    internal async Task<string?> BeginAsync(ManagedSession session, UserAction action, bool administration,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken, shared: true);
        if (!await CanActAsync(connection, session, administration, cancellationToken))
        {
            return null;
        }

        if (!administration && action.Target is Guid target)
        {
            await using var owner = connection.Command("""
                SELECT EXISTS (SELECT 1 FROM secpal.identity_credential
                    WHERE reference = $1 AND account_id = $2 AND revoked_at IS NULL)
                """, target, session.AccountId);
            if (await owner.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return null;
            }
        }

        var options = passkeys.CreateLogin();
        await using var command = connection.Command("""
            INSERT INTO secpal.user_action_challenge (session_hash, options, action, expires_at)
            VALUES ($1, $2, $3::jsonb, clock_timestamp() + interval '2 minutes')
            ON CONFLICT (session_hash) DO UPDATE SET options = EXCLUDED.options,
                action = EXCLUDED.action, expires_at = EXCLUDED.expires_at
            """, session.Hash, options, JsonSerializer.Serialize(action));
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return options;
    }

    internal async Task<UserActionResult?> ApplyAsync(ManagedSession session, AuthenticatorAssertionRawResponse? assertion,
        bool administration, byte[] browser, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        var challenge = await TakeAsync(connection, session, cancellationToken);
        if (assertion is null || challenge is not { } taken || !taken.Action.IsValid(administration))
        {
            return null;
        }

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await connection.LockLifecycleAsync(cancellationToken);
        if (!await CanActAsync(connection, session, administration, cancellationToken)
            || await EligibleAssertion.VerifyAsync(connection, passkeys, assertion, taken.Options, cancellationToken,
                session.AccountId, ordinary: !administration) is null)
        {
            return null;
        }

        var action = taken.Action;
        IssuedUserEnrollment? authorization = null;
        if (action.Action is "invite" or "recover" or "add")
        {
            var code = action.Action == "add" ? null : IdentitySecrets.Create();
            await using var issue = connection.Command("""
                SELECT secpal.issue_user_enrollment($1, $2, $3, $4, $5, $6, $7, $8, $9)
                """, Value(action.Action == "add" ? session.AccountId : action.Target), Value(action.Name),
                action.Action, Value(IdentitySecrets.Hash(code)), Value(code is null ? browser : null),
                Value(code is null ? process.Id : null), Value(code is null ? session.Hash : null), settings.Origin, session.AccountId);
            if (await issue.ExecuteScalarAsync(cancellationToken) is not Guid requestId)
            {
                return null;
            }

            authorization = code is null ? null : new IssuedUserEnrollment(requestId, code);
        }
        else
        {
            await using var change = action.Action switch
            {
                "approve" => connection.Command("SELECT secpal.approve_user_enrollment($1, $2, $3, $4, $5)",
                    action.Target!.Value, action.RequestId!.Value, action.Fingerprint!, settings.Origin, session.AccountId),
                "suspend" or "reactivate" => connection.Command("SELECT secpal.change_user_state($1, $2, $3, $4)",
                    action.Target!.Value, action.Action == "suspend" ? "suspended" : "active", settings.Origin, session.AccountId),
                _ => connection.Command("SELECT secpal.change_user_passkey($1, $2, $3, $4, $5)",
                    session.AccountId, assertion.RawId, action.Target!.Value, Value(action.Name), settings.Origin)
            };
            if (await change.ExecuteScalarAsync(cancellationToken) is not true)
            {
                return null;
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return new UserActionResult(action.Action, authorization);
    }

    private static async Task<(string Options, UserAction Action)?> TakeAsync(NpgsqlConnection connection,
        ManagedSession session, CancellationToken cancellationToken)
    {
        await using var command = connection.Command("""
            DELETE FROM secpal.user_action_challenge WHERE session_hash = $1
            RETURNING options, action, expires_at > clock_timestamp()
            """, session.Hash);
        await using var row = await command.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) && row.GetBoolean(2)
            ? (row.GetString(0), JsonSerializer.Deserialize<UserAction>(row.GetString(1))!)
            : null;
    }

    private async Task<bool> CanActAsync(NpgsqlConnection connection, ManagedSession session, bool administration,
        CancellationToken cancellationToken)
    {
        if (administration)
        {
            return await sessions.CanAdministerAsync(connection, session.Hash, session.AccountId, cancellationToken);
        }

        await using var command = connection.Command("""
            SELECT EXISTS (SELECT 1 FROM secpal.live_user_session
                WHERE hash = $1 AND account_id = $2 AND process_id = $3 AND origin = $4)
            """, session.Hash, session.AccountId, process.Id, settings.Origin);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    private static object Value(object? value) => value ?? DBNull.Value;
}
