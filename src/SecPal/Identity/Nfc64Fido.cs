// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_NFC64
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Fido2NetLib;
using Npgsql;

namespace SecPal.Identity;

// The local administrator authenticates the exact source installation and
// reads ONE consistent row. This process never has a connection to that DB.
internal static class Nfc64Fido
{
    private const string SocketPath = "/run/secpal-nfc64/fido.sock";
    private const int HeaderLimit = 256;

    [DllImport("libc")]
    private static extern uint geteuid();

    private static Fido2MetadataException Unavailable() =>
        new("The local FIDO metadata confirmation is unavailable.");

    internal sealed record Revision(string Source, string Outcome, DateTime CheckedAt, int Serial,
        string Digest, DateOnly NextUpdate)
    {
        internal void CheckTime(DateTime now)
        {
            if (CheckedAt > now || CheckedAt <= now.AddHours(-48) || NextUpdate < DateOnly.FromDateTime(now))
            {
                throw Unavailable();
            }
        }

        internal void Check(VerifiedFidoMetadata verified)
        {
            CheckTime(DateTime.UtcNow);
            if (!verified.Hardware.IsCurrent || verified.Hardware.Serial != Serial
                || verified.Hardware.NextUpdate != NextUpdate || Convert.ToHexStringLower(verified.PayloadDigest) != Digest)
            {
                throw Unavailable();
            }
        }
    }

    private static bool IsHash(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigitLower);

    internal static (Revision Revision, string? Blob) Parse(string frame, string source, bool withBlob)
    {
        var fields = frame.Split('\t', 8);
        if (fields.Length != (withBlob ? 7 : 6) || !IsHash(source) || fields[0] != source
            || fields[1] is not ("accepted" or "unchanged")
            || !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out var micros)
            || !int.TryParse(fields[3], NumberStyles.None, CultureInfo.InvariantCulture, out var serial) || serial < 1
            || !IsHash(fields[4]) || !DateOnly.TryParseExact(fields[5], "yyyy-MM-dd",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var next)
            || (withBlob && (fields[6].Length is 0 or > SignedFidoMetadata.MaximumBlobSize
                || !fields[6].All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_' or '-'))))
        {
            throw Unavailable();
        }
        var revision = new Revision(source, fields[1], DateTime.UnixEpoch.AddTicks(checked(micros * 10)), serial, fields[4], next);
        revision.CheckTime(DateTime.UtcNow);
        return (revision, withBlob ? fields[6] : null);
    }

    private static async Task<(Revision Revision, string? Blob)> ReadAsync(bool withBlob, CancellationToken token)
    {
        var source = Environment.GetEnvironmentVariable("SECPAL_NFC64_FIDO_SOURCE_SHA256");
        if (!OperatingSystem.IsLinux() || !IsHash(source)
            || !uint.TryParse(Environment.GetEnvironmentVariable("SECPAL_NFC64_FIDO_PEER_UID"),
                NumberStyles.None, CultureInfo.InvariantCulture, out var uid) || uid == geteuid())
        {
            throw Unavailable();
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await socket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath), limit.Token);
        // Linux SOL_SOCKET/SO_PEERCRED: struct ucred { pid, uid, gid }.
        var peer = new byte[12];
        if (socket.GetRawSocketOption(1, 17, peer) != peer.Length || BitConverter.ToUInt32(peer, 4) != uid)
        {
            throw Unavailable();
        }
        using var stream = new NetworkStream(socket);
        await stream.WriteAsync(withBlob ? "B"u8.ToArray() : "S"u8.ToArray(), limit.Token);
        socket.Shutdown(SocketShutdown.Send);
        var bytes = new byte[HeaderLimit + (withBlob ? SignedFidoMetadata.MaximumBlobSize : 0)];
        var length = 0;
        while (length < bytes.Length)
        {
            var count = await stream.ReadAsync(bytes.AsMemory(length), limit.Token);
            if (count == 0)
            {
                break;
            }
            length += count;
        }
        if (length == 0 || length == bytes.Length || bytes[length - 1] != '\n')
        {
            throw Unavailable();
        }
        return Parse(Encoding.ASCII.GetString(bytes, 0, length - 1), source!, withBlob);
    }

    private static async Task<Revision> CurrentAsync(NpgsqlConnection connection, CancellationToken token)
    {
        var (live, _) = await ReadAsync(false, token);
        await using var command = connection.Command("""
            SELECT source, outcome, checked_at, serial, digest, next_update FROM secpal.nfc64_fido_revision
            """);
        await using var row = await command.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token) || live != new Revision(row.GetString(0), row.GetString(1), row.GetDateTime(2),
            row.GetInt32(3), row.GetString(4), row.GetFieldValue<DateOnly>(5)))
        {
            throw Unavailable();
        }
        return live;
    }

    internal static async Task<bool> IsCurrentAsync(NpgsqlDataSource database, CancellationToken token)
    {
        try
        {
            await using var connection = await database.OpenConnectionAsync(token);
            await CurrentAsync(connection, token);
            return true;
        }
        catch (Exception)
        {
            // Never forward parser, JWT or provider diagnostics to callers or logs.
            return false;
        }
    }

    private static async Task<(Revision Revision, VerifiedFidoMetadata Verified)> VerifyAsync(CancellationToken token)
    {
        var (revision, blob) = await ReadAsync(true, token);
        // No accepted-digest shortcut: verify the signer and revocation status here too.
        var verified = await SignedFidoMetadata.VerifyAsync(blob!, token);
        revision.Check(verified);
        return (revision, verified);
    }

    internal static async Task<HardwareMetadata> LoadAsync(NpgsqlConnection connection, CancellationToken token)
    {
        try
        {
            await using var hold = connection.Command("SELECT pg_advisory_xact_lock_shared(50500847412)");
            await hold.ExecuteNonQueryAsync(token);
            var (revision, verified) = await VerifyAsync(token);
            if (revision == await CurrentAsync(connection, token))
            {
                return verified.Hardware;
            }
        }
        catch (Exception)
        {
            throw Unavailable();
        }
        throw Unavailable();
    }

    internal static async Task<int> RefreshAsync(NpgsqlDataSource database)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var token = deadline.Token;
        await using var connection = await database.OpenConnectionAsync(token);
        await using var reserve = connection.Command("SELECT pg_try_advisory_lock(50500847412)");
        if (await reserve.ExecuteScalarAsync(token) is not true)
        {
            return 1;
        }
        // Autocommit first: interrupted or invalid refreshes cannot leave old
        // eligibility in place. The serial, digest and restrictions survive.
        await using var invalidate = connection.Command("SELECT secpal.nfc64_reject_fido()");
        await invalidate.ExecuteNonQueryAsync(token);
        try
        {
            var (revision, verified) = await VerifyAsync(token);
            if (revision != (await ReadAsync(false, token)).Revision)
            {
                return 1;
            }
            return await ProjectAsync(connection, revision, verified, token) ? 0 : 1;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("Local FIDO metadata verification failed.");
            return 1;
        }
    }

    internal static async Task<bool> ProjectAsync(NpgsqlConnection connection, Revision revision,
        VerifiedFidoMetadata verified, CancellationToken token)
    {
        revision.Check(verified);
        var rules = JsonSerializer.Serialize(verified.Hardware.Restrictions,
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
        await using var command = connection.Command("""
            SELECT secpal.nfc64_project_fido($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
            """, Convert.FromHexString(revision.Source), revision.CheckedAt, revision.Serial,
            verified.PayloadDigest, revision.NextUpdate, verified.Hardware.KnownModels, rules, revision.Outcome);
        return await command.ExecuteScalarAsync(token) is true;
    }
}
#endif
