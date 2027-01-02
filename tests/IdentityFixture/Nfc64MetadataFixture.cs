// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_NFC64
using Fido2NetLib;
using Npgsql;
using SecPal.Identity;
using static MetadataRefreshFixture;

internal static class Nfc64MetadataFixture
{
    internal static async Task ExerciseAsync(string signed, VerifiedFidoMetadata verified)
    {
        // This revision just passed the real JWS, chain and loopback CRL checks.
        var source = new string('a', 64);
        var digest = Convert.ToHexStringLower(verified.PayloadDigest);
        var now = DateTimeOffset.UtcNow;
        var micros = now.AddMinutes(-5).ToUnixTimeMilliseconds() * 1000;
        var header = $"{source}\taccepted\t{micros}\t17\t{digest}\t{verified.Hardware.NextUpdate:yyyy-MM-dd}";
        var (revision, blob) = Nfc64Fido.Parse(header + "\t" + signed, source, true);
        Require(blob == signed && Nfc64Fido.Parse(header, source, false).Revision == revision);
        revision.Check(verified);
        foreach (var invalid in new[]
        {
            header.Replace(source, new string('b', 64)), header.Replace("accepted", "fetch_failed"),
            header.Replace("accepted", "pending"), header.Replace("accepted", "validation_failed"),
            header.Replace(digest, new string('0', 64)), header.Replace("\t17\t", "\t16\t"),
            header.Replace(micros.ToString(), (now.AddMinutes(1).ToUnixTimeMilliseconds() * 1000).ToString()),
            header.Replace(micros.ToString(), (now.AddHours(-48).ToUnixTimeMilliseconds() * 1000).ToString()),
            header[..^10] + "2000-01-01", header[..^10] + "2099-12-31", header + "\textra", ""
        })
        {
            try
            {
                Nfc64Fido.Parse(invalid, source, false).Revision.Check(verified);
                throw new InvalidOperationException("Invalid NFC64 source accepted.");
            }
            catch (Fido2MetadataException) { }
        }

        var file = Environment.GetEnvironmentVariable("SECPAL_FIDO_UPDATER_CONNECTION_FILE")!;
        await using var database = NpgsqlDataSource.Create((await File.ReadAllTextAsync(file)).Trim());
        await using var db = await database.OpenConnectionAsync();
        await using var transaction = await db.BeginTransactionAsync();
        Require(await Nfc64Fido.ProjectAsync(db, revision, verified, CancellationToken.None));
        await using var read = db.Command("SELECT checked_at FROM secpal.fido_metadata_status WHERE current");
        Require((DateTime?)await read.ExecuteScalarAsync() == revision.CheckedAt);
        async Task<bool> Publish(int serial, DateTime confirmed, string hash, string origin)
        {
            await using var write = db.Command("""
                SELECT secpal.nfc64_project_fido(decode($1, 'hex'), $2, $3, decode($4, 'hex'), $5, '{}', '[]', 'accepted')
                """, origin, confirmed, serial, hash, revision.NextUpdate);
            return await write.ExecuteScalarAsync() is true;
        }
        var later = revision.CheckedAt.AddMinutes(1);
        Require(!await Publish(16, later, digest, source));
        Require(!await Publish(17, later, new string('0', 64), source));
        Require(!await Publish(17, later, digest, new string('b', 64)));
        Require(!await Publish(18, revision.CheckedAt, digest, source));
        Require(!await Publish(18, revision.CheckedAt.AddSeconds(-1), digest, source));
        Require(!await Publish(18, DateTime.UtcNow.AddMinutes(1), digest, source));
        Require((DateTime?)await read.ExecuteScalarAsync() == revision.CheckedAt);
        Require(await Nfc64Fido.ProjectAsync(db, revision with { Outcome = "unchanged", CheckedAt = later },
            verified, CancellationToken.None));
        Require((DateTime?)await read.ExecuteScalarAsync() == later);
        await using var reject = db.Command("SELECT secpal.nfc64_reject_fido()");
        await reject.ExecuteNonQueryAsync();
        Require(await read.ExecuteScalarAsync() is null);
        Require(!await Publish(16, later.AddSeconds(1), digest, source));
        await transaction.RollbackAsync();
        Console.WriteLine("NFC64 synthetic source binding, confirmation time and rollback checks passed.");
    }
}
#endif
