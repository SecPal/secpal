// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using SecPal.Documents;
using SecPal.Identity;

internal static partial class PersonalDocumentFixture
{
    private const string Origin = "https://documents.synthetic.invalid";

    // Freshly migrated, disposable integration database only. Never share a live identity.
    private static async Task SeedAsync(NpgsqlConnection db, IdentityProcess process, ManagedSession session,
        Guid tenant, Guid link, Guid period)
    {
        await SeedAsync(db, Origin, tenant, session.AccountId, link, period);
        await using (var login = db.Command("""
            WITH credential AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
                VALUES ($1, $2, $1, 0, 'user') RETURNING id
            )
            INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
            SELECT $3, account_id, $4, now() + interval '1 hour', credential.id, generation
            FROM secpal.user_identity, credential WHERE account_id = $2
            """, RandomNumberGenerator.GetBytes(32), session.AccountId, session.Hash, process.Id))
        {
            Check(await login.ExecuteNonQueryAsync() == 1, "fixture session");
        }
    }

    internal static async Task ExerciseAsync(string directory, string? samples = null)
    {
        await using var owner = NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!));
        // Exercise the same database time bounds as the application, not Npgsql's 30 s default.
        var settings = new NpgsqlConnectionStringBuilder(
            File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_RUNTIME_CONNECTION_FILE")!).Trim())
        {
            Timeout = 3,
            CommandTimeout = 5
        };
        await using var runtime = NpgsqlDataSource.Create(settings.ConnectionString);
        var process = new IdentityProcess();
        var secret = IdentitySecrets.Create();
        var session = new ManagedSession(Guid.NewGuid(), IdentitySecrets.Hash(secret)!);
        var tenant = Guid.NewGuid();
        var link = Guid.NewGuid();
        var period = Guid.NewGuid();
        await using var db = await owner.OpenConnectionAsync();
        await SeedAsync(db, process, session, tenant, link, period);
        await using var app = await runtime.OpenConnectionAsync();
        await using var visible = app.Command("SELECT count(*) FROM secpal.personal_employments($1, $2, $3)",
            session.Hash, process.Id, Origin);
        Check(await visible.ExecuteScalarAsync() is 1L, "existing USER employment");
        await using var access = app.Command("SELECT secpal.personal_document_access($1, $2, $3, $4, $5, $6, $7)",
            session.Hash, process.Id, Origin, session.AccountId, tenant, link, period);
        Check(await access.ExecuteScalarAsync() is true, "authorized own current employment");
        for (var index = 0; index < access.Parameters.Count; index++)
        {
            var parameter = access.Parameters[index];
            var original = parameter.Value;
            parameter.Value = original switch
            {
                byte[] => RandomNumberGenerator.GetBytes(32),
                string => "https://other.invalid",
                _ => Guid.NewGuid()
            };
            Check(await access.ExecuteScalarAsync() is false, $"mismatched parameter {index}");
            parameter.Value = original;
        }
        await using (var end = db.Command("UPDATE secpal.employment_period SET ends_before = current_date - 1, personal_access_months = 6"))
        {
            await end.ExecuteNonQueryAsync();
            Check(await visible.ExecuteScalarAsync() is 1L, "historical terms remain visible");
            Check(await access.ExecuteScalarAsync() is false, "past employment cannot submit");
            end.CommandText = "UPDATE secpal.employment_period SET ends_before = NULL";
            await end.ExecuteNonQueryAsync();
        }
        Console.WriteLine("USER session and employment boundaries passed.");
        await LifecycleAsync(directory, runtime, db, process, session, tenant, link, period);
        if (samples is not null)
        {
            await HttpAsync(Path.Combine(directory, "application"), runtime, db, process, session, secret,
                tenant, link, period, samples);
            // Independent scenarios use fresh Kestrel instances and vaults. Keep both
            // versions of the same review together under the normal per-account limit.
            await HttpAsync(Path.Combine(directory, "replacement"), runtime, db, process, session, secret,
                tenant, link, period, samples, SampleCase.Replacement);
            await HttpAsync(Path.Combine(directory, "rejections"), runtime, db, process, session, secret,
                tenant, link, period, samples, SampleCase.Rejections);
            await ProcessingAsync(directory, samples, runtime, db, process, session, tenant, link, period);
        }
        foreach (var probe in Enum.GetValues<ReviewProbe>())
            await HttpAsync(Path.Combine(directory, probe.ToString()), runtime, db, process, session, secret,
                tenant, link, period, probe: probe);
        await HttpAsync(directory, runtime, db, process, session, secret, tenant, link, period);
    }

    // The browser registers its virtual key separately and must sign in through the application.
    internal static async Task SeedBrowserAsync()
    {
        var origin = IdentitySettings.ValidateOrigin(Environment.GetEnvironmentVariable("SECPAL_IDENTITY_ORIGIN"),
            Environment.GetEnvironmentVariable("SECPAL_IDENTITY_RP_ID"));
        await using var db = new NpgsqlConnection(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!));
        Check(db.Database == "secpal_documents" && new Uri(origin).Host == "localhost", "dedicated browser fixture only");
        await db.OpenAsync();
        await using var transaction = await db.BeginTransactionAsync();
        var target = new DocumentCase(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), DocumentPurpose.Qualification, DateTimeOffset.UtcNow.AddMinutes(1), "Synthetic", "First aid");
        await SeedAsync(db, origin, target.Tenant, target.Account, target.Link, target.Period);
        await SeedGenerationAsync(db);
        await IssueAsync(db, target);
        await transaction.CommitAsync();
        Console.WriteLine(JsonSerializer.Serialize(new { account = target.Account, id = target.Id }));
    }

    private static async Task SeedGenerationAsync(NpgsqlConnection db)
    {
        // Login challenges also bind the installation generation. Its owner has no credential or session.
        await using var generation = db.Command("""
            WITH owner AS (INSERT INTO secpal.identity_account (id) VALUES (gen_random_uuid()) RETURNING id)
            INSERT INTO secpal.installation_identity_authority (installation_id, account_id)
            SELECT installation.id, owner.id FROM secpal.installation, owner
            """);
        Check(await generation.ExecuteNonQueryAsync() == 1, "installation generation");
    }

    private static async Task SeedAsync(NpgsqlConnection db, string origin, Guid tenant, Guid account, Guid link, Guid period)
    {
        await using (var seed = db.Command("""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT FROM secpal.installation WHERE identity_setup_required)
                   OR EXISTS (SELECT FROM secpal.identity_account) THEN
                    RAISE EXCEPTION 'Need a fresh test database';
                END IF;
            END $$;
            UPDATE secpal.installation SET identity_setup_required = false;
            """))
        {
            await seed.ExecuteNonQueryAsync();
        }
        await using (var seed = db.Command("""
            WITH continuity AS (
                INSERT INTO secpal.installation_identity_continuity (installation_id, origin, database_oid)
                SELECT id, $1, (SELECT oid FROM pg_database WHERE datname = current_database()) FROM secpal.installation
                RETURNING installation_id
            ), company AS (
                INSERT INTO secpal.tenant (id, installation_id, legal_name, legal_form, street, postal_code, city, country)
                SELECT $2, installation_id, 'Synthetic', 'GmbH', 'Test', '12345', 'Berlin', 'DE' FROM continuity
                RETURNING *
            ), live AS (
                INSERT INTO secpal.tenant_continuity SELECT id FROM company
            ), account AS (
                INSERT INTO secpal.identity_account (id, kind, activated_at)
                VALUES ($3, 'user', now()) RETURNING id
            ), person AS (
                INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
                SELECT account.id, installation_id, 'Synthetic', 'active' FROM account, company RETURNING *
            ), member AS (
                INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
                SELECT company.installation_id, company.id, account_id, company.authority_epoch FROM company, person RETURNING id
            ), staff_account AS (
                INSERT INTO secpal.identity_account (id, kind, activated_at)
                VALUES (gen_random_uuid(), 'user', now()) RETURNING id
            ), staff AS (
                INSERT INTO secpal.user_identity (account_id, installation_id, display_name, state)
                SELECT staff_account.id, installation_id, 'Personnel', 'active' FROM staff_account, company RETURNING *
            ), manager AS (
                INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
                SELECT company.installation_id, company.id, account_id, company.authority_epoch FROM company, staff RETURNING id
            ), employee AS (
                INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
                SELECT id, 'DOC', 'Synthetic', 'User' FROM company RETURNING *
            ), binding AS (
                INSERT INTO secpal.employee_membership (tenant_id, id, employee_id, membership_id, linked_by)
                SELECT $2, $4, employee.id, member.id, manager.id FROM employee, member, manager
            )
            INSERT INTO secpal.employment_period (tenant_id, id, employee_id, employee_key, starts_on,
                personal_access, personal_access_months, personal_access_epoch)
            SELECT $2, $5, employee.id, range_key, current_date - 2, true, 0, company.authority_epoch FROM employee, company
            """, origin, tenant, account, link, period))
        {
            await seed.ExecuteNonQueryAsync();
        }
    }

    private static void Check(bool success, string scenario)
    {
        if (!success)
            throw new InvalidOperationException(scenario);
    }
}
