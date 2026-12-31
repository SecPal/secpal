// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Security.Cryptography;
using Npgsql;
using SecPal.Identity;

internal static partial class PersonalDocumentFixture
{
    private const string Origin = "https://documents.synthetic.invalid";

    // Freshly migrated, disposable integration database only. Never share a live identity.
    private static async Task SeedAsync(NpgsqlConnection db, IdentityProcess process, ManagedSession session,
        Guid tenant, Guid link, Guid period)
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
            ), credential AS (
                INSERT INTO secpal.identity_credential (id, account_id, public_key, signature_counter, account_kind)
                SELECT $4, account_id, $4, 0, 'user' FROM person RETURNING id
            ), login AS (
                INSERT INTO secpal.identity_session (hash, account_id, process_id, expires_at, credential_id, generation)
                SELECT $5, account_id, $6, now() + interval '1 hour', credential.id, generation FROM person, credential
            ), member AS (
                INSERT INTO secpal.tenant_membership (installation_id, tenant_id, account_id, tenant_epoch)
                SELECT company.installation_id, company.id, account_id, company.authority_epoch FROM company, person RETURNING id
            ), employee AS (
                INSERT INTO secpal.employee (tenant_id, reference, given_name, family_name)
                SELECT id, 'DOC', 'Synthetic', 'User' FROM company RETURNING *
            ), binding AS (
                INSERT INTO secpal.employee_membership (tenant_id, id, employee_id, membership_id, linked_by)
                SELECT $2, $7, employee.id, member.id, member.id FROM employee, member
            )
            INSERT INTO secpal.employment_period (tenant_id, id, employee_id, employee_key, starts_on,
                personal_access, personal_access_months, personal_access_epoch)
            SELECT $2, $8, employee.id, range_key, current_date - 2, true, 0, company.authority_epoch FROM employee, company
            """, Origin, tenant, session.AccountId, RandomNumberGenerator.GetBytes(32), session.Hash, process.Id, link, period))
        {
            await seed.ExecuteNonQueryAsync();
        }
    }

    internal static async Task ExerciseAsync(string directory, string? samples = null)
    {
        await using var owner = NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_MIGRATION_CONNECTION_FILE")!));
        await using var runtime = NpgsqlDataSource.Create(File.ReadAllText(Environment.GetEnvironmentVariable("SECPAL_RUNTIME_CONNECTION_FILE")!));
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
            await ProcessingAsync(directory, samples, runtime, db, process, session, tenant, link, period);
        }
        await HttpAsync(directory, runtime, db, process, session, secret, tenant, link, period);
    }

    private static void Check(bool success, string scenario)
    {
        if (!success)
            throw new InvalidOperationException(scenario);
    }
}
