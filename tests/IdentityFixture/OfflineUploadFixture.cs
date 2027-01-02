// SPDX-FileCopyrightText: 2026-2027 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SecPal.GuardLog;
using SecPal.Tenants;
using SecPal.Work;

internal static class OfflineUploadFixture
{
    internal static async Task ExerciseAsync()
    {
        // Synthetic contexts only. No listener, network requests or timing assumptions.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
        X509Certificate2 Issue() => request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        using var certificate = Issue();
        var gate = new OfflineUploads();
        var endpoint = Guid.NewGuid();
        var approval = Guid.NewGuid();
        var original = new byte[OfflineUploads.EnvelopeLimit + 1];
        original[0] = original[^2] = 0xff;
        original[1] = 0xd8;
        original[^1] = 0xd9;
        byte[] payload = "signed capture"u8.ToArray();
        byte[] signature = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var document = JsonSerializer.SerializeToUtf8Bytes(new
        {
            ticket = "fixture",
            payload,
            signature,
            attachments = new[] { new { source = "imported", bytes = original } },
            reviewReceipt = true,
            archive = approval
        });

        DefaultHttpContext Context(X509Certificate2? client, byte[]? body = null)
        {
            var http = new DefaultHttpContext();
            http.Connection.ClientCertificate = client;
            http.Request.ContentType = "application/json";
            http.Request.Body = new MemoryStream(body ?? document);
            http.Request.ContentLength = http.Request.Body.Length;
            return http;
        }

        static void Check(bool condition)
        {
            if (!condition) throw new InvalidOperationException("Offline upload admission invariant failed");
        }

        var expires = DateTimeOffset.FromUnixTimeMilliseconds(16_006).UtcDateTime;
        var expiring = new DutyNotice(Guid.NewGuid(), "First gate", expires.AddMinutes(-1), expires);
        var permanent = expiring with { Id = Guid.NewGuid(), Text = "Second gate", Until = null };
        var brief = new DutyBrief("Company", "Site", null, "Europe/Berlin", [], [permanent, expiring]);
        var point = new DutyPoint(Guid.NewGuid(), "Gate", true, false, false, true, "Notify supervisor");
        var planned = brief with { Plan = new DutyPlan(Guid.NewGuid(), 1, true, false, expires, [point]) };
        var answer = new DutyCheck(point.Id, "exception", false, "Hinge damaged", "1", null);
        DutyBrief Report(bool required) => planned with
        {
            Plan = planned.Plan! with { Points = [point with { Report = new("Alarm", required, true) }] }
        };
        Check(!DutyCheck.Valid(planned, [answer with { Report = true }], 1));
        Check(!DutyCheck.Valid(Report(true), [answer with { Report = false }], 1));
        Check(!DutyCheck.Valid(Report(false), [answer], 1));
        Check(DutyCheck.Valid(Report(true), [answer with { Report = true }], 1));
        Check(DutyCheck.Valid(Report(false), [answer with { Report = false }], 1));
        Check(DutyCheck.Valid(Report(false), [answer with { Report = true }], 1));
        Check(DutyCheck.Valid(planned, [answer], 1));
        Check(!DutyCheck.Valid(planned, [answer], 0));
        Check(!DutyCheck.Valid(planned, [answer with { Observation = null }], 1));
        Check(!DutyCheck.Valid(planned, [answer with { Source = Guid.NewGuid() }], 1));
        Check(DutyCheck.Valid(planned, [answer with { Photo = null }], 0));
        Check(!DutyCheck.Valid(planned, [new(point.Id, "na", false, null, null, null)], 0));
        Check(!DutyCheck.Valid(planned, [new(point.Id, "ok", true, null, null, null)], 0));
        Check(!DutyCheck.Valid(planned, [], 0));
        var issue = Guid.NewGuid();
        var linked = planned with
        {
            Plan = planned.Plan! with { Points = [point with { Collective = true }] },
            Sources = [new(issue, Guid.NewGuid(), "Gate", "2026-10-25T02:25:00+02:00", true, [point.Id])]
        };
        Check(!DutyCheck.Valid(linked, [new(point.Id, "ok", true, null, null, null)], 0));
        Check(DutyCheck.Valid(linked, [answer with { Source = issue }], 1));
        var posting = point with { Journal = new("matter", Guid.NewGuid(), Guid.NewGuid(), "Inspection") };
        var obligated = linked with { Plan = linked.Plan! with { Points = [posting] } };
        Check(!DutyCheck.Valid(obligated, [answer], 1));
        Check(DutyCheck.Valid(obligated, [answer with { Journal = "matter" }], 1));
        Check(!DutyCheck.Valid(obligated, [answer with { Journal = "entry" }], 1));
        Check(DutyCheck.Valid(obligated, [answer with { Source = issue }], 1));
        Check(!DutyCheck.Valid(obligated, [answer with { Journal = "matter", Source = issue }], 1));
        var functional = planned with { Plan = planned.Plan! with { Points = [], FunctionKinds = ["radio"] } };
        var functionArea = OfflineDutyArea.Prepare(null, functional);
        var functionId = Guid.NewGuid();
        var rule = new OfflineDutyAuthority("function", 19_000, [functionArea.Revision!]);
        var functionInput = new OfflineDutyInput(new(functionId, null, functionArea.Revision!, "accepted", null, true),
            functional, [permanent.Id]);
        Check(functionInput.Valid(rule, functionId, 16_006));
        var different = functional with { Plan = functional.Plan! with { FunctionKinds = ["key"] } };
        Check(!(functionInput with { Brief = different }).Valid(rule, functionId, 16_006));
        Check(OfflineDutyArea.Digest(null, functional) != OfflineDutyArea.Digest(null, different));
        var area = OfflineDutyArea.Prepare(null, brief);
        var authority = new OfflineDutyAuthority("current", 19_000, [area.Revision!]);
        var declaration = new DutyInput(Guid.NewGuid(), null, area.Revision!, "refused", "Observed", true);
        var originalDuty = new OfflineDutyInput(declaration, brief, [permanent.Id]);
        Check(originalDuty.Valid(authority, declaration.RequestId, 16_006));
        Check(!originalDuty.Valid(authority, declaration.RequestId, 16_005));
        var writer = authority with { ExpiresAt = 0, NoticeRevision = "writer", NoticeUntil = 16_007 };
        var replacement = declaration with { Decision = "notice", Note = "Replacement", Target = permanent.Id, Minutes = "1" };
        bool WriterCan(DutyInput statement) => (originalDuty with { Statement = statement }).Valid(writer, statement.RequestId, 16_006);
        Check(!WriterCan(declaration) && !WriterCan(replacement));
        replacement = replacement with { Reason = "Private reason" };
        Check(WriterCan(replacement) && WriterCan(replacement with { Target = null, Reason = null }));
        Check(!WriterCan(replacement with { Reason = " " }) && !WriterCan(replacement with { Target = expiring.Id }));
        Check(!WriterCan(replacement with { Minutes = "0" }) && !WriterCan(replacement with { Minutes = "525601" }));
        var withdrawal = replacement with { Decision = "withdrawn", Note = null, Minutes = null };
        Check(WriterCan(withdrawal) && !WriterCan(withdrawal with { Reason = null }));
        var correction = originalDuty with { Statement = replacement };
        Check(!correction.Valid(writer, declaration.RequestId, 16_007) && !correction.Valid(authority, declaration.RequestId, 16_006));
        Check(!(correction with { Shared = true }).Valid(writer, declaration.RequestId, 16_006));
        Check(correction.EffectiveBrief() is { Notices: [], Sources: [], Plan: null, Stock: null });
        var shared = originalDuty with { Shared = true };
        Check(!shared.Valid(authority, declaration.RequestId, 16_006));
        Check(!shared.Valid(authority with { ShareUntil = 16_006 }, declaration.RequestId, 16_006));
        Check(shared.Valid(authority with { ShareUntil = 16_007 }, declaration.RequestId, 16_006));
        var observation = new DutyObservation(Guid.NewGuid(), "Side gate closed");
        Check((originalDuty with { Provisional = [observation] }).Valid(authority, declaration.RequestId, 16_006));
        var proposal = observation with { Action = "notice", Target = permanent.Id, Until = DateTime.UnixEpoch.AddMilliseconds(16_007) };
        var retract = new DutyObservation(Guid.NewGuid(), "", "withdrawn", permanent.Id);
        bool Presented(params DutyObservation[] rows) => (originalDuty with { Provisional = rows }).Valid(authority, declaration.RequestId, 16_006);
        Check(Presented(proposal, retract) && Presented(proposal with { Target = null }));
        Check(!Presented(proposal with { Target = Guid.NewGuid() }) && !Presented(retract with { Target = expiring.Id }));
        Check(!Presented(retract with { Text = "Private reason" }) && !Presented(observation with { Target = permanent.Id }));
        var elapsed = proposal with { Until = DateTime.UnixEpoch.AddMilliseconds(16_006) };
        Check(!Presented(elapsed) && !Presented(elapsed with { Action = "lapsed" }));
        Check(Presented(elapsed with { Action = "lapsed", Text = "" }, retract));
        Check(!(originalDuty with { Provisional = [observation, observation] }).Valid(authority, declaration.RequestId, 16_006));
        Check(!(originalDuty with { Brief = brief with { Site = "Changed" } }).Valid(authority, declaration.RequestId, 16_006));
        Check(!(originalDuty with { Active = [permanent.Id, expiring.Id] }).Valid(authority, declaration.RequestId, 16_006));
        Check(!(originalDuty with { Statement = declaration with { Book = Guid.NewGuid() } }).Valid(authority, declaration.RequestId, 16_006));
        var oversized = OfflineDutyArea.Prepare(null, brief with { Notices = Enumerable.Repeat(permanent, 500).ToArray() });
        Check(oversized.Revision == null && oversized.Brief.Site == brief.Site && oversized.Brief.Notices is []);

        // The same millisecond vector is exercised by Android and the proof reader.
        var timing = new OfflineTiming(100, 2000, 5000);
        Check(timing.Matches(10_000, 16_007, 10_897, 13_003, 13_894, 16_006));
        Check(!timing.Matches(10_000, 16_006, 10_897, 13_003, 13_894, 16_006));
        Check(!timing.Matches(10_000, 16_007, 10_897, 13_003, 13_895, 16_006));
        Check(!new OfflineTiming(100, 5000, 2000).Matches(10_000, 16_007, 13_894, 16_006, 10_897, 13_003));
        Check(!new OfflineTiming(30_001, 32_000, 33_000).Matches(10_000, 50_000, 10_966, 43_033, 11_965, 44_034));
        Check(OfflineTiming.WithinBudget(0, 750_000, 100, 249));
        Check(!OfflineTiming.WithinBudget(5, 0, 0, 0));
        Check(!OfflineTiming.WithinBudget(0, 750_001, 0, 0));
        Check(!OfflineTiming.WithinBudget(0, 0, 0, -1));
        Check(!OfflineTiming.WithinBudget(0, 0, 0, 250));
        Check(!OfflineTiming.WithinBudget(0, 0, 750_001, 0));
        Check(!OfflineTiming.WithinBudget(0, -1, 0, 0));
        Check(!OfflineTiming.WithinBudget(0, 0, -1, 0));
        Check(OfflineTiming.WithinBudget(0, 750_000, 750_000, 0));

        // The kernel reports TIME_OK separately from its flags. Never infer
        // units from magnitude, including the first millisecond of a second.
        var second = DateTime.UnixEpoch.AddSeconds(1_800_000_000);
        foreach (var (flags, scale) in new[] { (0x0001, 1_000L), (0x2001, 1_000_000L) })
        {
            // Exercise the LP64 layout independently of the managed field names.
            var sample = new byte[208];
            BitConverter.TryWriteBytes(sample.AsSpan(24), 750_000L);
            BitConverter.TryWriteBytes(sample.AsSpan(32), 123_456L);
            BitConverter.TryWriteBytes(sample.AsSpan(40), flags);
            BitConverter.TryWriteBytes(sample.AsSpan(72), 1_800_000_000L);
            BitConverter.TryWriteBytes(sample.AsSpan(80), 501 * scale - 1);
            var clock = MemoryMarshal.Read<OfflineTiming.KernelTime>(sample);
            Check(clock.MaximumError == 750_000 && clock.EstimatedError == 123_456);
            Check(clock.OffsetMillis(second.AddMilliseconds(473)) == 27);
            Check(clock.OffsetMillis(second.AddMilliseconds(454)) == 46);
            Check(clock.OffsetMillis(second.AddMilliseconds(501)) == -1);
            Check(clock.OffsetMillis(second.AddMilliseconds(251)) == 249);
            Check(clock.OffsetMillis(second.AddMilliseconds(250)) == 250);
            clock.Fraction = scale - 1;
            Check(clock.OffsetMillis(second.AddMilliseconds(-1)) == 1);
            Check(clock.OffsetMillis(second.AddTicks(9990)) == 0);
            clock.Fraction = 1000 * scale;
            Check(clock.OffsetMillis(second) == null);
            clock.Fraction = -1;
            Check(clock.OffsetMillis(second) == null);
        }
        Check(!OfflineTiming.Reliable(DateTime.SpecifyKind(second, DateTimeKind.Unspecified)));

        async Task RejectUnread(X509Certificate2? client, int status, bool known = true, long? size = null)
        {
            var http = Context(client);
            if (size.HasValue) http.Request.ContentLength = size;
            var result = await gate.ReceiveAsync(http, (_, _) =>
            {
                Check(status is 403 or 503);
                return Task.FromResult(new OfflineAdmission(known, null));
            }, (_, _, _, _) => throw new InvalidOperationException());
            Check(((IStatusCodeHttpResult)result).StatusCode == status && http.Request.Body.Position == 0);
        }

        await RejectUnread(null, 401);
        await RejectUnread(certificate, 413, size: GuardAttachmentLimits.UploadBytes + 1);
        await RejectUnread(certificate, 403);
        await RejectUnread(certificate, 503, known: false);

        Task<OfflineAdmission> Admit(byte[] hash, CancellationToken token) =>
            Task.FromResult(new OfflineAdmission(true, endpoint));
#if SECPAL_ANDROID_WORK_QUALIFICATION
        // Exercise the real signed-prefix gate. The fixture has no database,
        // storage or submission path: it must stop before any of those or
        // decoding an original. Only descriptors are present, never a PDF.
        var keys = new EphemeralDataProtectionProvider();
        var offline = new WorkOffline(null!, null!, null!, keys, null!, null!, null!);
        // Exercise the mapped request delegate without a listener. Only the
        // current request can reach the certificate gate, never a feature menu.
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton(offline);
        await using var app = builder.Build();
        WorkOffline.Map(app);
        var routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(s => s.Endpoints)
            .OfType<RouteEndpoint>().ToArray();
        Check(!routes.Any(r => r.RoutePattern.RawText == "/api/work/android/offline/grant"));
        var prepare = routes.Single(r => r.RoutePattern.RawText == "/api/work/android/offline/prepare");
        foreach (var extra in new[] { "", "&attachments=true", "&photoAttachments=true&pngAttachments=true", "&duty=false", "&timeChallenge=" + Guid.NewGuid() })
        {
            var http = new DefaultHttpContext { RequestServices = app.Services };
            http.Request.Method = "GET";
            http.Request.QueryString = new("?timeChallenge=" + Guid.NewGuid() + extra);
            await prepare.RequestDelegate!(http);
            Check(http.Response.StatusCode == (extra.Length == 0 ? 401 : 400));
        }
        var protector = keys.CreateProtector("SecPal.Work.OfflineGuardGrant.v1");
        var prior = new OfflineGrantTicket(Guid.NewGuid(), Guid.NewGuid(), endpoint, Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "fixture", 0, 100,
            (long)(TenantPermission.CreateGuardEntry | TenantPermission.ReadGuardLog), "revision", HistoricalAttachments: true);
        var record = new GuardRecord(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "2026-01-01T00:00:00Z",
            null, new("Synthetic", null, JsonSerializer.SerializeToElement(new { })), false, null, null, false, null);
        var authenticator = new byte[37];
        authenticator[32] = 5;
        var picture = new OfflineGuardOriginal("image/jpeg", "100", new string('1', 64), "imported", null);
        var pdf = picture with { Type = "application/pdf", Sha256 = new string('2', 64) };
        var capture = new OfflineCapture(prior.Id, prior.Installation, endpoint, prior.Tenant, prior.Site, prior.Policy,
            prior.Membership, "fixture", 1, 2, 3, 4, new byte[32], [1], authenticator, new byte[8], new byte[16], record);
        OfflineSubmission Header(OfflineCapture item, OfflineGrantTicket ticket)
        {
            var data = JsonSerializer.SerializeToUtf8Bytes(item, GuardInput.Json);
            var encoded = protector.Protect(JsonSerializer.Serialize(ticket, GuardInput.Json));
            return new(encoded, data, key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }
        foreach (var ticket in new[] { prior, prior with { HistoricalAttachments = false, PhotoAttachments = true, PngAttachments = true } })
            foreach (var amendment in new OfflineAmendment?[] { null, new(Guid.NewGuid(), Guid.NewGuid(), "supplemented", null) })
            {
                var basis = capture with { Amendment = amendment };
                Check(await offline.AuthorizeEnvelopeAsync(certificate, new(true, endpoint), Header(basis, ticket), default)
                    is { OriginalBytes: 0 });
                foreach (var claims in new OfflineGuardOriginal[][] { [pdf], [picture, pdf], [pdf, picture] })
                {
                    var prefix = Header(basis with { Originals = claims }, ticket);
                    var wire = JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        prefix.Ticket,
                        prefix.Payload,
                        prefix.Signature,
                        archive = approval,
                        attachments = Array.Empty<object>()
                    }, GuardInput.Json);
                    var outcome = await gate.ReceiveAsync(Context(certificate, wire), Admit, offline.AuthorizeEnvelopeAsync);
                    Check(outcome is IStatusCodeHttpResult { StatusCode: 401 });
                }
            }

#endif
        var rejected = Context(certificate);
        var refused = await gate.ReceiveAsync(rejected, Admit, (_, _, header, _) =>
        {
            Check(rejected.Request.Body.Position <= OfflineUploads.EnvelopeLimit && header.Attachments is null);
            return Task.FromResult<OfflineUploadPermit?>(null);
        });
        Check(refused is IStatusCodeHttpResult { StatusCode: 401 });

        // Mirror OfflineGuardAnswersTest: the compact Web encoder, not
        // Android's wire escaping or the number of characters, sets the limit.
        var escaped = new GuardContent("A+&<>'`", "\\\"\b\f\n\r\t/\u001f",
            JsonSerializer.SerializeToElement(new { p = new[] { "a", "b" }, q = "é🥾" }));
        Check(JsonSerializer.SerializeToUtf8Bytes(escaped, GuardInput.Json).Length == 136);
        Check(JsonSerializer.SerializeToUtf8Bytes(new GuardContent("A", null, JsonSerializer.SerializeToElement(new { })),
            GuardInput.Json).Length == 39);

        foreach (var length in new[] { 4096, 4097 })
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new { ticket = new string('a', length), payload, signature });
            var outcome = await gate.ReceiveAsync(Context(certificate, bytes), Admit, (_, _, header, _) =>
            {
                Check(header.Ticket.Length == 4096);
                return Task.FromResult<OfflineUploadPermit?>(null);
            });
            Check(((IStatusCodeHttpResult)outcome).StatusCode == (length == 4096 ? 401 : 400));
        }

        var text = JsonSerializer.SerializeToUtf8Bytes(new { ticket = "fixture", payload, signature, reviewReceipt = true });
        var ordinary = await gate.ReceiveAsync(Context(certificate, text), Admit, (_, _, _, _) =>
            Task.FromResult<OfflineUploadPermit?>(new(0, item =>
            {
                Check(item.Attachments is null && item.ReviewReceipt && item.Archive is null);
                return Task.FromResult(Results.Ok());
            })));
        Check(ordinary is IStatusCodeHttpResult { StatusCode: 200 });
        var excess = await gate.ReceiveAsync(Context(certificate), Admit, (_, _, _, _) =>
            Task.FromResult<OfflineUploadPermit?>(new(0, _ => throw new InvalidOperationException())));
        Check(excess is IStatusCodeHttpResult { StatusCode: 413 });

        var active = new List<(X509Certificate2 Client, Task<IResult> Operation, byte[] Decoded)>();
        using var stop = new CancellationTokenSource();
        for (var index = 0; index < OfflineUploads.Capacity; index++)
        {
            var client = Issue();
            var http = Context(client);
            http.RequestAborted = stop.Token;
            var started = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var operation = gate.ReceiveAsync(http, Admit, (_, _, _, token) =>
                Task.FromResult<OfflineUploadPermit?>(new(original.Length, async submission =>
                {
                    started.SetResult(submission.Attachments![0].Bytes);
                    await Task.Delay(Timeout.Infinite, token);
                    throw new InvalidOperationException();
                })));
            if (await Task.WhenAny(started.Task, operation) == operation)
            {
                throw new InvalidOperationException($"Unexpected early upload result {await operation}");
            }
            active.Add((client, operation, await started.Task));
            if (index == 0) await RejectUnread(client, 429);
        }
        await RejectUnread(certificate, 429);
        stop.Cancel();
        foreach (var (client, operation, decoded) in active)
        {
            using (client)
            {
                try
                {
                    await operation;
                    throw new InvalidOperationException();
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    Check(decoded.All(value => value == 0));
                }
                await RejectUnread(client, 403);
            }
        }

        // A permitted historical transfer carries the exact signed bytes and
        // case reference through admission. It never acquires a live grant.
        var recovered = await gate.ReceiveAsync(Context(certificate), Admit, (client, admission, header, _) =>
        {
            Check(!admission.Live && admission.Endpoint == endpoint && header.Ticket == "fixture"
                && header.Attachments is null && header.Payload.SequenceEqual(payload));
            using var publicKey = client.GetECDsaPublicKey();
            Check(publicKey!.VerifyData(header.Payload, header.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            return Task.FromResult<OfflineUploadPermit?>(new(original.Length, submission =>
            {
                Check(submission.ReviewReceipt && submission.Archive == approval && submission.Attachments is [{ Source: "imported" }]);
                Check(submission.Attachments![0].Bytes.SequenceEqual(original));
                return Task.FromResult(Results.Ok());
            }));
        });
        Check(recovered is IStatusCodeHttpResult { StatusCode: 200 });
    }
}
