// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Text.Json;
using Microsoft.AspNetCore.Http;
using SecPal.Tenants;

internal static class EquipmentFixture
{
    private static void CheckDutyStock(EquipmentView empty, Place a)
    {
        static void Check(bool ok)
        {
            if (!ok) throw new InvalidOperationException("Duty stock source or location mismatch");
        }
        var b = new Place(Guid.NewGuid(), "B", "shared");
        var first = Guid.NewGuid();
        var last = Guid.NewGuid();
        var item = new EquipmentItem(Guid.NewGuid(), new("Paper", "material", a.Id, Unit: "kg"),
            Guid.NewGuid(), IssueRule.Closed, new(Last: last, Levels: [new(a.Id, "20", first), new(b.Id, "9", last)]));
        var stock = DutyInventory.Project(empty with { Places = [a, b], Items = [item] })!;
        var changed = stock.Units.Single(u => u.Place == a.Id);
        var unchanged = stock.Units.Single(u => u.Place == b.Id);
        var source = new DutyMovement(Guid.NewGuid(), item.Id, "consume", last, item.Id, last, a.Id, null, false, null, new string('a', 64), "2");
        var next = changed with { Last = source.Id, Balance = "18", Pending = true, Uncertain = true };
        Check(stock.Accepts([next], [source]));
        Check(!stock.Accepts([next]));
        Check(!stock.Accepts([next, next], [source]));
        Check(!stock.Accepts([next], [source with { Destination = b.Id }]));
        var projected = stock.WithPending([next], [source]);
        Check(projected.Linked() && projected.Units.Length == 2 && projected.Units.Contains(unchanged));
        var book = Guid.NewGuid();
        var catalog = projected with { JournalBook = book };
        var point = new DutyPoint(Guid.NewGuid(), "Consumption", true, false, false, false, null,
            new("entry", Guid.NewGuid(), Guid.NewGuid(), "Observation"));
        var plan = new DutyPlan(Guid.NewGuid(), 1, false, false, DateTime.UtcNow, [point]);
        var brief = new DutyBrief("Company", "Site", "General", "UTC", [], Plan: plan, Stock: catalog.ForBook(book));
        var finding = new DutyCheck(point.Id, "exception", false, "Replacement", null, null, "entry", Movement: source.Id);
        Check(DutyCheck.Valid(brief, [finding], 0));
        Check(!DutyCheck.Valid(brief, [finding with { Journal = null }], 0));
        Check(!DutyCheck.Valid(brief, [finding with { Movement = last }], 0));
        Check(!DutyCheck.Valid(brief with { Stock = catalog.ForBook(Guid.NewGuid()) }, [finding], 0));
        Check(!DutyCheck.Valid(brief with { Stock = projected }, [finding], 0));
        Check(projected.Units.Single(u => u.Place == a.Id) is { Balance: "18", Pending: true, Uncertain: true });
        Check(!stock.WithPending([next with { Balance = "17" }], [source]).Linked());
        Check(!stock.WithPending([next with { Unresolved = true }], [source]).Linked());
        Check(!stock.WithPending([next], [source with { Previous = Guid.NewGuid() }]).Linked());
        var transfer = source with { Kind = "relocate", Destination = b.Id };
        var incoming = unchanged with { Last = source.Id, Balance = "11", Pending = true, Uncertain = true };
        Check(stock.Accepts([incoming, next], [transfer]) && stock.WithPending([incoming, next], [transfer]).Linked());
        Check(!stock.WithPending([incoming with { Balance = "10" }, next], [transfer]).Linked());
        Check(stock.Units.Contains(changed) && stock.Units.Contains(unchanged));
        var later = source with { Id = Guid.NewGuid(), Previous = source.Id, StockPrevious = source.Id, From = b.Id, Amount = "1" };
        var other = unchanged with { Last = later.Id, Balance = "8", Pending = true, Uncertain = true };
        Check(!stock.WithPending([other], [later]).Linked());
        Check(stock.WithPending([other, next], [later, source]).Linked());
        var ordered = stock.WithPending([other, next], [later, source]) with { JournalBook = book };
        Check(ordered.BookingChain(source.Id).SequenceEqual([source]));
        Check(ordered.BookingChain(later.Id).ToHashSet().SetEquals([source, later]));
        Check((ordered with { Movements = [later] }).BookingChain(later.Id).Length == 0);
        var fork = later with { Previous = last, StockPrevious = last };
        Check((ordered with { Movements = [fork, source] }).BookingChain(source.Id).Length == 0);
        var cycle = source with { Previous = later.Id, StockPrevious = later.Id };
        Check((ordered with { Movements = [later, cycle] }).BookingChain(later.Id).Length == 0);
        Check(!stock.WithPending([other, next], [later with { StockPrevious = last }, source]).Linked());
        Check(!stock.WithPending([other, next], [later, source with { StockPrevious = later.Id }]).Linked());
        Check(!stock.WithPending([changed with { Pending = true, Uncertain = true }]).Linked());
        Check(DutyReading.Valid(projected, [new(item.Id, a.Id, Quantity: "18.0001"), new(item.Id, b.Id, Quantity: "9")]));
        Check(!DutyReading.Valid(projected, [new(item.Id, a.Id, Quantity: "-1")]));
        Check(!DutyReading.Valid(projected, [new(item.Id, a.Id, Quantity: "1.0000001")]));
        var set = changed with { Kind = "keyset", Status = "stored", Unit = null, Balance = null };
        var key = set with { Kind = "key", Item = Guid.NewGuid(), Parent = set.Item, Status = "contained", Place = null };
        var required = stock with { Units = [set, key], Checks = ["identity", "quantity"] };
        DutyReading count = new(set.Item, set.Place, Quantity: "1");
        Check(DutyReading.Valid(required, [count]));
        Check(!DutyReading.Valid(required, [count with { Quantity = "1.5" }]));
        Check(!DutyReading.Valid(required with { Checks = ["identity"] }, [count]));
        Check(!DutyReading.Valid(required, [new(key.Item, null, Quantity: "1")]));
        Check(!DutyReading.Valid(required with { Units = [set with { Status = "personal", Place = null }] },
            [count with { Place = null }]));
        Check(DutyReading.Valid(required, [new(key.Item, null, Identity: "seen")]));
    }

    internal static void Exercise()
    {
        static void Check(bool ok)
        {
            if (!ok) throw new InvalidOperationException("Equipment fixture failed");
        }
        var site = Guid.NewGuid();
        var account = Guid.NewGuid();
        JsonElement Offer(Guid? endpoint, bool select) => JsonSerializer.SerializeToElement(
            ((IValueHttpResult)TenantWork.ReceiptOffer("Test", "{}", account, endpoint, select)).Value);
        Check(!Offer(null, true).TryGetProperty("userHandle", out _));
        Check(!Offer(site, false).TryGetProperty("userHandle", out _));
        Check(Offer(site, true).GetProperty("userHandle").GetBytesFromBase64().SequenceEqual(account.ToByteArray()));
        var medium = new LabelInput("qr", "00071234");
        var digest = medium.Digest(site)!;
        Check(digest.Length == 64 && digest != medium.Digest(Guid.NewGuid()));
        foreach (var value in new[] { "71234", "00071234 ", " 00071234", "00071235" })
            Check(new LabelInput("qr", value).Digest(site) != digest);
        Check(new LabelInput("barcode", medium.Value).Digest(site) != digest);
        Check(new LabelInput("nfc", "00010203").Digest(site) != null);
        foreach (var value in new[] { "", "00000000", "08000001", "123", "0011223g" })
            Check(new LabelInput("nfc", value).Digest(site) == null);
        var objectId = Guid.NewGuid();
        var label = new EquipmentLabel(Guid.NewGuid(), objectId, "qr", digest, 100, 200);
        Check(label.Covers(objectId, 100, 150, 199));
        Check(!label.Covers(objectId, 99, 150, 199));
        Check(!label.Covers(objectId, 100, 150, 200));
        Check(!label.Covers(objectId, 100, 200, 201));
        Check(!label.Covers(Guid.NewGuid(), 100, 150, 199));
        var place = new Place(Guid.NewGuid(), "A", "partial");
        var company = new Party(Guid.NewGuid(), "Company", "company");
        var person = new Party(Guid.NewGuid(), "Visitor", "person");
        var standard = new EquipmentPolicy("required", 20, new() { ["signature"] = 3 }, "Test");
        var local = new EquipmentPolicy(null, 90, null, "Local");
        Check(standard.Effective(local) == null);
        var policy = standard.Effective(local with { Categories = new() { ["signature"] = 7 } });
        Check(policy?.Categories?["signature"] == 7 && policy.Categories["proof"] == 90);
        var view = new EquipmentView((long)TenantPermission.EquipmentMask, 100, "Europe/Berlin", site, policy,
            [place], [company, person], []);
        CheckDutyStock(view, place);
        // A later physical assembly is an observation, not an implicit return.
        // An offline issue from before that boundary belongs to its old set.
        var boundary = 150L;
        var unit = Guid.NewGuid();
        var keyId = Guid.NewGuid();
        var priorState = new Custody("stored", place.Id, "good", true, Last: Guid.NewGuid(),
            Earliest: 75, Latest: 75, Composition: Guid.NewGuid(), AssembledAt: 75);
        var regular = new IssueRule("any", [], "none");
        var key = new EquipmentItem(keyId, new("Key", "key", place.Id, "Owner", "Site", null, null, null),
            Guid.NewGuid(), new("listed", [new(company.Id, 90, 110)], "none"), new("stored", place.Id, "good", true));
        var after = new EquipmentItem(unit, key.Details with { Kind = "keyset" },
            Guid.NewGuid(), regular, priorState with { Composition = Guid.NewGuid(), AssembledAt = boundary }, Members: []);
        var old = new TenantWork.BeforeAssembly(unit, Guid.NewGuid(), after.RuleRevision, priorState, [keyId]);
        TenantWork.BeforeAssembly[] before = [old, new(keyId, key.Revision, key.RuleRevision, new("contained"), null)];
        var delayed = new Movement(Guid.NewGuid(), unit, old.Revision, site, priorState.Last, "issue", true,
            Visitor: "Agent", Company: company.Id, Affiliation: true, Members: [keyId]);
        MovementDecision? Historical(Movement m, long last = 105, long issued = 80, EquipmentItem? changed = null) =>
            TenantWork.HistoricalDecision(view with { Items = [after, changed ?? key] }, after,
                m, before, boundary, issued, 100, last);
        Check(Historical(delayed) is { Hold: null, Recipient: "Agent · Company" } valid && valid.Next == after.Current);
        Check(Historical(delayed, 110) == null && Historical(delayed, boundary) == null && Historical(delayed, issued: 74) == null);
        Check(Historical(delayed with { Members = [] }) == null && Historical(delayed with { Revision = after.Revision }) == null);
        Check(Historical(delayed with { Affiliation = false, Company = null }) == null);
        Check(Historical(delayed, changed: key with { RuleRevision = Guid.NewGuid() }) == null);
        var empty = delayed with { Revision = after.Revision, Members = [] };
        Check(Equipment.Decide(view, after, empty, 155, 156)?.Next.Loan == empty.Id);
        Check(Equipment.Decide(view, after, empty, 100, 105) == null);
        var attached = key with { ContainedIn = unit, Current = new("contained") };
        var uncheckedSet = after with
        {
            Members = [keyId],
            Current = priorState with { Earliest = 130, Latest = 135 }
        };
        var employee = new Party(Guid.NewGuid(), "Employee", "employee", Guid.NewGuid());
        var online = regular with { Receipt = "passkey" };
        var onlineSet = uncheckedSet with { Rules = online };
        var handoff = new Movement(Guid.NewGuid(), unit, onlineSet.Revision, site, priorState.Last, "issue", true,
            Person: employee.Id, Members: [keyId]);
        var receiptView = view with { Parties = [employee], Items = [onlineSet, attached] };
        Check(Equipment.Decide(receiptView, onlineSet, handoff, 140, 141, previewPasskey: true) == null);
        receiptView = receiptView with { Items = [onlineSet, attached with { Rules = online }] };
        Check(Equipment.Decide(receiptView, onlineSet, handoff, 140, 141, previewPasskey: true)?.Next.Loan == handoff.Id);
        Check(Equipment.Decide(receiptView, onlineSet, handoff, 140, 141) == null);
        Check(Equipment.Reconcile(receiptView, onlineSet, handoff, 140, 141, null).Hold == "policy-or-evidence");
        Check(Equipment.OfflineReceipts(receiptView).Items.All(i => i.Rules.Mode == "closed"));
        var irregular = handoff with { Kind = "discrepancy", Reason = "Already issued", Missing = "unavailable" };
        Check(Equipment.Decide(receiptView, onlineSet, irregular, 140, 141)?.Next.Case == irregular.Id);

        var shortage = new Movement(Guid.NewGuid(), unit, uncheckedSet.Revision, site, priorState.Last, "found", true,
            Place: place.Id, Reason: "Missing key", Occurred: 100, Late: true, Members: [keyId],
            Inspection: "incomplete", Absent: [keyId]);
        Custody EarlierShortage(Custody current) =>
            Equipment.Decide(view, uncheckedSet with { Current = current }, shortage, 140, 145)!.Next;
        var gap = EarlierShortage(uncheckedSet.Current);
        Check(gap.Incomplete && gap.Absent!.Single() == keyId && gap.Case == shortage.Id
            && gap.Last == priorState.Last && gap.Earliest == 130);
        var checkedSet = uncheckedSet.Current with { CompleteFrom = 101 };
        Check(EarlierShortage(checkedSet) == checkedSet && EarlierShortage(checkedSet with { CompleteFrom = 100 }).Incomplete);
        var issuedSet = uncheckedSet.Current with { Status = "issued", Loan = Guid.NewGuid(), Place = null };
        Check(EarlierShortage(issuedSet) is { Incomplete: true, Place: null } openSet && openSet.Loan == issuedSet.Loan);
        var large = Enumerable.Range(0, 101).Select(_ => Guid.NewGuid()).Order().ToArray();
        var ring = uncheckedSet with { Members = large };
        var stock = view with
        {
            Items = [ring, .. large.Select(id => attached with { Id = id, Rules = new("any", [], "required") })]
        };
        var handover = empty with
        {
            Members = large,
            Previous = ring.Current.Last,
            Ink = Enumerable.Repeat((byte)13, 5120).ToArray()
        };
        var statement = Equipment.Declaration(ring, handover, "Agent · Company");
        Check(TenantWork.FitsSetCapture(large) && !TenantWork.FitsSetCapture(new Guid[1000]));
        Check(Equipment.Decide(stock, ring, handover, 150, 151) == null);
        Check(Equipment.Decide(stock, ring, handover with { Declaration = statement }, 150, 151)?.Next.Loan == handover.Id);
        Check(statement.EndsWith(string.Join(", ", large) + ".", StringComparison.Ordinal));

        var second = Guid.NewGuid();
        var pair = uncheckedSet with { Members = [keyId, second] };
        Custody Observe(Custody current, long at, string inspection, params Guid[] absent)
        {
            var move = shortage with
            {
                Id = Guid.NewGuid(),
                Previous = current.Last,
                Occurred = at,
                Inspection = inspection,
                Members = pair.Members,
                Absent = inspection == "incomplete" ? absent : null
            };
            return Equipment.Decide(view, pair with { Current = current }, move, 180, 185)!.Next;
        }
        foreach (var other in new Guid[][] { [second], [] })
        {
            var a = Observe(priorState, 90, "incomplete", keyId);
            var b = Observe(priorState, 110, "incomplete", other);
            var ab = Observe(a, 110, "incomplete", other);
            var ba = Observe(b, 90, "incomplete", keyId);
            Check(ab.Incomplete && ba.Incomplete && ab.Case == a.Case && ba.Case == b.Case);
            Check(ab.Absent!.SequenceEqual(other.Append(keyId).Order()) && ba.Absent!.SequenceEqual(ab.Absent));
            Check(ab.UnknownThrough == ba.UnknownThrough && (ab.UnknownThrough != null) == (other.Length == 0));
            var later = Observe(ba, 100, "complete");
            Check(later.Incomplete && later.Absent!.SequenceEqual(other) && later.Last == b.Last);
        }
        foreach (var current in new[] { uncheckedSet.Current, issuedSet, issuedSet with { Case = Guid.NewGuid() } })
        {
            var t21 = Observe(Observe(current, 100, "complete"), 90, "incomplete", keyId);
            var t12 = Observe(Observe(current, 90, "incomplete", keyId), 100, "complete");
            Check(t21 == t12 && t12.Case == current.Case);
            foreach (var result in new[] { t21, t12 })
                Check(!result.Incomplete && result.Absent == null && result.CompleteFrom == 100
                    && result.Last == current.Last && result.Place == current.Place && result.Loan == current.Loan);
            var newer = Observe(current, 110, "incomplete", keyId);
            Check(Observe(newer, 100, "complete").Absent!.Single() == keyId);
        }

        var unrelated = key with { Id = Guid.NewGuid() };
        var legacyView = Equipment.StandaloneStock(view with
        {
            Items = [after, attached, unrelated],
            Labels = [label with { Item = unit }, label with { Item = keyId }, label with { Item = unrelated.Id }]
        });
        Check(legacyView.Items.SequenceEqual([unrelated]) && legacyView.Labels is [var visible] && visible.Item == unrelated.Id);
        Check(Equipment.Decide(view, attached, delayed with { Item = keyId, Revision = key.Revision, Members = null }, 100, 105) == null);

        var seal = new SealState(label.Id, "000017", "unchecked", label.Id, 80, 80, Label: label.Id);
        var cabinet = key with { Id = place.Id, Details = key.Details with { Kind = "place" } };
        var tagged = attached with { Seal = seal };
        var modern = view with
        {
            Items = [cabinet, uncheckedSet, tagged, unrelated],
            Labels = [label with { Item = unit }, label with { Item = keyId }, label with { Item = unrelated.Id }]
        };
        var legacy = Equipment.WithoutSeals(modern);
        Check(legacy.Items.SequenceEqual([unrelated]) && legacy.Labels is [var retained] && retained.Item == unrelated.Id);
        var required = standard with { Checks = ["identity", "quantity", "condition", "number", "integrity"] };
        Check(required.Valid(true) && !(required with { Checks = ["number", "number"] }).Valid(true)
            && !(required with { Checks = ["unsupported"] }).Valid(true));
        Check(required.Effective(local with { Days = null })?.Checks?.SequenceEqual(required.Checks!) == true);
        Check(required.Effective(local with { Days = null, Checks = [] })?.Checks is []);
        var mandatory = modern with { Policy = required };
        Check(Equipment.WithoutSeals(mandatory) is { Items.Length: 0, Labels.Length: 0 });
        var reading = new SealInput("check", seal.Id, seal.Last, seal.Number, seal.Number, "intact");
        var inspection = new Movement(Guid.NewGuid(), keyId, key.Revision, site, null, "verify", true,
            Quantity: 1, Identity: true, CheckedCondition: "good", Seal: reading);
        foreach (var kind in new[] { "issue", "return", "found", "verify" })
        {
            var tested = inspection with { Kind = kind };
            Check(Equipment.Checks(mandatory, tagged, tested));
            Check(!Equipment.Checks(mandatory, tagged, tested with { Seal = null })
                && !Equipment.Checks(mandatory, tagged, tested with { Seal = reading with { Observed = null } })
                && !Equipment.Checks(mandatory, tagged, tested with { Seal = reading with { Status = "unchecked" } }));
        }
        var comparisonOnly = inspection with { Seal = reading with { Status = "unchecked" } };
        Check(Equipment.Checks(modern with { Policy = standard with { Checks = ["number"] } }, tagged, comparisonOnly));
        Check(Equipment.ObserveSeal(site, seal, comparisonOnly, 90)?.Status == "unchecked");
        foreach (var status in new[] { "broken", "missing", "mismatch", "unauthorized" })
        {
            var observation = status == "unauthorized"
                ? new SealInput("unauthorized", seal.Id, seal.Last, seal.Number)
                : reading with { Status = status, Observed = status switch { "missing" => null, "mismatch" => "17", _ => seal.Number } };
            var report = new Movement(Guid.NewGuid(), keyId, key.Revision, site, null, "seal", true, Seal: observation);
            Check(Equipment.ObserveSeal(site, seal, report, 95) == null);
            var outcome = Equipment.ObserveSeal(site, seal, report with { Reason = "Observed" }, 95)!;
            Check(outcome.Status == status && outcome.Case == report.Id && outcome.Label == null && outcome.Number == seal.Number);
            Check(Equipment.ObserveSeal(site, outcome, inspection with { Seal = reading with { Previous = report.Id } }, 100) == null);
        }

        foreach (var type in new[] { "key", "radio" })
        {
            var rule = new IssueRule("listed", [new(company.Id, 90, 120), new(person.Id, 90, 105)]);
            var item = new EquipmentItem(Guid.NewGuid(), new("One", type, place.Id, "Test", "Dispatch", null, null, null),
                Guid.NewGuid(), rule, new());
            Movement Change(string action) => new(Guid.NewGuid(), item.Id, item.Revision, site, item.Current.Last, action, true);
            MovementDecision? Apply(Movement m) => Equipment.Decide(view, item, m, 100, 105);
            Check(Apply(Change("issue") with { Person = person.Id }) == null);
            item = item with { Current = Apply(Change("verify") with { Place = place.Id, Condition = "good", Usable = true })!.Next };
            var issue = Change("issue") with { Visitor = "Test", Company = company.Id, Affiliation = true, Due = 200 };
            Check(Apply(issue) == null && Apply(issue with { Missing = "refused" }) == null);
            var original = new byte[5120];
            Array.Fill(original, (byte)1, 0, 500);
            issue = issue with { Ink = original, Declaration = Equipment.Declaration(item, issue, "Test · Company") };
            Check(Apply(issue with { Purpose = "changed" }) == null && Apply(issue with { Affiliation = false }) == null);
            Check(Apply(issue with { Confirmed = false }) == null && Apply(issue with { Policy = Guid.NewGuid() }) == null);
            Check(Equipment.Decide(view with { Permissions = (long)TenantPermission.ReadEquipment }, item, issue, 100, 105) == null);
            Check(Equipment.Decide(view, item, issue, 99, 120) == null);
            var prior = item;
            var loan = Apply(issue)!.Next;
            Check(loan.Loan == issue.Id && loan.Place == null);
            item = item with { Current = loan };
            Check(Apply(issue with { Id = Guid.NewGuid() })!.Hold == "concurrent");
            var take = Change("return") with { Place = place.Id };
            Check(Apply(take with { Visitor = "Never" }) == null && Apply(take with { Person = person.Id }) == null);
            Check(Apply(take with { Condition = "defective", Usable = true })!.Next is { Loan: null, Usable: false });
            var independent = take with { Previous = prior.Current.Last, Condition = "good", Usable = true };
            Check(Apply(independent) is { Hold: "concurrent", Next.Status: "uncertain" });
            Check(Equipment.Decide(view, item, independent, 90, 99) is { Hold: null, Next.Status: "issued" });
            Check(Equipment.Decide(view, item, independent, 106, 109) is { Hold: null, Next.Status: "stored", Next.Loan: null, Next.Usable: true });
            foreach (var action in new[] { "return", "found" })
            {
                var open = item with { Current = loan with { Earliest = 11999, Latest = 12001, Due = 16000 } };
                MovementDecision Late(long instant) => Equipment.Decide(view, open,
                    take with { Kind = action, Late = true, Occurred = instant, Reason = "Earlier shift" }, 12999, 13001)!;
                Check(Late(10000) == new MovementDecision(open.Current));
                foreach (var edge in new long[] { 11999, 12000, 12001 })
                {
                    var ambiguous = Late(edge);
                    Check(ambiguous.Hold == "concurrent" && ambiguous.Next.Status == "uncertain"
                        && ambiguous.Next.Loan == issue.Id && ambiguous.Next.Last == issue.Id && ambiguous.Next.Due == 16000);
                }
                Check(Late(12500) is { Hold: null, Next.Status: "stored", Next.Loan: null, Next.Latest: 12500 });
            }

            var found = Apply(Change("found") with { Place = place.Id })!.Next;
            Check(found.Case != null && found.Loan == null && found.Status == "stored");
            item = item with { Current = found, Rules = new("any", [], "none") };
            Check(Apply(Change("issue") with { Visitor = "Guest" })!.Next.Loan != null);
            Check(Apply(Change("resolve") with { Target = found.Case, Reason = "Verified" })!.Next.Case == null);
            foreach (var reason in new string?[] { null, "authority-changed" })
            {
                // Rule revision changed, or the actor was revoked after signing.
                item = reason == null ? prior with { Revision = Guid.NewGuid() } : prior;
                var held = Equipment.Reconcile(view, item, issue, 106, 109, reason);
                Check(held.Hold == (reason ?? "policy-or-evidence") && held.Next.Status == "uncertain"
                    && held.Next.Case == issue.Id && held.Next.Loan == null && !held.Next.Usable
                    && held.Next.Place == null && held.Next.Last == prior.Current.Last && held.Recipient == null);
                item = item with { Current = held.Next, Rules = new("any", [], "none") };
                var decline = Change("decline") with { Target = issue.Id, Reason = "Not accepted" };
                Check(Equipment.Decide(view, item, decline, 110, 111) == new MovementDecision(held.Next));
                var retry = Change("issue") with { Visitor = "Another" };
                Check(Equipment.Decide(view, item, retry, 112, 113) == null);
                Check(Equipment.Decide(view, item, decline with { Kind = "resolve" }, 112, 113) == null);
                var actual = Change("found") with { Place = place.Id, Condition = "good", Usable = true };
                Check(Equipment.Decide(view, item, actual, 109, 112) is { Hold: "concurrent", Next.Status: "uncertain" });
                var confirmed = Equipment.Decide(view, item, actual, 112, 114)!;
                Check(confirmed.Hold == null && confirmed.Next.Case == issue.Id && confirmed.Next.Status == "stored");
                item = item with { Current = confirmed.Next };
                Check(Equipment.Decide(view, item, retry with { Previous = actual.Id }, 116, 117)?.Next.Loan == retry.Id);
                Check(Equipment.Reconcile(view, item, issue, 106, 109, reason).Next == confirmed.Next);
            }
            item = prior with { Rules = IssueRule.Closed };
            Check(Apply(Change("issue") with { Emergency = true, Visitor = "Guest" }) == null);
            Check(Apply(Change("discrepancy") with { Reason = "Missing proof", Missing = "refused" })!.Next.Case != null);
            var emergency = new Emergency("once", "Callout", new(person.Id, 95, 115), "none", true, Guid.NewGuid());
            item = item with { Rules = IssueRule.Closed with { Emergency = emergency } };
            Check(Apply(Change("issue") with { Emergency = true, Visitor = "Guest" }) == null);
            var use = Apply(Change("issue") with { Emergency = true, Person = person.Id })!.Next;
            Check(use.UsedApproval == emergency.Approval && use.Case.HasValue);
            item = item with { Current = item.Current with { UsedApproval = emergency.Approval } };
            Check(Apply(Change("issue") with { Emergency = true, Person = person.Id }) == null);
        }
        Console.WriteLine("Individual custody, receipts, exceptions, retention and conflict decisions passed.");
    }
}
