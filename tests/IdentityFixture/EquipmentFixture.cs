// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Tenants;

internal static class EquipmentFixture
{
    internal static void Exercise()
    {
        static void Check(bool ok)
        {
            if (!ok) throw new InvalidOperationException("Equipment fixture failed");
        }
        var site = Guid.NewGuid();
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
            var found = Apply(Change("found") with { Place = place.Id })!.Next;
            Check(found.Case != null && found.Loan == null && found.Status == "stored");
            item = item with { Current = found, Rules = new("any", [], "none") };
            Check(Apply(Change("issue") with { Visitor = "Guest" })!.Next.Loan != null);
            Check(Apply(Change("resolve") with { Target = found.Case, Reason = "Verified" })!.Next.Case == null);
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
