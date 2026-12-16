// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using System.Numerics;
using System.Text.Json.Serialization;

namespace SecPal.Tenants;

internal sealed record Place(Guid Id, string Name, string Control);
internal sealed record Party(Guid Id, string Name, string Kind, Guid? Employee = null);
internal sealed record Individual(string Name, string Kind, Guid Home, string? Owner = null, string? ManagedBy = null,
    string? Inventory = null, string? Serial = null, string? Mark = null, string? Unit = null, bool DisposableSeal = false);
internal sealed record RecipientWindow(Guid Party, long? From, long? Until)
{
    internal bool Covers(long first, long last) => (!From.HasValue || From <= first) && (!Until.HasValue || last < Until);
}
internal sealed record Emergency(string Mode, string Reason, RecipientWindow Recipient, string Receipt, bool Review, Guid Approval);
internal sealed record IssueRule(string Mode, RecipientWindow[] Allowed, string? Receipt = null,
    bool Purpose = false, bool Deadline = false, Emergency? Emergency = null)
{
    internal static IssueRule Closed => new("closed", []);
    internal bool Valid(Party[] parties)
    {
        bool Known(RecipientWindow? window) => window is not null && parties.Any(p => p.Id == window.Party)
            && (window.From is null || window.Until is null || window.From < window.Until);
        return (Mode is "any" or "listed" or "closed") && Allowed is { Length: <= 100 }
            && Allowed.All(Known) && (Mode == "listed") == (Allowed.Length > 0)
            && (Receipt is null or "none" or "optional" or "required" or "passkey")
            && (Emergency is null || Emergency is
            {
                Mode: "prior" or "once", Receipt: "none" or "required" or "optional" or "passkey",
                Recipient: { From: not null, Until: not null }
            } e && Known(e.Recipient) && Equipment.Valid(e.Reason, 160)
                && e.Approval != Guid.Empty);
    }
}

internal sealed record EquipmentPolicy(string? Receipt, int? Days, Dictionary<string, int>? Categories,
    string Purpose, bool Journal = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? Checks = null)
{
    internal static readonly string[] Kinds = ["movement", "person", "proof", "signature"];
    internal bool Valid(bool standard) => (Receipt is "none" or "required" or "optional" or "passkey" || !standard && Receipt is null)
        && (Checks == null || Checks.Length <= 5 && Checks.Distinct().Count() == Checks.Length
            && Checks.All(c => c is "quantity" or "identity" or "condition" or "integrity" or "number"))
        && Equipment.Valid(Purpose, 160) && (Days is >= 1 and <= 36500 || !standard && Days is null)
        && (Categories is null || Categories.All(p => Kinds.Contains(p.Key) && p.Value is >= 1 and <= 36500));

    internal EquipmentPolicy? Effective(EquipmentPolicy? site)
    {
        var result = new Dictionary<string, int>();
        foreach (var kind in Kinds)
        {
            var category = Categories?.GetValueOrDefault(kind) ?? 0;
            var combined = site?.Categories?.GetValueOrDefault(kind) ?? 0;
            if (combined == 0 && category > 0 && site?.Days is int days && days != category) return null;
            result[kind] = combined > 0 ? combined : category > 0 ? category : site?.Days ?? Days!.Value;
        }
        return new(site?.Receipt ?? Receipt, site?.Days ?? Days, result, site?.Purpose ?? Purpose, site?.Journal ?? false, site?.Checks ?? Checks);
    }
}
internal sealed record Custody(string Status = "unchecked", Guid? Place = null, string Condition = "unchecked",
    bool Usable = false, Guid? Loan = null, long? Due = null, Guid? Case = null, Guid? Last = null,
    long? Earliest = null, long? Latest = null, Guid? UsedApproval = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Composition = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? AssembledAt = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Incomplete = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid[]? Absent = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? CompleteFrom = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long[]? AbsentThrough = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? UnknownThrough = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool HistoricalGapCase = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Personal = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] StockLevel[]? Levels = null);
internal sealed record SealState(Guid Id, string Number, string Status, Guid Last, long Starts, long Latest,
    Guid? Case = null, Guid? Label = null, string? Kind = null, string? Digest = null);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record SealInput(string Action, Guid? Assignment = null, Guid? Previous = null, string? Expected = null,
    string? Observed = null, string? Status = null, string? Number = null, LabelInput? Medium = null, bool Identify = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? NfcDigest = null);
internal sealed record EquipmentItem(Guid Id, Individual Details, Guid Revision, IssueRule Rules, Custody Current,
    string? Recipient = null, Guid[]? Members = null, Guid? ContainedIn = null, SealState? Seal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SealUncertain = false)
{
    internal Guid RuleRevision { get; init; } = Revision;
}
internal sealed record EquipmentView(long Permissions, long Now, string Zone, Guid Revision, EquipmentPolicy? Policy,
    Place[] Places, Party[] Parties, EquipmentItem[] Items, EquipmentPolicy? Standard = null, EquipmentPolicy? Local = null, Guid[]? Blocked = null,
    Guid? LabelScope = null, EquipmentLabel[]? Labels = null, bool StockEnabled = false, StockRecord[]? History = null);
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed record Movement(Guid Id, Guid Item, Guid Revision, Guid Policy, Guid? Previous, string Kind, bool Confirmed,
    Guid? Place = null, string? Condition = null, bool? Usable = null, Guid? Person = null, string? Visitor = null,
    Guid? Company = null, bool Affiliation = false, string? Purpose = null, long? Due = null, string? Reason = null,
    bool Emergency = false, string? Declaration = null, byte[]? Ink = null, Guid? Target = null,
    long? Occurred = null, bool Late = false, string? Missing = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Label = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid[]? Members = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Inspection = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid[]? Absent = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SealInput? Seal = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Quantity = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Identity = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CheckedCondition = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Personal = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Movement[]? Additional = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? Source = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] StockInput? Stock = null)
{
    // Only the server can split a validated joint declaration into individual statements.
    internal PasskeyReceipt? Passkey { get; init; }
    internal bool JointReceipt { get; init; }
}
internal sealed record MovementDecision(Custody Next, string? Hold = null, string? Recipient = null);
internal static partial class Equipment
{
    internal static bool Valid(string? text, int limit = 100) => TenantProfile.Label(text, limit) == text && text is not null;
    internal static bool Optional(string? text, int limit = 100) => text is null || Valid(text, limit);

    internal static EquipmentView StandaloneStock(EquipmentView view)
    {
        var items = view.Items.Where(i => i.Details.Kind != "keyset" && i.ContainedIn == null).ToArray();
        var ids = items.Select(i => i.Id).ToHashSet();
        return view with { Items = items, Labels = view.Labels?.Where(l => ids.Contains(l.Item)).ToArray() };
    }

    // Older clients understand closed issue rules. Preserve intake, observations
    // and independently authorized emergency paths in the same offline grant.
    internal static EquipmentView OfflineReceipts(EquipmentView view) => view with
    {
        Items = view.Items.Select(item =>
        {
            var rule = item.Rules;
            if ((rule.Receipt ?? view.Policy?.Receipt) == "passkey")
                rule = rule with { Mode = "closed", Allowed = [] };
            if (rule.Emergency?.Receipt == "passkey") rule = rule with { Emergency = null };
            return item with { Rules = rule };
        }).ToArray()
    };

    internal static EquipmentView WithoutSeals(EquipmentView view)
    {
        var excluded = view.Items.Where(i => i.Seal != null || i.SealUncertain || i.Details.Kind == "place")
            .Select(i => i.ContainedIn ?? i.Id).ToHashSet();
        var items = view.Policy?.Checks is { Length: > 0 } ? [] :
            view.Items.Where(i => !excluded.Contains(i.ContainedIn ?? i.Id)).ToArray();
        var ids = items.Select(i => i.Id).ToHashSet();
        return view with { Items = items, Labels = view.Labels?.Where(l => ids.Contains(l.Item)).ToArray() };
    }

    internal static TenantPermission Required(Movement m) => m.Kind != "seal" ? Required(m.Kind) : m.Seal?.Action switch
    {
        "apply" or "reseal" or "open" => TenantPermission.IssueEquipment,
        "check" or "unauthorized" => TenantPermission.DocumentEquipment,
        "resolve" => TenantPermission.ResolveEquipment,
        _ => TenantPermission.Catalog
    };

    internal static TenantPermission Required(string kind) => kind switch
    {
        "issue" or "transfer" or "consume" or "relocate" => TenantPermission.IssueEquipment,
        "return" or "receive" or "supply" => TenantPermission.ReceiveEquipment,
        "count" or "inspect" or "found" or "observe" or "discrepancy" or "correct" or "verify" => TenantPermission.DocumentEquipment,
        "adjust" or "settle" or "retire" or "resolve" or "decline" => TenantPermission.ResolveEquipment,
        _ => TenantPermission.Catalog
    };

    // The raster is the original. No timing, pressure, stroke ordering or device coordinates.
    internal static bool Marked(byte[]? ink) => ink is { Length: 5120 } && ink.Sum(b => BitOperations.PopCount(b)) is >= 16 and < 40960;

    internal static string Declaration(EquipmentItem item, Movement m, string recipient) =>
        $"Ich bestätige den Empfang von {item.Details.Name} ({item.Id:D}) als {recipient}. Zweck: {m.Purpose ?? "–"}. Rückgabe (UTC): " +
        (m.Due is long due ? DateTimeOffset.FromUnixTimeMilliseconds(due).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture) : "–")
        + $". Ausnahme: {(m.Emergency ? item.Rules.Emergency?.Reason : "–")}. Vorgang: {m.Id:D}."
        + (m.Members == null ? "" : $" Satzumfang: {(m.Members.Length == 0 ? "ohne Einzelregistrierung" : string.Join(", ", m.Members))}.")
        + (m.Personal ? " Persönliche Überlassung." : "");

    // A verified, retained report can contradict availability without granting
    // authority, creating a loan or advancing the accepted movement chain.
    internal static MovementDecision Reconcile(EquipmentView view, EquipmentItem item, Movement m,
        long first, long last, string? withholding)
    {
        if (withholding == null && Decide(view, item, m, first, last) is { } accepted) return accepted;
        var current = item.Current;
        var through = withholding == "capture-time" ? view.Now : last;
        if (m.Confirmed && (m.Kind is "issue" or "discrepancy" or "observe" or "transfer" or "retire" or "inspect" || m.Inspection == "incomplete")
            && !(current.Status == "stored" && current.Last != m.Previous && current.Earliest > through
                && (m.Inspection != "incomplete" || current.CompleteFrom > through)))
            current = Uncertain(current, m.Id, through);
        return new(current, withholding ?? "policy-or-evidence");
    }

    internal static Custody Uncertain(Custody current, Guid id, long through) =>
        current with
        {
            Status = "uncertain",
            Case = current.Case ?? id,
            HistoricalGapCase = false,
            Latest = Math.Max(current.Latest ?? through, through),
            Place = null,
            Usable = false
        };

    // Completeness and custody have separate timelines. Keep one upper
    // bound per absent ID (in the same sorted order) and one for unnamed
    // gaps. Only a strictly later complete inspection supersedes a gap.
    private static Custody Inspect(Custody c, Movement m, long from, long to)
    {
        if (m.Inspection is not ("complete" or "incomplete") || c.CompleteFrom > to) return c;
        var complete = m.Inspection == "complete" ? Math.Max(from, c.CompleteFrom ?? 0) : c.CompleteFrom;
        var missing = new Dictionary<Guid, long>();
        var unknown = c.UnknownThrough;
        var prior = c.Absent ?? [];
        // Pre-update projections have no per-key time. Their last confirmed
        // observation bounds any previously known shortage.
        var fallback = c.Latest ?? long.MaxValue;
        if (c.Incomplete && prior.Length == 0) unknown ??= fallback;
        for (var i = 0; i < prior.Length; i++)
        {
            var through = c.AbsentThrough?[i] ?? fallback;
            if (!(complete > through)) missing[prior[i]] = through;
        }
        if (complete > unknown) unknown = null;
        if (m.Inspection == "incomplete")
        {
            if (m.Absent is not { Length: > 0 }) unknown = Math.Max(unknown ?? 0, to);
            foreach (var id in m.Absent ?? []) missing[id] = Math.Max(missing.GetValueOrDefault(id), to);
        }
        var incomplete = unknown.HasValue || missing.Count > 0;
        var ids = incomplete ? missing.Keys.Order().ToArray() : null;
        return c with
        {
            Incomplete = incomplete,
            CompleteFrom = complete,
            Absent = ids,
            AbsentThrough = ids?.Select(id => missing[id]).ToArray(),
            UnknownThrough = unknown,
            Case = incomplete ? c.Case ?? m.Id : c.Case
        };
    }

    internal static MovementDecision? Decide(EquipmentView view, EquipmentItem item, Movement m, long first, long last,
        bool previewPasskey = false)
    {
        var annotation = m.Kind is "correct" or "decline";
        if (m.Stock != null || item.Details.Kind == "material" && !annotation || m.Additional != null || m.Personal && m.Kind != "issue") return null;
        if ((item.ContainedIn != null || item.Details.Kind == "place") && !annotation || !Checks(view, item, m)) return null;
        var c = item.Current;
        var isSet = item.Details.Kind == "keyset";
        var stored = m.Kind is "transfer" or "retire" or "inspect";
        if (stored != m.Source.HasValue || stored && (m.Source == Guid.Empty || !view.Places.Any(p => p.Id == m.Source))
            || m.Kind == "transfer" && (m.Place == null || m.Place == m.Source)
            || m.Kind == "inspect" && m.Place != m.Source
            || m.Kind == "retire" && (m.Place != null || m.Usable != null || m.Condition != null)
            || m.Kind is "transfer" or "retire" && (c.Incomplete || m.Inspection == "incomplete")) return null;
        var inspecting = isSet && m.Place.HasValue && m.Kind is "found" or "verify" or "return" or "resolve" or "receive" or "inspect" or "transfer";
        if (isSet && !annotation ? m.Members == null || item.Members == null || !item.Members.SequenceEqual(m.Members)
            : m.Members != null) return null;
        if (inspecting ? m.Inspection is not ("unchecked" or "complete" or "incomplete") : m.Inspection != null) return null;
        if (m.Inspection == "incomplete"
            ? m.Reason == null || m.Absent is { } absent && (absent.Distinct().Count() != absent.Length || absent.Except(item.Members!).Any())
            : m.Absent != null) return null;
        if (m.Kind == "resolve" && (m.Inspection == "incomplete" || c.Incomplete && m.Inspection != "complete")
            || c.Incomplete && m.Kind == "issue"
            || c.AssembledAt > (m.Occurred ?? first)) return null;
        if (view.Policy is null || !m.Confirmed || m.Item != item.Id || m.Id == Guid.Empty || m.Id == m.Previous
            || m.Revision != item.Revision || m.Policy != view.Revision || first > last
            || (view.Permissions & (long)Required(m.Kind)) != (long)Required(m.Kind)
            || !Optional(m.Reason, 250) || !Optional(m.Purpose, 160) || !Optional(m.Visitor)
            || m.Due is < 1 or > 253402300799999 || m.Occurred is < 1 || m.Occurred > last
            || m.Late != m.Occurred.HasValue || m.Late && (m.Kind == "issue" || m.Reason is null)
            || m.Condition is not (null or "good" or "damaged" or "unchecked" or "defective")
            || m.Place is Guid place && !view.Places.Any(p => p.Id == place)) return null;
        var outgoing = m.Kind is "issue" or "discrepancy";
        if (m.Kind is "issue" or "discrepancy" && (m.Condition != null || m.Usable != null)
            || m.Kind is "observe" or "correct" or "decline" && (m.Condition != null || m.Usable != null || m.Place != null)) return null;
        if (!outgoing && (m.Person != null || m.Company != null || m.Visitor != null || m.Affiliation || m.Emergency
            || m.Purpose != null || m.Due != null || m.Ink != null || m.Declaration != null || m.Missing != null)) return null;
        if ((m.Kind is "correct" or "resolve" or "decline") != m.Target.HasValue) return null;
        if (m.Kind is "correct" or "observe" or "resolve" or "decline" or "discrepancy" && m.Reason is null) return null;
        // An annotation addresses its original. It never advances or
        // invalidates physical custody, even if a stale form was submitted.
        if (annotation) return m.Previous == c.Last && !m.Late && m.Label == null ? new(c) : null;
        if (m.Kind == "resolve" && m.Target != c.Case) return null;
        var from = m.Occurred ?? first;
        var to = m.Occurred ?? last;
        var condition = m.CheckedCondition ?? m.Condition ?? c.Condition;
        var usable = condition is "good" or "damaged" && (m.Usable ?? c.Usable);
        var inspected = Inspect(c, m, from, to);
        if (m.Kind == "resolve" && inspected.Incomplete) return null;
        var next = inspected with
        {
            Last = m.Id,
            Earliest = from,
            Latest = to,
            Condition = condition,
            Usable = usable,
            HistoricalGapCase = false
        };
        if (m.Previous != c.Last || to < c.Earliest || (m.Late || c.Status == "uncertain" && m.Place.HasValue) && from <= c.Latest)
        {
            // A physically identified intake separated in time from the current
            // observation can be ordered without using server arrival time.
            if (m.Kind is "found" or "return" && m.Place.HasValue)
            {
                if (to < c.Earliest && c.Status is "stored" or "issued")
                {
                    // Undo only the provisional case opened by an earlier
                    // shortage if an intervening complete check settles it.
                    if (c.HistoricalGapCase && !inspected.Incomplete)
                        return new(inspected with { Case = null, HistoricalGapCase = false });
                    if (c.Case == null && inspected.Incomplete)
                        return new(inspected with { HistoricalGapCase = true });
                    return new(inspected);
                }
                if (from > c.Latest && c.Status != "uncertain")
                    return new(next with
                    {
                        Status = "stored",
                        Place = m.Place,
                        Loan = null,
                        Personal = false,
                        Due = null,
                        Case = c.Case ?? m.Id,
                        Usable = m.Usable == true && usable
                    });
            }
            return new(Uncertain(c, m.Id, to), "concurrent");
        }
        switch (m.Kind)
        {
            case "observe":
                return new(next with { Status = "uncertain", Case = c.Case ?? m.Id });
            case "resolve" when c.Case == m.Target && m.Place is null && c.Status != "uncertain":
                return new(c with { Case = null });
            case "return" when c.Loan == null:
                return null;
            case "transfer" or "inspect" or "retire" when c.Status != "stored" || c.Loan != null || c.Place != m.Source:
                return null;
            case "retire":
                return new(next with { Status = "retired", Place = null, Usable = false });
            case "receive" when c.Status is not ("retired" or "unchecked"):
            case "verify" when c.Status != "unchecked":
                return null;
            case "return" or "found" or "verify" or "resolve" or "transfer" or "inspect" or "receive":
                if (m.Place is null || m.Kind == "resolve" && c.Case != m.Target) return null;
                return new(next with
                {
                    Status = "stored",
                    Place = m.Place,
                    Loan = null,
                    Personal = false,
                    Due = null,
                    Case = m.Kind == "resolve" ? null : c.Case ?? (m.Kind == "found" || next.Incomplete || ShortCount(item, m) ? m.Id : null)
                });
        }
        if (!outgoing || m.Place.HasValue || m.Person.HasValue && m.Visitor != null || m.Company.HasValue != m.Affiliation
            || m.Kind == "issue" && m.Emergency && view.Blocked?.Contains(item.Id) == true || m.Due <= to || m.Missing is not (null or "refused" or "cancelled" or "unavailable")) return null;
        var person = view.Parties.SingleOrDefault(p => p.Id == m.Person && p.Kind != "company");
        var company = view.Parties.SingleOrDefault(p => p.Id == m.Company && p.Kind == "company");
        if (m.Personal && (person is not { Kind: "employee", Employee: not null } || m.Company != null)
            || m.Person.HasValue && person is null || m.Company.HasValue && company is null) return null;
        string? recipient = person?.Name ?? m.Visitor;
        if (company != null && recipient != null) recipient += " · " + company.Name;
        var rule = item.Rules;
        bool Match(RecipientWindow w) => (w.Party == person?.Id || w.Party == company?.Id) && w.Covers(first, last);
        var exception = m.Emergency ? rule.Emergency : null;
        if (m.Kind == "issue" && (recipient is null || c.Status != "stored" || !c.Usable || !usable
            || rule.Purpose && m.Purpose is null || rule.Deadline && !m.Due.HasValue
            || (m.Emergency ? exception is null || !Match(exception.Recipient)
                || exception.Mode == "once" && c.UsedApproval == exception.Approval
                : rule.Mode == "closed" || rule.Mode == "listed" && !rule.Allowed.Any(Match)))) return null;
        var receipt = exception?.Receipt ?? rule.Receipt ?? view.Policy.Receipt;
        if (m.Kind == "issue" && (receipt == "passkey") != (m.Passkey != null || previewPasskey)) return null;
        // An exception applies only to the item whose approver issued it.
        // Each member still needs its own ordinary, time-valid permission.
        var byId = item.Members is { Length: > 0 } ? view.Items.ToDictionary(i => i.Id) : null;
        foreach (var key in item.Members ?? [])
        {
            var member = byId!.GetValueOrDefault(key);
            if (member == null || member.ContainedIn != item.Id || member.Details.Kind != "key") return null;
            var required = member.Rules;
            if (m.Kind == "issue" && (required.Mode == "closed" || required.Mode == "listed" && !required.Allowed.Any(Match)
                || required.Purpose && m.Purpose == null || required.Deadline && !m.Due.HasValue)) return null;
            var mode = required.Receipt ?? view.Policy.Receipt;
            if (m.Kind == "issue" && (mode == "passkey") != (m.Passkey != null || previewPasskey)) return null;
            if (mode == "required" || receipt == "none") receipt = mode;
        }
        if (m.Ink != null ? !Marked(m.Ink) || receipt == "none" && !m.JointReceipt || m.Missing != null || recipient == null
                || m.Declaration != Declaration(item, m, recipient)
            : m.Declaration != null || m.Kind == "issue" && receipt == "required") return null;
        return new(next with
        {
            Status = "issued",
            Place = null,
            Loan = m.Id,
            Personal = m.Personal,
            Due = m.Due,
            UsedApproval = exception?.Mode == "once" ? exception.Approval : c.UsedApproval,
            Case = c.Case ?? (m.Kind == "discrepancy" || exception?.Review == true ? m.Id : null)
        }, null, recipient);
    }
}
