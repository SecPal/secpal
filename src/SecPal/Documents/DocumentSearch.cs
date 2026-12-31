// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

using SecPal.Identity;

namespace SecPal.Documents;

internal sealed partial class PersonalDocuments
{
    private sealed record Hit(Guid Id, Guid ViewId, int Page, int First, int Last);
    private sealed record Missing(Guid Id, Guid ViewId, int Page, bool Retry);

    // Scan only the selected authorized pages. No plaintext index, token hashes,
    // result cache, snippets or query in the URL or database. One hit per page;
    // the viewer can continue from these zero-based inclusive word indices.
    internal Task<IResult> SearchAsync(ManagedSession session, DocumentSelection[] selection, string query,
        HttpContext http) => WithUseAsync(session, selection, http, (documents, current, token) =>
    {
        var needle = Fold(string.Join(' ', query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)));
        var hits = new List<Hit>();
        var missing = new List<Missing>();
        foreach (var document in documents)
        {
            var entry = document.Entry;
            for (var page = 1; page <= document.Count; page++)
            {
                token.ThrowIfCancellationRequested();
                var words = store.ReadText(entry, page);
                if (words is not { Length: > 0 })
                {
                    missing.Add(new(entry.Case.Id, entry.ViewId, page, words is null));
                    continue;
                }
                var folded = words.Select(word => Fold(word.Text)).ToArray();
                var start = string.Join(' ', folded).IndexOf(needle, StringComparison.Ordinal);
                if (start < 0) continue;
                var first = 0;
                while (start >= folded[first].Length) start -= folded[first++].Length + 1;
                var last = first;
                var end = start + needle.Length;
                while (end > folded[last].Length) end -= folded[last++].Length + 1;
                hits.Add(new(entry.Case.Id, entry.ViewId, page, first, last));
            }
        }
        return WriteAsync(http, new { hits, missing }, current, token);
    });

    private static string Fold(string value) => value.Normalize().ToLowerInvariant();
}
