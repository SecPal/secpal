// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#if SECPAL_ANDROID_WORK_QUALIFICATION
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.WebUtilities;

namespace SecPal.Work;

internal static class WorkOAuthCallback
{
    internal const string Path = "/work/android/callback";

    internal static IResult Render(HttpContext http, AndroidWorkPolicy policy)
    {
        var headers = http.Response.Headers;
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        headers["Referrer-Policy"] = "no-referrer";
        headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

        var link = AppReturnLink(http.Request, new Uri(policy.Origin));
        var action = link is null ? "" : $"<p><a rel=\"noreferrer\" href=\"{HtmlEncoder.Default.Encode(link)}\">Return to SecPal WORK</a></p>";
        return Results.Content($"""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>Return to SecPal WORK</title>
            </head>
            <body>
              <main>
                <h1>Return to SecPal WORK</h1>
                {action}
                <p>If sign-in did not finish, close this tab and start sign-in again in the app.</p>
              </main>
            </body>
            </html>
            """, "text/html; charset=utf-8", statusCode: link is null ? StatusCodes.Status400BadRequest : StatusCodes.Status200OK);
    }

    private static string? AppReturnLink(HttpRequest request, Uri issuer)
    {
        if (request.QueryString.Value is not { Length: > 0 and <= 6144 })
        {
            return null;
        }

        var query = request.Query;
        if (query.Count != 3 || query.Keys.Any(key => key is not ("code" or "state" or "iss"))
            || !ReadOpaque(query, "code", 4096, out var code) || !ReadOpaque(query, "state", 256, out var state)
            || !query.TryGetValue("iss", out var iss) || iss.Count != 1 || iss[0] != issuer.AbsoluteUri)
        {
            return null;
        }

        // Chrome resolves the BROWSABLE receiver using the package and HTTPS data URI.
        // Keep all intent directives literal and put OAuth fields only in the encoded query.
        return QueryHelpers.AddQueryString($"intent://{issuer.Authority}{Path}",
            new Dictionary<string, string?> { ["code"] = code, ["state"] = state, ["iss"] = issuer.AbsoluteUri })
            + $"#Intent;scheme=https;package={AndroidWorkPolicy.ApplicationId};action=android.intent.action.VIEW;end";
    }

    private static bool ReadOpaque(IQueryCollection query, string name, int maximumLength, out string? value)
    {
        value = query.TryGetValue(name, out var values) && values.Count == 1 ? values[0] : null;
        return value is { Length: > 0 } && value.Length <= maximumLength
            && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.');
    }
}
#endif
