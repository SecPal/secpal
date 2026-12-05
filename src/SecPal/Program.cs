using Microsoft.AspNetCore.Http.HttpResults;
using Npgsql;
using SecPal.Installation;

if (args is ["--migrate"])
{
    try
    {
        await using var database = OpenDatabase("SECPAL_MIGRATION_CONNECTION_FILE");
        await InstallationMigration.ApplyAsync(database);
        return 0;
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException or ArgumentException)
    {
        Console.Error.WriteLine("SecPal migration failed. Verify the migration credential, database availability and permissions.");
        return 1;
    }
}

var builder = WebApplication.CreateBuilder(args);
var unixSocket = builder.Configuration["SECPAL_HTTP_SOCKET"];
if (!string.IsNullOrEmpty(unixSocket))
{
    builder.WebHost.ConfigureKestrel(options => options.ListenUnixSocket(unixSocket));
}

builder.Services.AddSingleton(_ => OpenDatabase("SECPAL_RUNTIME_CONNECTION_FILE"));
builder.Services.AddSingleton<InstallationStatusStore>();
builder.Services.AddOpenApi(options =>
    options.OpenApiVersion = Microsoft.OpenApi.OpenApiSpecVersion.OpenApi3_1);
var app = builder.Build();

app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    if (!context.Request.Path.StartsWithSegments("/assets"))
    {
        headers.CacheControl = "no-store";
    }

    await next();
});

app.UseStaticFiles();
app.MapGet("/health/live", () => TypedResults.NoContent()).ExcludeFromDescription();
app.MapGet("/health/ready", async (HttpContext context) =>
{
    var status = await ReadStatus(context);
    return status is null
        ? Results.StatusCode(StatusCodes.Status503ServiceUnavailable)
        : Results.NoContent();
}).ExcludeFromDescription();
app.MapGet("/api/installation", async Task<Results<Ok<InstallationStatus>, StatusCodeHttpResult>> (HttpContext context) =>
{
    var status = await ReadStatus(context);
    return status is null
        ? TypedResults.StatusCode(StatusCodes.Status503ServiceUnavailable)
        : TypedResults.Ok(status);
})
.WithName("GetInstallation")
.Produces(StatusCodes.Status503ServiceUnavailable);

app.MapFallbackToFile("index.html");
app.MapFallback("/api/{**path}", () => Results.NotFound()).ExcludeFromDescription();

await app.RunAsync();
return 0;

static async Task<InstallationStatus?> ReadStatus(HttpContext context)
{
    try
    {
        return await context.RequestServices.GetRequiredService<InstallationStatusStore>()
            .ReadAsync(context.RequestAborted);
    }
    catch (Exception exception) when (exception is NpgsqlException or IOException or InvalidOperationException or ArgumentException)
    {
        return null;
    }
}

static NpgsqlDataSource OpenDatabase(string variable)
{
    var path = Environment.GetEnvironmentVariable(variable)
        ?? throw new InvalidOperationException("The database credential file is required.");
    var settings = new NpgsqlConnectionStringBuilder(File.ReadAllText(path).Trim())
    {
        IncludeErrorDetail = false,
        LogParameters = false,
        Timeout = 3,
        CommandTimeout = 5
    };
    return NpgsqlDataSource.Create(settings.ConnectionString);
}
