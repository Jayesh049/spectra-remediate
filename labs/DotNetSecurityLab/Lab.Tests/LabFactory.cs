using System.Net.Http.Json;
using System.Text.Json;
using Lab.Shared;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace Lab.Tests;

/// <summary>
/// Hosts one twin in-process with its own SQLite file, so tests never share state and never touch
/// anything outside the temp directory.
/// </summary>
public sealed class LabFactory<TMarker> : WebApplicationFactory<TMarker> where TMarker : class
{
    private readonly string _databasePath = Path.Combine(Path.GetTempPath(), $"spectra-lab-test-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, configuration) =>
        {
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                [LabHost.ConnectionStringKey] = $"Data Source={_databasePath};Cache=Shared",
                ["Spectra:Observer:Enabled"] = "false",
            });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try { File.Delete(_databasePath); } catch (IOException) { }
    }
}

/// <summary>Which twin a test talks to, and how it is expected to behave under attack.</summary>
public enum Twin { Vulnerable, Secure }

public enum Expectation { Injectable, Hardened }

public static class Expectations
{
    /// <summary>
    /// The verification harness (Phase 12) runs these tests against a Vulnerable tree that has just been
    /// fixed; with SPECTRA_EXPECT_SECURE set the Vulnerable twin must behave like the Secure one.
    /// </summary>
    public static Expectation For(Twin twin)
    {
        if (twin == Twin.Secure) return Expectation.Hardened;
        var forced = Environment.GetEnvironmentVariable("SPECTRA_EXPECT_SECURE");
        return string.Equals(forced, "1", StringComparison.Ordinal) || string.Equals(forced, "true", StringComparison.OrdinalIgnoreCase)
            ? Expectation.Hardened
            : Expectation.Injectable;
    }
}

public sealed class Twins : IDisposable
{
    private readonly LabFactory<Lab.Vulnerable.VulnerableApp> _vulnerable = new();
    private readonly LabFactory<Lab.Secure.SecureApp> _secure = new();

    public HttpClient Client(Twin twin) => twin == Twin.Vulnerable ? _vulnerable.CreateClient() : _secure.CreateClient();

    public void Dispose()
    {
        _vulnerable.Dispose();
        _secure.Dispose();
    }
}

public record ProductRow(int Id, string Sku, string Name, string Category, decimal Price);

public static class Http
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static async Task<(HttpResponseMessage Response, List<ProductRow> Rows)> GetProducts(HttpClient client, string url)
    {
        var response = await client.GetAsync(url);
        if (!response.IsSuccessStatusCode) return (response, []);
        var rows = await response.Content.ReadFromJsonAsync<List<ProductRow>>(Json) ?? [];
        return (response, rows);
    }
}
