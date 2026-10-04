using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Spectra.Observer.Tests;

/// <summary>
/// Stands in for the SPECTRA API's <c>POST /traffic/events</c>: a real HTTP listener on loopback that keeps
/// every batch it receives, exactly as it arrived.
/// </summary>
public sealed class Collector : IAsyncDisposable
{
    private readonly WebApplication _app;
    public ConcurrentQueue<ReceivedBatch> Batches { get; } = new();
    public string Url { get; private set; } = string.Empty;

    private Collector(WebApplication app) => _app = app;

    public static async Task<Collector> StartAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var app = builder.Build();
        var collector = new Collector(app);
        app.MapPost("/traffic/events", async (HttpContext ctx) =>
        {
            using var reader = new StreamReader(ctx.Request.Body);
            var body = await reader.ReadToEndAsync();
            collector.Batches.Enqueue(new ReceivedBatch(
                ctx.Request.Headers.Authorization.ToString(),
                ctx.Request.Headers["x-spectra-observer"].ToString(),
                body,
                JsonDocument.Parse(body)));
            // SPECTRA_OBSERVER_DUMP=<dir>: keep every batch as a file, so the API's own tests can replay real observer output.
            if (Environment.GetEnvironmentVariable("SPECTRA_OBSERVER_DUMP") is { Length: > 0 } dir)
            {
                Directory.CreateDirectory(dir);
                await File.WriteAllTextAsync(Path.Combine(dir, $"batch-{DateTime.UtcNow:HHmmssfff}-{Guid.NewGuid():N}.json"), body);
            }
            return Results.Accepted(null, new { accepted = 1 });
        });
        await app.StartAsync();
        collector.Url = app.Urls.First() + "/traffic/events";
        return collector;
    }

    /// <summary>Waits until at least <paramref name="count"/> events have arrived, or fails after the timeout.</summary>
    public async Task<List<JsonElement>> WaitForEventsAsync(int count, TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(10));
        while (DateTime.UtcNow < deadline)
        {
            var events = Events().ToList();
            if (events.Count >= count) return events;
            await Task.Delay(50);
        }
        throw new TimeoutException($"Collector received {Events().Count()} events, wanted {count}. Batches: {Batches.Count}");
    }

    public IEnumerable<JsonElement> Events()
        => Batches.SelectMany(b => b.Json.RootElement.GetProperty("events").EnumerateArray());

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

public sealed record ReceivedBatch(string Authorization, string ObserverHeader, string RawBody, JsonDocument Json);
