using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Spectra.Observer;

/// <summary>Where finished events go. The middleware never waits on this.</summary>
public interface IObserverSink
{
    /// <summary>Accepts an event or drops it; must not throw and must not block the request.</summary>
    bool TryEnqueue(ObserverEvent evt);
}

/// <summary>
/// Batches events and POSTs them to <c>/traffic/events</c> on a background loop. The application's request path
/// only ever pays for a channel write; if SPECTRA is down the oldest events are dropped and counted.
/// </summary>
public sealed class HttpObserverSink : IObserverSink, IHostedService, IAsyncDisposable
{
    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    private readonly Channel<ObserverEvent> _queue;
    private readonly HttpClient _http;
    private readonly IOptionsMonitor<SpectraObserverOptions> _options;
    private readonly ILogger<HttpObserverSink> _logger;
    private readonly CancellationTokenSource _stopping = new();
    private Task? _loop;
    private long _dropped;
    private long _sent;
    private long _failed;

    public HttpObserverSink(HttpClient http, IOptionsMonitor<SpectraObserverOptions> options, ILogger<HttpObserverSink> logger)
    {
        _http = http;
        _options = options;
        _logger = logger;
        var capacity = Math.Max(100, options.CurrentValue.MaxQueue);
        _queue = Channel.CreateBounded<ObserverEvent>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
    }

    public long Dropped => Interlocked.Read(ref _dropped);
    public long Sent => Interlocked.Read(ref _sent);
    public long Failed => Interlocked.Read(ref _failed);

    public bool TryEnqueue(ObserverEvent evt)
    {
        if (_queue.Writer.TryWrite(evt)) return true;
        Interlocked.Increment(ref _dropped);
        return false;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _loop ??= Task.Run(() => RunAsync(_stopping.Token), CancellationToken.None);
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _queue.Writer.TryComplete();
        if (_loop is null) return;
        // Give the loop a moment to drain, then let go: shutting the host down must not hang on SPECTRA.
        var finished = await Task.WhenAny(_loop, Task.Delay(TimeSpan.FromSeconds(3), cancellationToken)).ConfigureAwait(false);
        if (finished != _loop) _stopping.Cancel();
    }

    private async Task RunAsync(CancellationToken ct)
    {
        var batch = new List<ObserverEvent>();
        var reader = _queue.Reader;
        try
        {
            while (await reader.WaitToReadAsync(ct).ConfigureAwait(false))
            {
                var options = _options.CurrentValue;
                var deadline = DateTime.UtcNow + options.FlushInterval;
                batch.Clear();
                while (batch.Count < Math.Max(1, options.BatchSize) && reader.TryRead(out var evt)) batch.Add(evt);
                while (batch.Count < Math.Max(1, options.BatchSize) && DateTime.UtcNow < deadline)
                {
                    var remaining = deadline - DateTime.UtcNow;
                    if (remaining <= TimeSpan.Zero) break;
                    using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    wait.CancelAfter(remaining);
                    try
                    {
                        if (!await reader.WaitToReadAsync(wait.Token).ConfigureAwait(false)) break;
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        break;
                    }
                    while (batch.Count < Math.Max(1, options.BatchSize) && reader.TryRead(out var evt)) batch.Add(evt);
                }
                if (batch.Count > 0) await SendAsync(batch, options, ct).ConfigureAwait(false);
            }
            // Channel completed: drain what is left.
            batch.Clear();
            while (reader.TryRead(out var evt)) batch.Add(evt);
            if (batch.Count > 0) await SendAsync(batch, _options.CurrentValue, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Host stopping.
        }
    }

    /// <summary>One POST. Failures are logged without the payload and never retried into the request path.</summary>
    public async Task<bool> SendAsync(IReadOnlyList<ObserverEvent> events, SpectraObserverOptions options, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(options.Endpoint) || string.IsNullOrWhiteSpace(options.ProjectId))
        {
            Interlocked.Add(ref _dropped, events.Count);
            _logger.LogWarning("SPECTRA observer has no Endpoint or ProjectId; {Count} events dropped", events.Count);
            return false;
        }
        try
        {
            var payload = JsonSerializer.Serialize(new EventBatch
            {
                ProjectId = options.ProjectId,
                ApplicationId = options.ApplicationId,
                Events = events,
            }, JsonOptions);
            using var request = new HttpRequestMessage(HttpMethod.Post, options.Endpoint)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json"),
            };
            if (!string.IsNullOrEmpty(options.ApiToken))
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.ApiToken);
            request.Headers.TryAddWithoutValidation("x-spectra-observer", "aspnetcore/1.0");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(options.Timeout);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                Interlocked.Add(ref _sent, events.Count);
                return true;
            }
            Interlocked.Add(ref _failed, events.Count);
            _logger.LogWarning("SPECTRA rejected {Count} observer events with HTTP {Status}", events.Count, (int)response.StatusCode);
            return false;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
        {
            Interlocked.Add(ref _failed, events.Count);
            _logger.LogWarning("SPECTRA unreachable; {Count} observer events not delivered: {Reason}", events.Count, ex.GetType().Name);
            return false;
        }
    }

    private int _disposed;

    /// <summary>Idempotent: the container disposes the singleton and the hosted-service registration, which are one object.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        _queue.Writer.TryComplete();
        _stopping.Cancel();
        if (_loop is not null)
        {
            try { await _loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        }
        _stopping.Dispose();
    }

    /// <summary>The body of <c>POST /traffic/events</c>.</summary>
    public sealed class EventBatch
    {
        public string ProjectId { get; set; } = string.Empty;
        public string? ApplicationId { get; set; }
        public IReadOnlyList<ObserverEvent> Events { get; set; } = Array.Empty<ObserverEvent>();
    }
}
