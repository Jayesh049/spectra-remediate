using System.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Spectra.Observer;

/// <summary>
/// Watches every request after routing has run, so the matched endpoint and bound parameters are known,
/// and hands a redacted summary to the sink once the response has been written. Never changes the response,
/// never throws into the pipeline, never reads a body it was not already given.
/// </summary>
public sealed class SpectraObserverMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IObserverSink _sink;
    private readonly IOptionsMonitor<SpectraObserverOptions> _options;
    private readonly ILogger<SpectraObserverMiddleware> _logger;

    public SpectraObserverMiddleware(RequestDelegate next, IObserverSink sink, IOptionsMonitor<SpectraObserverOptions> options, ILogger<SpectraObserverMiddleware> logger)
    {
        _next = next;
        _sink = sink;
        _options = options;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var options = _options.CurrentValue;
        if (!options.Enabled || IsExcluded(context.Request.Path, options))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var startedAt = DateTimeOffset.UtcNow;
        var watch = Stopwatch.StartNew();
        var counter = new CountingStream(context.Response.Body);
        var original = context.Response.Body;
        var requestBody = context.Request.Body;
        var requestCounter = new CountingReadStream(requestBody);
        context.Response.Body = counter;
        context.Request.Body = requestCounter;
        var failed = false;
        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch
        {
            // Kestrel will turn this into a 500 unless the response already started; record what the client will see.
            failed = true;
            throw;
        }
        finally
        {
            context.Response.Body = original;
            context.Request.Body = requestBody;
            watch.Stop();
            try
            {
                var status = failed && !context.Response.HasStarted ? 500 : context.Response.StatusCode;
                var evt = ObserverEventBuilder.Build(context, options, startedAt, watch.ElapsedMilliseconds, counter.BytesWritten, requestCounter.BytesRead, status);
                _sink.TryEnqueue(evt);
            }
            catch (Exception ex)
            {
                // The observer must never take the application down with it.
                _logger.LogDebug(ex, "SPECTRA observer could not summarise {Method} {Path}", context.Request.Method, context.Request.Path);
            }
        }
    }

    private static bool IsExcluded(PathString path, SpectraObserverOptions options)
    {
        foreach (var prefix in options.ExcludePathPrefixes)
        {
            if (!string.IsNullOrEmpty(prefix) && path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>Counts request bytes as the application reads them; the observer itself never reads ahead.</summary>
    private sealed class CountingReadStream : Stream
    {
        private readonly Stream _inner;
        public long BytesRead { get; private set; }

        public CountingReadStream(Stream inner) => _inner = inner;

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = _inner.Read(buffer, offset, count);
            BytesRead += n;
            return n;
        }

        public override int Read(Span<byte> buffer)
        {
            var n = _inner.Read(buffer);
            BytesRead += n;
            return n;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            var n = await _inner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
            BytesRead += n;
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            BytesRead += n;
            return n;
        }
    }

    /// <summary>Counts bytes on their way to the client without holding any of them.</summary>
    private sealed class CountingStream : Stream
    {
        private readonly Stream _inner;
        public long BytesWritten { get; private set; }

        public CountingStream(Stream inner) => _inner = inner;

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            _inner.Write(buffer, offset, count);
            BytesWritten += count;
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _inner.Write(buffer);
            BytesWritten += buffer.Length;
        }

        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await _inner.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
            BytesWritten += count;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            BytesWritten += buffer.Length;
        }
    }
}
