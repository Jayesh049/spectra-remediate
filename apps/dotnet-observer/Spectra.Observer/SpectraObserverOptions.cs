namespace Spectra.Observer;

/// <summary>
/// How the observer behaves. It is off unless <see cref="Enabled"/> is set, so adding the package
/// to an application changes nothing until someone decides it should.
/// </summary>
public sealed class SpectraObserverOptions
{
    public const string SectionName = "Spectra:Observer";

    /// <summary>Opt in. Nothing is captured or sent while this is false.</summary>
    public bool Enabled { get; set; }

    /// <summary>The SPECTRA API's ingest route, e.g. http://localhost:4000/traffic/events.</summary>
    public string Endpoint { get; set; } = "http://localhost:4000/traffic/events";

    /// <summary>An API token with the scan.run capability. Sent as a bearer token; never logged.</summary>
    public string? ApiToken { get; set; }

    /// <summary>The SPECTRA project the application belongs to.</summary>
    public string ProjectId { get; set; } = string.Empty;

    /// <summary>A name for this deployable, when one project has several.</summary>
    public string? ApplicationId { get; set; }

    /// <summary>Events per POST.</summary>
    public int BatchSize { get; set; } = 50;

    /// <summary>How long a partial batch waits before it is sent.</summary>
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Events kept in memory while the API is unreachable. Older ones are dropped, never the request.</summary>
    public int MaxQueue { get; set; } = 5_000;

    /// <summary>Paths that are not reported, such as health checks.</summary>
    public List<string> ExcludePathPrefixes { get; set; } = new() { "/health", "/healthz", "/_framework", "/favicon.ico" };

    /// <summary>Salt for the keyed hashes that make a session or a principal joinable across events.</summary>
    public string? HashSalt { get; set; }

    /// <summary>How long one POST may take.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);
}
