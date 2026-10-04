using System.Text.Json.Serialization;

namespace Spectra.Observer;

/// <summary>
/// One observed exchange, in the shape the SPECTRA API's normaliser reads (apps/api/src/traffic/normalizer.ts,
/// <c>ObserverEvent</c>). Every value that could identify a person or unlock anything is absent or hashed.
/// </summary>
public sealed class ObserverEvent
{
    public string ObservedAt { get; set; } = DateTimeOffset.UtcNow.ToString("O");
    public string Method { get; set; } = "GET";
    public string Scheme { get; set; } = "http";
    public string Host { get; set; } = "localhost";
    public int Port { get; set; }
    public string Path { get; set; } = "/";
    public string? RouteTemplate { get; set; }
    public HandlerLocation? Handler { get; set; }
    /// <summary>Header names, with values only for the allow-listed ones.</summary>
    public Dictionary<string, string?> Headers { get; set; } = new();
    public List<string> CookieNames { get; set; } = new();
    public string? ContentType { get; set; }
    public BodySummary Body { get; set; } = new();
    public List<BoundParameter> BoundParameters { get; set; } = new();
    public AuthenticationSummary Authentication { get; set; } = new();
    public string? SessionHash { get; set; }
    public string? ClientHash { get; set; }
    public ResponseSummary? Response { get; set; }
}

public sealed class HandlerLocation
{
    public string? ClassName { get; set; }
    public string? MethodName { get; set; }
    public string? DisplayName { get; set; }
}

public sealed class BodySummary
{
    /// <summary>none | json | xml | form | multipart | text | binary</summary>
    public string Kind { get; set; } = "none";
    public long Bytes { get; set; }
    public List<string>? FieldNames { get; set; }
    public List<FileSummary>? Files { get; set; }
}

public sealed class FileSummary
{
    public string FieldName { get; set; } = string.Empty;
    public string? FileName { get; set; }
    public string? ContentType { get; set; }
    public long Bytes { get; set; }
}

public sealed class BoundParameter
{
    public string Name { get; set; } = string.Empty;
    /// <summary>Path | Query | Body | Form | Header | FormFile | Custom, as ASP.NET Core names them.</summary>
    public string? BindingSource { get; set; }
    /// <summary>query | path | header | cookie | body | form | multipart | file</summary>
    public string? Location { get; set; }
    /// <summary>string | number | boolean | object | array | file | null | unknown</summary>
    public string ValueKind { get; set; } = "unknown";
    public ValueShape? Shape { get; set; }
}

public sealed class ValueShape
{
    public int Length { get; set; }
    public bool Digits { get; set; }
    public bool Letters { get; set; }
    public bool Symbols { get; set; }
}

public sealed class AuthenticationSummary
{
    /// <summary>none | bearer | cookie | basic | api-key | negotiate | unknown</summary>
    public string Scheme { get; set; } = "none";
    /// <summary>true, false, or "unknown" when the middleware could not tell.</summary>
    [JsonConverter(typeof(AuthenticatedConverter))]
    public object Authenticated { get; set; } = false;
    public string? PrincipalHash { get; set; }
    public List<string>? ClaimNames { get; set; }
    /// <summary>jwt | opaque | none</summary>
    public string? TokenType { get; set; }
    public JwtSummary? Jwt { get; set; }
}

public sealed class JwtSummary
{
    public string? Alg { get; set; }
    public bool Signed { get; set; }
    public string? ExpiresAt { get; set; }
}

public sealed class ResponseSummary
{
    public int StatusCode { get; set; }
    public Dictionary<string, string?> Headers { get; set; } = new();
    public string? ContentType { get; set; }
    public long Bytes { get; set; }
    public long DurationMs { get; set; }
    public string? RedirectLocation { get; set; }
}

/// <summary>Writes <c>true</c>, <c>false</c> or <c>"unknown"</c>, which is what the API expects.</summary>
public sealed class AuthenticatedConverter : JsonConverter<object>
{
    public override object Read(ref System.Text.Json.Utf8JsonReader reader, Type typeToConvert, System.Text.Json.JsonSerializerOptions options)
        => reader.TokenType switch
        {
            System.Text.Json.JsonTokenType.True => true,
            System.Text.Json.JsonTokenType.False => false,
            _ => "unknown",
        };

    public override void Write(System.Text.Json.Utf8JsonWriter writer, object value, System.Text.Json.JsonSerializerOptions options)
    {
        if (value is bool b) writer.WriteBooleanValue(b);
        else writer.WriteStringValue("unknown");
    }
}
