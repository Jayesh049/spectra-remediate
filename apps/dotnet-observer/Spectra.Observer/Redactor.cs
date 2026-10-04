using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Spectra.Observer;

/// <summary>
/// Everything that decides what may leave the process. Mirrors apps/api/src/traffic/redaction.ts so
/// both observers keep the same facts and drop the same values.
/// </summary>
public static class Redactor
{
    /// <summary>Header names whose values may be reported. None of them can carry a credential.</summary>
    public static readonly HashSet<string> SafeHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "accept", "accept-encoding", "accept-language", "cache-control", "content-encoding", "content-length", "content-type",
        "host", "origin", "pragma", "user-agent", "x-requested-with", "x-forwarded-proto",
        "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods", "access-control-allow-headers",
        "access-control-expose-headers", "access-control-max-age", "content-security-policy", "content-security-policy-report-only",
        "cross-origin-opener-policy", "cross-origin-resource-policy", "permissions-policy", "referrer-policy", "strict-transport-security",
        "x-content-type-options", "x-frame-options", "x-xss-protection", "x-powered-by", "server", "vary", "allow", "location",
        "www-authenticate", "date", "etag", "last-modified", "expires",
    };

    public static readonly HashSet<string> CredentialHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token", "api-key",
    };

    private static readonly Regex StandardRequestHeader = new(
        @"^(accept|accept-encoding|accept-language|cache-control|connection|content-length|content-type|host|origin|pragma|referer|user-agent|upgrade-insecure-requests|sec-fetch-\w+|sec-ch-ua\w*|te|trailer|transfer-encoding|upgrade|via|x-forwarded-\w+|x-real-ip|dnt|if-\w+|range|expect|keep-alive|cookie|authorization|proxy-authorization|traceparent|tracestate|request-id|x-correlation-id)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SessionCookie = new(
        @"^(\.AspNetCore\.(Session|Identity\.Application|Cookies|Antiforgery\.\w+)|ASP\.NET_SessionId|\.ASPXAUTH|__RequestVerificationToken|JSESSIONID|PHPSESSID|connect\.sid|sid|session|sessionid|session_id|auth|auth_token|access_token|id_token|refresh_token|token)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly byte[] DefaultSalt = RandomNumberGenerator.GetBytes(16);

    public static bool IsSessionCookie(string name) => SessionCookie.IsMatch(name);

    public static bool IsStandardRequestHeader(string name) => StandardRequestHeader.IsMatch(name);

    /// <summary>A keyed hash, 32 hex characters: joinable across events, not reversible from a table.</summary>
    public static string Hash(string value, string? salt)
    {
        var key = salt is null ? DefaultSalt : Encoding.UTF8.GetBytes(salt);
        var bytes = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes, 0, 16).ToLowerInvariant();
    }

    /// <summary>Length and character classes: enough to reason about an input, never enough to rebuild it.</summary>
    public static ValueShape ShapeOf(string value) => new()
    {
        Length = value.Length,
        Digits = value.Any(char.IsDigit),
        Letters = value.Any(char.IsLetter),
        Symbols = value.Any(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c)),
    };

    /// <summary>Header names lower-cased; values kept for the allow-listed names, with the query stripped from locations.</summary>
    public static Dictionary<string, string?> Headers(IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers)
    {
        var result = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (name, values) in headers)
        {
            var key = name.ToLowerInvariant();
            var text = string.Join(", ", values);
            if (key is "location" or "referer")
            {
                var q = text.IndexOf('?');
                result[key] = q < 0 ? text : text[..q] + "?<redacted>";
                continue;
            }
            result[key] = SafeHeaders.Contains(key) && !CredentialHeaders.Contains(key) ? Truncate(text, 512) : null;
        }
        return result;
    }

    /// <summary>The same allow-list applied to a request or response header dictionary.</summary>
    public static Dictionary<string, string?> Headers(Microsoft.AspNetCore.Http.IHeaderDictionary headers)
        => Headers(headers.Select(h => new KeyValuePair<string, IEnumerable<string>>(h.Key, h.Value.Select(v => v ?? string.Empty))));

    public static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];

    /// <summary>Algorithm, whether it looks signed, expiry and claim names. The token itself is never kept.</summary>
    public static (JwtSummary Jwt, List<string> ClaimNames, string? Subject)? InspectJwt(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        try
        {
            using var header = JsonDocument.Parse(Base64Url(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url(parts[1]));
            var alg = header.RootElement.TryGetProperty("alg", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null;
            string? exp = null;
            if (payload.RootElement.TryGetProperty("exp", out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out var seconds))
                exp = DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("O");
            var sub = payload.RootElement.TryGetProperty("sub", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
            var claims = payload.RootElement.ValueKind == JsonValueKind.Object
                ? payload.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToList()
                : new List<string>();
            var signed = !string.IsNullOrEmpty(alg) && !string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase) && parts[2].Length > 0;
            return (new JwtSummary { Alg = alg, Signed = signed, ExpiresAt = exp }, claims, sub);
        }
        catch (JsonException)
        {
            return null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static byte[] Base64Url(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }

    /// <summary>The short name of a claim type: the last segment of a schema URI, or the type itself.</summary>
    public static string ShortClaimName(string type)
    {
        var slash = type.LastIndexOf('/');
        return slash >= 0 && slash < type.Length - 1 ? type[(slash + 1)..] : type;
    }

    /// <summary>The body kind from a content type, the way the API names them.</summary>
    public static string BodyKind(string? contentType, long bytes)
    {
        if (bytes <= 0 && string.IsNullOrEmpty(contentType)) return "none";
        var type = (contentType ?? string.Empty).ToLowerInvariant();
        if (type.Contains("json")) return "json";
        if (type.Contains("xml")) return "xml";
        if (type.Contains("application/x-www-form-urlencoded")) return "form";
        if (type.Contains("multipart/")) return "multipart";
        if (type.StartsWith("text/") || string.IsNullOrEmpty(type)) return bytes > 0 ? "text" : "none";
        return "binary";
    }

    /// <summary>The value kind of a CLR type, in the API's words.</summary>
    public static string ValueKind(Type type)
    {
        var t = Nullable.GetUnderlyingType(type) ?? type;
        if (t == typeof(string) || t == typeof(char) || t == typeof(Guid) || t == typeof(DateTime) || t == typeof(DateTimeOffset) || t == typeof(DateOnly) || t == typeof(TimeOnly) || t == typeof(TimeSpan) || t == typeof(Uri) || t.IsEnum) return "string";
        if (t == typeof(bool)) return "boolean";
        if (t.IsPrimitive || t == typeof(decimal)) return "number";
        if (typeof(Microsoft.AspNetCore.Http.IFormFile).IsAssignableFrom(t) || typeof(Microsoft.AspNetCore.Http.IFormFileCollection).IsAssignableFrom(t)) return "file";
        if (t.IsArray || (t.IsGenericType && typeof(System.Collections.IEnumerable).IsAssignableFrom(t))) return "array";
        return "object";
    }
}
