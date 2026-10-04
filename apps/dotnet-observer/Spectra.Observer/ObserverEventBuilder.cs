using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Routing;

namespace Spectra.Observer;

/// <summary>
/// Turns a finished <see cref="HttpContext"/> into an <see cref="ObserverEvent"/>. Pure: no I/O, no clock other than
/// the timestamps it is handed, so the tests can hold it to account line by line.
/// </summary>
public static class ObserverEventBuilder
{
    private const int MaxParameters = 200;

    public static ObserverEvent Build(HttpContext context, SpectraObserverOptions options, DateTimeOffset startedAt, long durationMs, long responseBytes, long requestBytesRead = 0, int? statusCode = null)
    {
        var request = context.Request;
        var endpoint = context.GetEndpoint();
        var actionDescriptor = endpoint?.Metadata.GetMetadata<ActionDescriptor>();
        var status = statusCode ?? context.Response.StatusCode;

        var evt = new ObserverEvent
        {
            ObservedAt = startedAt.ToString("O"),
            Method = request.Method.ToUpperInvariant(),
            Scheme = request.IsHttps ? "https" : "http",
            Host = request.Host.Host,
            Port = request.Host.Port ?? (request.IsHttps ? 443 : 80),
            Path = request.Path.HasValue ? request.Path.Value! : "/",
            RouteTemplate = RouteTemplateOf(endpoint, actionDescriptor),
            Handler = HandlerOf(endpoint, actionDescriptor),
            Headers = Redactor.Headers(request.Headers),
            CookieNames = request.Cookies.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList(),
            ContentType = request.ContentType,
            Body = BodyOf(context, requestBytesRead),
            BoundParameters = ParametersOf(context, actionDescriptor),
            Authentication = AuthenticationOf(context, options),
            SessionHash = SessionHashOf(request, options),
            ClientHash = context.Connection.RemoteIpAddress is { } ip ? Redactor.Hash(ip.ToString(), options.HashSalt) : null,
            Response = new ResponseSummary
            {
                StatusCode = status,
                Headers = Redactor.Headers(context.Response.Headers),
                ContentType = context.Response.ContentType,
                Bytes = responseBytes,
                DurationMs = durationMs,
                RedirectLocation = status is >= 300 and < 400 && context.Response.Headers.Location.Count > 0
                    ? StripQuery(context.Response.Headers.Location.ToString())
                    : null,
            },
        };
        return evt;
    }

    private static string? StripQuery(string location)
    {
        var q = location.IndexOf('?');
        return q < 0 ? location : location[..q] + "?<redacted>";
    }

    /// <summary>The route pattern as the framework matched it, e.g. <c>/api/users/{id}</c>, never the concrete path.</summary>
    public static string? RouteTemplateOf(Endpoint? endpoint, ActionDescriptor? action)
    {
        if (endpoint is RouteEndpoint route && route.RoutePattern.RawText is { } raw)
            return "/" + raw.TrimStart('/');
        if (action?.AttributeRouteInfo?.Template is { } template)
            return "/" + template.TrimStart('/');
        return null;
    }

    public static HandlerLocation? HandlerOf(Endpoint? endpoint, ActionDescriptor? action)
    {
        if (action is ControllerActionDescriptor controller)
        {
            return new HandlerLocation
            {
                ClassName = controller.ControllerTypeInfo.FullName,
                MethodName = controller.MethodInfo.Name,
                DisplayName = controller.DisplayName,
            };
        }
        if (endpoint is null) return null;
        // Minimal API: the framework keeps the delegate's method; its declaring type is the compiler-generated closure or Program.
        var method = endpoint.Metadata.GetMetadata<System.Reflection.MethodInfo>();
        return new HandlerLocation
        {
            ClassName = method?.DeclaringType?.FullName,
            MethodName = method?.Name,
            DisplayName = endpoint.DisplayName,
        };
    }

    /// <summary>The form the framework already parsed for binding, or null. The observer never reads a body itself.</summary>
    private static IFormCollection? ParsedForm(HttpContext context)
    {
        if (!context.Request.HasFormContentType) return null;
        try
        {
            return context.Features.Get<IFormFeature>()?.Form;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static BodySummary BodyOf(HttpContext context, long bytesRead)
    {
        var request = context.Request;
        // Chunked bodies carry no Content-Length; what the application actually read is the fact then.
        var bytes = Math.Max(request.ContentLength ?? 0, bytesRead);
        var summary = new BodySummary { Kind = Redactor.BodyKind(request.ContentType, bytes), Bytes = bytes };
        if (ParsedForm(context) is { } form)
        {
            // Names are facts, values are not reported.
            summary.FieldNames = form.Keys.OrderBy(k => k, StringComparer.Ordinal).Take(MaxParameters).ToList();
            if (form.Files.Count > 0)
            {
                summary.Files = form.Files.Select(f => new FileSummary
                {
                    FieldName = f.Name,
                    FileName = f.FileName,
                    ContentType = f.ContentType,
                    Bytes = f.Length,
                }).ToList();
            }
        }
        return summary;
    }

    /// <summary>
    /// What the framework bound: action parameters with their declared source, then the route values and query keys
    /// the action did not name explicitly. Values are reduced to kind and shape.
    /// </summary>
    public static List<BoundParameter> ParametersOf(HttpContext context, ActionDescriptor? action)
    {
        var result = new List<BoundParameter>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var routeValues = context.GetRouteData().Values;

        if (action is not null)
        {
            foreach (var parameter in action.Parameters.Concat(action.BoundProperties ?? new List<ParameterDescriptor>()))
            {
                var source = parameter.BindingInfo?.BindingSource ?? InferSource(parameter, routeValues, context.Request);
                var name = parameter.BindingInfo?.BinderModelName ?? parameter.Name;
                var location = LocationOf(source);
                if (location is null) continue; // services and cancellation tokens are not inputs
                var shape = ShapeFor(location, name, routeValues, context);
                result.Add(new BoundParameter
                {
                    Name = name,
                    BindingSource = source?.Id,
                    Location = location,
                    ValueKind = Redactor.ValueKind(parameter.ParameterType),
                    Shape = shape,
                });
                seen.Add($"{location}:{name}");
                if (result.Count >= MaxParameters) return result;
            }
        }

        foreach (var (key, value) in routeValues)
        {
            if (key is "controller" or "action" or "area" or "page" or "handler") continue;
            if (!seen.Add($"path:{key}")) continue;
            var text = value?.ToString() ?? string.Empty;
            result.Add(new BoundParameter { Name = key, BindingSource = "Path", Location = "path", ValueKind = KindOfText(text), Shape = Redactor.ShapeOf(text) });
            if (result.Count >= MaxParameters) return result;
        }

        foreach (var (key, values) in context.Request.Query)
        {
            if (!seen.Add($"query:{key}")) continue;
            var text = values.Count > 0 ? values[0] ?? string.Empty : string.Empty;
            result.Add(new BoundParameter { Name = key, BindingSource = "Query", Location = "query", ValueKind = values.Count > 1 ? "array" : KindOfText(text), Shape = Redactor.ShapeOf(text) });
            if (result.Count >= MaxParameters) return result;
        }

        foreach (var header in context.Request.Headers)
        {
            if (Redactor.IsStandardRequestHeader(header.Key) || Redactor.CredentialHeaders.Contains(header.Key)) continue;
            var key = header.Key.ToLowerInvariant();
            if (!seen.Add($"header:{key}")) continue;
            var text = header.Value.ToString();
            result.Add(new BoundParameter { Name = key, BindingSource = "Header", Location = "header", ValueKind = KindOfText(text), Shape = Redactor.ShapeOf(text) });
            if (result.Count >= MaxParameters) return result;
        }

        return result;
    }

    private static BindingSource? InferSource(ParameterDescriptor parameter, RouteValueDictionary routeValues, HttpRequest request)
    {
        if (parameter.ParameterType == typeof(CancellationToken) || parameter.ParameterType == typeof(HttpContext)) return null;
        if (typeof(IFormFile).IsAssignableFrom(parameter.ParameterType) || typeof(IFormFileCollection).IsAssignableFrom(parameter.ParameterType)) return BindingSource.FormFile;
        if (routeValues.ContainsKey(parameter.Name)) return BindingSource.Path;
        if (request.Query.ContainsKey(parameter.Name)) return BindingSource.Query;
        var t = Nullable.GetUnderlyingType(parameter.ParameterType) ?? parameter.ParameterType;
        if (t.IsPrimitive || t == typeof(string) || t == typeof(decimal) || t == typeof(Guid) || t == typeof(DateTime) || t.IsEnum) return BindingSource.Query;
        return request.HasFormContentType ? BindingSource.Form : BindingSource.Body;
    }

    private static string? LocationOf(BindingSource? source)
    {
        if (source is null) return null;
        if (source == BindingSource.Services || source == BindingSource.Special) return null;
        if (source == BindingSource.Path) return "path";
        if (source == BindingSource.Query) return "query";
        if (source == BindingSource.Header) return "header";
        if (source == BindingSource.Form) return "form";
        if (source == BindingSource.FormFile) return "file";
        if (source == BindingSource.Body) return "body";
        if (source == BindingSource.Custom || source == BindingSource.ModelBinding) return "query";
        return "query";
    }

    private static ValueShape? ShapeFor(string location, string name, RouteValueDictionary routeValues, HttpContext context)
    {
        var request = context.Request;
        switch (location)
        {
            case "path":
                return routeValues.TryGetValue(name, out var rv) && rv is not null ? Redactor.ShapeOf(rv.ToString() ?? string.Empty) : null;
            case "query":
                return request.Query.TryGetValue(name, out var qv) ? Redactor.ShapeOf(qv.ToString()) : null;
            case "header":
                return request.Headers.TryGetValue(name, out var hv) && !Redactor.CredentialHeaders.Contains(name) ? Redactor.ShapeOf(hv.ToString()) : null;
            case "form":
                return ParsedForm(context) is { } form && form.TryGetValue(name, out var fv) ? Redactor.ShapeOf(fv.ToString()) : null;
            default:
                return null;
        }
    }

    private static string KindOfText(string text)
    {
        if (text.Length == 0) return "string";
        if (double.TryParse(text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _)) return "number";
        if (text is "true" or "false") return "boolean";
        return "string";
    }

    /// <summary>The scheme from the headers, and the outcome from the principal; the credential is read only to be classified.</summary>
    public static AuthenticationSummary AuthenticationOf(HttpContext context, SpectraObserverOptions options)
    {
        var request = context.Request;
        var summary = new AuthenticationSummary();
        var authorization = request.Headers.Authorization.ToString();
        if (!string.IsNullOrEmpty(authorization))
        {
            var space = authorization.IndexOf(' ');
            var scheme = (space < 0 ? authorization : authorization[..space]).ToLowerInvariant();
            var credential = space < 0 ? string.Empty : authorization[(space + 1)..].Trim();
            switch (scheme)
            {
                case "bearer":
                    summary.Scheme = "bearer";
                    var jwt = Redactor.InspectJwt(credential);
                    if (jwt is { } j)
                    {
                        summary.TokenType = "jwt";
                        summary.Jwt = j.Jwt;
                        if (j.ClaimNames.Count > 0) summary.ClaimNames = j.ClaimNames;
                        if (!string.IsNullOrEmpty(j.Subject)) summary.PrincipalHash = Redactor.Hash(j.Subject, options.HashSalt);
                    }
                    else
                    {
                        summary.TokenType = "opaque";
                    }
                    break;
                case "basic":
                    summary.Scheme = "basic";
                    break;
                case "negotiate":
                case "ntlm":
                    summary.Scheme = "negotiate";
                    break;
                default:
                    summary.Scheme = "unknown";
                    break;
            }
        }
        else if (request.Headers.Keys.Any(k => Redactor.CredentialHeaders.Contains(k) && k.Contains("key", StringComparison.OrdinalIgnoreCase)))
        {
            summary.Scheme = "api-key";
        }
        else if (request.Cookies.Keys.Any(Redactor.IsSessionCookie))
        {
            summary.Scheme = "cookie";
        }

        var user = context.User;
        if (user?.Identity is { IsAuthenticated: true } identity)
        {
            summary.Authenticated = true;
            var claims = user.Claims.Select(c => Redactor.ShortClaimName(c.Type)).Distinct(StringComparer.Ordinal).OrderBy(n => n, StringComparer.Ordinal).ToList();
            if (claims.Count > 0) summary.ClaimNames = claims;
            var id = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.FindFirstValue("sub") ?? identity.Name;
            if (!string.IsNullOrEmpty(id)) summary.PrincipalHash = Redactor.Hash(id, options.HashSalt);
            if (summary.Scheme == "none" && !string.IsNullOrEmpty(identity.AuthenticationType))
                summary.Scheme = identity.AuthenticationType.Contains("Cookie", StringComparison.OrdinalIgnoreCase) ? "cookie"
                    : identity.AuthenticationType.Contains("Bearer", StringComparison.OrdinalIgnoreCase) ? "bearer" : "unknown";
        }
        else
        {
            summary.Authenticated = false;
        }
        if (summary.Scheme == "none") summary.TokenType = "none";
        return summary;
    }

    private static string? SessionHashOf(HttpRequest request, SpectraObserverOptions options)
    {
        foreach (var (name, value) in request.Cookies)
        {
            if (Redactor.IsSessionCookie(name) && !string.IsNullOrEmpty(value))
                return Redactor.Hash(value, options.HashSalt);
        }
        return null;
    }
}
