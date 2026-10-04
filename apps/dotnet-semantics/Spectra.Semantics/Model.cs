using System.Text.Json.Serialization;

namespace Spectra.Semantics;

/// <summary>
/// semantics.json. Every fact carries where it was read from; facts that needed the compiler's type
/// information say whether they got it ("semantic") or were read from the text alone ("syntactic").
/// </summary>
public sealed class SemanticsDocument
{
    public int Version { get; set; } = 1;
    public string Generator { get; set; } = "spectra-semantics/1.0";
    public string Root { get; set; } = string.Empty;
    public string GeneratedAt { get; set; } = DateTimeOffset.UtcNow.ToString("O");
    public int Files { get; set; }
    public Diagnostics Diagnostics { get; set; } = new();
    public List<TypeFacts> Types { get; set; } = new();
    public List<ControllerFacts> Controllers { get; set; } = new();
    public List<EndpointFacts> MinimalEndpoints { get; set; } = new();
    public List<SinkFacts> Sinks { get; set; } = new();
    public List<CallEdge> Calls { get; set; } = new();
    public StartupFacts Startup { get; set; } = new();
}

public sealed class Diagnostics
{
    /// <summary>full | partial | none: whether framework types resolved.</summary>
    public string SemanticResolution { get; set; } = "none";
    public int ReferenceAssemblies { get; set; }
    public int CompilationErrors { get; set; }
    public List<string> Notes { get; set; } = new();
    public long DurationMs { get; set; }
}

public sealed class Location
{
    public string File { get; set; } = string.Empty;
    public int Line { get; set; }
    public int EndLine { get; set; }
}

public sealed class TypeFacts
{
    public string Name { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    /// <summary>class | interface | record | struct</summary>
    public string Kind { get; set; } = "class";
    public Location Location { get; set; } = new();
    public List<string> BaseTypes { get; set; } = new();
    public List<string> Interfaces { get; set; } = new();
    public List<MethodFacts> Methods { get; set; } = new();
    public string Resolution { get; set; } = "syntactic";
}

public sealed class MethodFacts
{
    public string Name { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public bool IsPublic { get; set; }
    public bool IsStatic { get; set; }
    public List<ParameterFacts> Parameters { get; set; } = new();
    public string? ReturnType { get; set; }
}

public sealed class ParameterFacts
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    /// <summary>string | number | boolean | object | array | file | unknown</summary>
    public string ValueKind { get; set; } = "unknown";
    /// <summary>FromQuery | FromRoute | FromBody | FromForm | FromHeader | FromServices | AsParameters | inferred</summary>
    public string? BindingAttribute { get; set; }
    /// <summary>Name the client uses when the attribute renames it.</summary>
    public string BoundName { get; set; } = string.Empty;
    /// <summary>query | path | header | cookie | body | form | file | none</summary>
    public string Location { get; set; } = "query";
    public bool IsInput => Location != "none";
}

public sealed class AuthorizationFacts
{
    public bool Authorize { get; set; }
    public bool AllowAnonymous { get; set; }
    public List<string> Policies { get; set; } = new();
    public List<string> Roles { get; set; } = new();
    public List<string> Schemes { get; set; } = new();
    /// <summary>required | anonymous | unknown, after class and method attributes are combined.</summary>
    public string Effective { get; set; } = "unknown";
}

public sealed class ControllerFacts
{
    public string Name { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public string? BaseType { get; set; }
    public bool IsApiController { get; set; }
    public List<string> RoutePrefixes { get; set; } = new();
    public string? Area { get; set; }
    public AuthorizationFacts Authorization { get; set; } = new();
    public List<ActionFacts> Actions { get; set; } = new();
    public string Resolution { get; set; } = "syntactic";
}

public sealed class ActionFacts
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public List<string> HttpMethods { get; set; } = new();
    public List<string> RouteTemplates { get; set; } = new();
    public AuthorizationFacts Authorization { get; set; } = new();
    public List<ParameterFacts> Parameters { get; set; } = new();
    public string? ReturnType { get; set; }
    /// <summary>Ids of sinks reached directly in this action's body.</summary>
    public List<string> Sinks { get; set; } = new();
    public List<string> Calls { get; set; } = new();
}

public sealed class EndpointFacts
{
    public string Id { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public List<string> HttpMethods { get; set; } = new();
    public string RouteTemplate { get; set; } = string.Empty;
    /// <summary>lambda | method | unknown</summary>
    public string HandlerKind { get; set; } = "unknown";
    public string? HandlerName { get; set; }
    public AuthorizationFacts Authorization { get; set; } = new();
    public List<ParameterFacts> Parameters { get; set; } = new();
    public List<string> Sinks { get; set; } = new();
    public List<string> Calls { get; set; } = new();
}

public sealed class SinkFacts
{
    public string Id { get; set; } = string.Empty;
    /// <summary>sql | command | path | ssrf | redirect | deserialization | xss | ldap | xpath | crypto | upload | xxe | eval</summary>
    public string Category { get; set; } = string.Empty;
    /// <summary>The API as written: FromSqlRaw, SqlCommand, CommandText, Query, Process.Start ...</summary>
    public string Api { get; set; } = string.Empty;
    /// <summary>The containing type of the invoked member when the compiler resolved it.</summary>
    public string? ResolvedType { get; set; }
    public Location Location { get; set; } = new();
    public string EnclosingType { get; set; } = string.Empty;
    public string EnclosingMethod { get; set; } = string.Empty;
    /// <summary>Id of the enclosing method (Type.Method@file:line) for the call graph.</summary>
    public string EnclosingMethodId { get; set; } = string.Empty;
    public ArgumentFacts Argument { get; set; } = new();
    /// <summary>unsafe | safe | review: the sink's own reading of its argument, before any correlation.</summary>
    public string Verdict { get; set; } = "review";
    public string Resolution { get; set; } = "syntactic";
}

/// <summary>How the dangerous argument was built, and what flows into it.</summary>
public sealed class ArgumentFacts
{
    /// <summary>literal | constant | interpolated | concatenation | format | builder | identifier | call | parameterized | request | unknown</summary>
    public string Kind { get; set; } = "unknown";
    /// <summary>The expression as written, whitespace collapsed, at most 400 characters.</summary>
    public string Text { get; set; } = string.Empty;
    /// <summary>Method parameters whose value reaches the argument, directly or through locals.</summary>
    public List<string> Parameters { get; set; } = new();
    /// <summary>Request members read on the way: Request.Query, Request.Form, Request.Headers ...</summary>
    public List<string> RequestSources { get; set; } = new();
    /// <summary>Locals the value passed through, in order.</summary>
    public List<string> ViaLocals { get; set; } = new();
    /// <summary>Calls applied to the flowing value: int.Parse, Path.GetFileName, HtmlEncode ...</summary>
    public List<string> Transforms { get; set; } = new();
    /// <summary>Checks in the same method that mention a flowing parameter: Url.IsLocalUrl, Uri.TryCreate ...</summary>
    public List<string> Guards { get; set; } = new();
    /// <summary>true when a FormattableString overload or parameter objects carry the values.</summary>
    public bool Parameterized { get; set; }
    /// <summary>Whether a value the caller controls can change the meaning of the argument.</summary>
    public bool Injectable { get; set; }
    public string? Reason { get; set; }
}

public sealed class CallEdge
{
    public string From { get; set; } = string.Empty;
    public string To { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public string Resolution { get; set; } = "syntactic";
}

public sealed class StartupFacts
{
    public List<AuthSchemeFacts> Authentication { get; set; } = new();
    public string? DefaultAuthenticationScheme { get; set; }
    public List<PolicyFacts> AuthorizationPolicies { get; set; } = new();
    public bool FallbackPolicyRequiresAuthentication { get; set; }
    public List<MiddlewareFacts> Middleware { get; set; } = new();
    public List<ServiceRegistration> Services { get; set; } = new();
    public List<CorsFacts> Cors { get; set; } = new();
    public List<SettingFacts> Settings { get; set; } = new();
}

public sealed class AuthSchemeFacts
{
    /// <summary>jwt | cookie | oidc | identity | negotiate | certificate | microsoft-identity | custom</summary>
    public string Kind { get; set; } = string.Empty;
    public string Api { get; set; } = string.Empty;
    public string? Scheme { get; set; }
    public Location Location { get; set; } = new();
}

public sealed class PolicyFacts
{
    public string Name { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
    public List<string> Requirements { get; set; } = new();
}

public sealed class MiddlewareFacts
{
    public string Api { get; set; } = string.Empty;
    public int Order { get; set; }
    public Location Location { get; set; } = new();
    public string? Argument { get; set; }
}

public sealed class ServiceRegistration
{
    public string Lifetime { get; set; } = string.Empty;
    public string Service { get; set; } = string.Empty;
    public string? Implementation { get; set; }
    public Location Location { get; set; } = new();
    /// <summary>For AddDbContext: the provider call seen (UseSqlServer, UseSqlite, UseNpgsql ...).</summary>
    public string? Provider { get; set; }
}

public sealed class CorsFacts
{
    public string? PolicyName { get; set; }
    public bool AllowAnyOrigin { get; set; }
    public bool AllowCredentials { get; set; }
    public bool AllowAnyHeader { get; set; }
    public bool AllowAnyMethod { get; set; }
    public List<string> Origins { get; set; } = new();
    public Location Location { get; set; } = new();
}

/// <summary>An option assigned inside a registration lambda: `options.TokenValidationParameters.ValidateIssuer = false`.</summary>
public sealed class SettingFacts
{
    public string Api { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    /// <summary>The literal as written for numbers, booleans and enum members; string literals become "&lt;string, N chars&gt;" so no secret is copied.</summary>
    public string Value { get; set; } = string.Empty;
    public Location Location { get; set; } = new();
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, WriteIndented = true)]
[JsonSerializable(typeof(SemanticsDocument))]
public partial class SemanticsJsonContext : JsonSerializerContext
{
}
