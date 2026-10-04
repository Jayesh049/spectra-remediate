using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Spectra.Semantics;

/// <summary>Reads ASP.NET Core attributes from syntax: routes, verbs, authorization, binding.</summary>
public static class Attributes
{
    private static readonly Dictionary<string, string> VerbAttributes = new(StringComparer.Ordinal)
    {
        ["HttpGet"] = "GET", ["HttpPost"] = "POST", ["HttpPut"] = "PUT", ["HttpDelete"] = "DELETE", ["HttpPatch"] = "PATCH", ["HttpHead"] = "HEAD", ["HttpOptions"] = "OPTIONS",
    };

    public static readonly HashSet<string> BindingAttributes = new(StringComparer.Ordinal)
    {
        "FromQuery", "FromRoute", "FromBody", "FromForm", "FromHeader", "FromServices", "FromKeyedServices", "AsParameters",
    };

    public static string Name(AttributeSyntax attribute)
    {
        var name = attribute.Name switch
        {
            QualifiedNameSyntax q => q.Right.Identifier.Text,
            AliasQualifiedNameSyntax a => a.Name.Identifier.Text,
            SimpleNameSyntax s => s.Identifier.Text,
            _ => attribute.Name.ToString(),
        };
        return name.EndsWith("Attribute", StringComparison.Ordinal) ? name[..^"Attribute".Length] : name;
    }

    public static IEnumerable<AttributeSyntax> All(SyntaxList<AttributeListSyntax> lists) => lists.SelectMany(l => l.Attributes);

    public static bool Has(SyntaxList<AttributeListSyntax> lists, string name) => All(lists).Any(a => Name(a) == name);

    /// <summary>The first positional string argument, when it is a literal or a constant-looking expression.</summary>
    public static string? FirstString(AttributeSyntax attribute)
    {
        var arg = attribute.ArgumentList?.Arguments.FirstOrDefault(a => a.NameEquals is null && a.NameColon is null);
        return arg is null ? null : StringOf(arg.Expression);
    }

    public static string? Named(AttributeSyntax attribute, string name)
    {
        var arg = attribute.ArgumentList?.Arguments.FirstOrDefault(a => a.NameEquals?.Name.Identifier.Text == name || a.NameColon?.Name.Identifier.Text == name);
        return arg is null ? null : StringOf(arg.Expression);
    }

    public static string? StringOf(ExpressionSyntax expression) => expression switch
    {
        LiteralExpressionSyntax { Token.Value: string s } => s,
        InterpolatedStringExpressionSyntax i when !i.Contents.Any(c => c is InterpolationSyntax) => string.Concat(i.Contents.Select(c => c.ToString())),
        _ => expression.ToString().Trim('"'),
    };

    /// <summary>Route templates declared on a class or method: [Route("...")] and templated verb attributes.</summary>
    public static (List<string> Templates, List<string> Verbs) RoutesAndVerbs(SyntaxList<AttributeListSyntax> lists)
    {
        var templates = new List<string>();
        var verbs = new List<string>();
        foreach (var attribute in All(lists))
        {
            var name = Name(attribute);
            if (name == "Route")
            {
                var t = FirstString(attribute);
                if (t is not null) templates.Add(t);
            }
            else if (VerbAttributes.TryGetValue(name, out var verb))
            {
                if (!verbs.Contains(verb)) verbs.Add(verb);
                var t = FirstString(attribute);
                if (t is not null) templates.Add(t);
            }
            else if (name == "AcceptVerbs")
            {
                foreach (var arg in attribute.ArgumentList?.Arguments ?? default)
                {
                    if (arg.NameEquals?.Name.Identifier.Text == "Route")
                    {
                        var t = StringOf(arg.Expression);
                        if (t is not null) templates.Add(t);
                    }
                    else if (arg.NameEquals is null && StringOf(arg.Expression) is { } v && !verbs.Contains(v.ToUpperInvariant())) verbs.Add(v.ToUpperInvariant());
                }
            }
        }
        return (templates, verbs);
    }

    public static AuthorizationFacts Authorization(SyntaxList<AttributeListSyntax> lists)
    {
        var facts = new AuthorizationFacts();
        foreach (var attribute in All(lists))
        {
            var name = Name(attribute);
            if (name == "AllowAnonymous") facts.AllowAnonymous = true;
            if (name == "Authorize")
            {
                facts.Authorize = true;
                var policy = FirstString(attribute) ?? Named(attribute, "Policy");
                if (!string.IsNullOrEmpty(policy) && attribute.ArgumentList is not null) facts.Policies.Add(policy);
                var roles = Named(attribute, "Roles");
                if (!string.IsNullOrEmpty(roles)) facts.Roles.AddRange(roles.Split(',').Select(r => r.Trim()).Where(r => r.Length > 0));
                var schemes = Named(attribute, "AuthenticationSchemes");
                if (!string.IsNullOrEmpty(schemes)) facts.Schemes.AddRange(schemes.Split(',').Select(s => s.Trim()).Where(s => s.Length > 0));
            }
        }
        return facts;
    }

    /// <summary>Method attributes override class attributes: AllowAnonymous wins on the method, Authorize accumulates.</summary>
    public static AuthorizationFacts Combine(AuthorizationFacts type, AuthorizationFacts method)
    {
        var facts = new AuthorizationFacts
        {
            Authorize = type.Authorize || method.Authorize,
            AllowAnonymous = method.AllowAnonymous || (type.AllowAnonymous && !method.Authorize),
            Policies = type.Policies.Concat(method.Policies).Distinct().ToList(),
            Roles = type.Roles.Concat(method.Roles).Distinct().ToList(),
            Schemes = type.Schemes.Concat(method.Schemes).Distinct().ToList(),
        };
        facts.Effective = facts.AllowAnonymous ? "anonymous" : facts.Authorize ? "required" : "unknown";
        return facts;
    }

    /// <summary>Replace [controller], [action] and [area] tokens and join a prefix with a template.</summary>
    public static string Combine(string? prefix, string? template, string controller, string action, string? area)
    {
        static string Tokens(string t, string controller, string action, string? area) =>
            t.Replace("[controller]", controller, StringComparison.OrdinalIgnoreCase)
             .Replace("[action]", action, StringComparison.OrdinalIgnoreCase)
             .Replace("[area]", area ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        var p = prefix is null ? null : Tokens(prefix, controller, action, area);
        var t = template is null ? null : Tokens(template, controller, action, area);
        if (t is not null && (t.StartsWith('/') || t.StartsWith("~/", StringComparison.Ordinal)))
            return "/" + t.TrimStart('~', '/');
        var joined = string.Join("/", new[] { p, t }.Where(s => !string.IsNullOrEmpty(s)).Select(s => s!.Trim('/')));
        return "/" + joined.Replace("//", "/");
    }

    public static string ValueKindOf(string typeText, ITypeSymbol? type)
    {
        if (type is not null)
        {
            var t = type is INamedTypeSymbol { IsGenericType: true, OriginalDefinition.SpecialType: SpecialType.System_Nullable_T } n ? n.TypeArguments[0] : type;
            switch (t.SpecialType)
            {
                case SpecialType.System_String:
                case SpecialType.System_Char:
                case SpecialType.System_DateTime:
                    return "string";
                case SpecialType.System_Boolean:
                    return "boolean";
                case SpecialType.System_Byte:
                case SpecialType.System_SByte:
                case SpecialType.System_Int16:
                case SpecialType.System_UInt16:
                case SpecialType.System_Int32:
                case SpecialType.System_UInt32:
                case SpecialType.System_Int64:
                case SpecialType.System_UInt64:
                case SpecialType.System_Decimal:
                case SpecialType.System_Single:
                case SpecialType.System_Double:
                    return "number";
            }
            if (t.TypeKind == TypeKind.Enum) return "string";
            if (t.TypeKind == TypeKind.Array) return "array";
            if (t.Name is "Guid" or "DateTimeOffset" or "DateOnly" or "TimeOnly" or "TimeSpan" or "Uri") return "string";
            if (t.Name is "IFormFile" or "IFormFileCollection") return "file";
            if (t is INamedTypeSymbol named && named.IsGenericType && named.AllInterfaces.Any(i => i.Name == "IEnumerable")) return "array";
            return "object";
        }
        var text = typeText.TrimEnd('?');
        if (text is "string" or "String" or "char" or "Guid" or "DateTime" or "DateTimeOffset" or "DateOnly" or "TimeOnly" or "TimeSpan" or "Uri") return "string";
        if (text is "bool" or "Boolean") return "boolean";
        if (text is "int" or "long" or "short" or "byte" or "sbyte" or "uint" or "ulong" or "ushort" or "decimal" or "double" or "float" or "Int32" or "Int64" or "Decimal" or "Double" or "Single") return "number";
        if (text is "IFormFile" or "IFormFileCollection") return "file";
        if (text.EndsWith("[]", StringComparison.Ordinal) || text.StartsWith("List<", StringComparison.Ordinal) || text.StartsWith("IEnumerable<", StringComparison.Ordinal) || text.StartsWith("IList<", StringComparison.Ordinal) || text.StartsWith("ICollection<", StringComparison.Ordinal)) return "array";
        return "object";
    }

    /// <summary>Types the framework supplies rather than binds from the request.</summary>
    public static bool IsFrameworkSupplied(string typeText, ITypeSymbol? type)
    {
        var name = type?.Name ?? typeText.TrimEnd('?');
        var generic = name.IndexOf('<');
        if (generic > 0) name = name[..generic];
        return name is "CancellationToken" or "HttpContext" or "HttpRequest" or "HttpResponse" or "ClaimsPrincipal" or "IServiceProvider" or "IFormatProvider"
            or "ILogger" or "IConfiguration" or "IWebHostEnvironment" or "IHostEnvironment" or "LinkGenerator" or "IUrlHelper" or "Stream" or "PipeReader" or "PipeWriter"
            || type is not null && IsService(type)
            || typeText.StartsWith("ILogger<", StringComparison.Ordinal) || typeText.StartsWith("IOptions<", StringComparison.Ordinal) || typeText.StartsWith("IOptionsSnapshot<", StringComparison.Ordinal) || typeText.StartsWith("IOptionsMonitor<", StringComparison.Ordinal);
    }

    private static bool IsService(ITypeSymbol type)
        => type.TypeKind == TypeKind.Interface && type.ContainingNamespace?.ToDisplayString().StartsWith("Microsoft.", StringComparison.Ordinal) == true;

    /// <summary>
    /// Injected collaborators rather than request data: connections, contexts, clients, repositories, and interfaces.
    /// The framework decides by DI registration at runtime; this is the static reading of the same convention.
    /// </summary>
    public static bool LooksLikeService(string typeText, ITypeSymbol? type)
    {
        var name = type?.Name ?? typeText.TrimEnd('?');
        var generic = name.IndexOf('<');
        if (generic > 0) name = name[..generic];
        if (type is { TypeKind: TypeKind.Interface }) return true;
        if (type is null && name.Length > 1 && name[0] == 'I' && char.IsUpper(name[1])) return true;
        return name.EndsWith("Connection", StringComparison.Ordinal) || name.EndsWith("Context", StringComparison.Ordinal) || name.EndsWith("DbContext", StringComparison.Ordinal)
            || name.EndsWith("Client", StringComparison.Ordinal) || name.EndsWith("Service", StringComparison.Ordinal) || name.EndsWith("Repository", StringComparison.Ordinal)
            || name.EndsWith("Factory", StringComparison.Ordinal) || name.EndsWith("Provider", StringComparison.Ordinal) || name.EndsWith("Manager", StringComparison.Ordinal)
            || name.EndsWith("Handler", StringComparison.Ordinal) || name.EndsWith("Logger", StringComparison.Ordinal) || name.EndsWith("Accessor", StringComparison.Ordinal)
            || name is "Stream" or "PipeReader";
    }

    /// <summary>Where a value comes from, from its attribute or, failing that, its type and the route.</summary>
    public static string LocationOf(string? bindingAttribute, string valueKind, string typeText, string name, IEnumerable<string> routeTemplates, bool apiController, ITypeSymbol? type, bool minimalApi)
    {
        switch (bindingAttribute)
        {
            case "FromQuery": return "query";
            case "FromRoute": return "path";
            case "FromBody": return "body";
            case "FromForm": return valueKind == "file" ? "file" : "form";
            case "FromHeader": return "header";
            case "FromServices":
            case "FromKeyedServices":
                return "none";
            case "AsParameters": return "query";
        }
        if (IsFrameworkSupplied(typeText, type)) return "none";
        if (valueKind == "object" && LooksLikeService(typeText, type)) return "none";
        if (valueKind == "file") return "file";
        if (routeTemplates.Any(t => t.Contains("{" + name, StringComparison.OrdinalIgnoreCase) || t.Contains("{*" + name, StringComparison.OrdinalIgnoreCase))) return "path";
        if (valueKind is "string" or "number" or "boolean") return "query";
        if (valueKind == "array") return "query";
        // Complex types: [ApiController] and minimal APIs infer the body; classic MVC binds from any value provider.
        if (type is not null && type.TypeKind == TypeKind.Interface && !minimalApi) return "none";
        return apiController || minimalApi ? "body" : "query";
    }
}
