using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Spectra.Semantics;

/// <summary>
/// What Program.cs / Startup.cs wires: authentication schemes, authorization policies, CORS,
/// the middleware order, DI registrations, and option assignments made inside registration lambdas.
/// </summary>
public sealed class StartupExtractor
{
    private static readonly Dictionary<string, string> AuthApis = new(StringComparer.Ordinal)
    {
        ["AddJwtBearer"] = "jwt",
        ["AddCookie"] = "cookie",
        ["AddOpenIdConnect"] = "oidc",
        ["AddIdentity"] = "identity",
        ["AddDefaultIdentity"] = "identity",
        ["AddIdentityCore"] = "identity",
        ["AddIdentityApiEndpoints"] = "identity",
        ["AddNegotiate"] = "negotiate",
        ["AddCertificate"] = "certificate",
        ["AddMicrosoftIdentityWebApi"] = "microsoft-identity",
        ["AddMicrosoftIdentityWebApp"] = "microsoft-identity",
        ["AddBearerToken"] = "bearer-token",
        ["AddScheme"] = "custom",
    };

    private static readonly HashSet<string> Lifetimes = new(StringComparer.Ordinal) { "AddScoped", "AddTransient", "AddSingleton", "TryAddScoped", "TryAddTransient", "TryAddSingleton" };

    private static readonly HashSet<string> OptionApis = new(StringComparer.Ordinal)
    {
        "AddJwtBearer", "AddCookie", "AddOpenIdConnect", "AddAuthentication", "AddAuthorization", "AddSession", "AddAntiforgery", "AddCors", "ConfigureApplicationCookie", "AddIdentity", "AddDefaultIdentity", "AddIdentityCore", "Configure", "AddHsts", "AddHttpsRedirection", "AddDbContext", "AddControllers", "AddNewtonsoftJson", "AddJsonOptions", "AddDataProtection", "AddRateLimiter", "AddResponseCompression",
    };

    private readonly string _root;
    private readonly StartupFacts _facts;
    private int _middlewareOrder;

    public StartupExtractor(string root, StartupFacts facts)
    {
        _root = root;
        _facts = facts;
    }

    public void Visit(SyntaxNode root, SemanticModel model, string file)
    {
        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (invocation.Expression is not MemberAccessExpressionSyntax member) continue;
            var name = member.Name switch { GenericNameSyntax g => g.Identifier.Text, _ => member.Name.Identifier.Text };
            var args = invocation.ArgumentList.Arguments;
            // Anchor on the method name: in a fluent chain every call's expression starts where the chain starts.
            var location = LocationOf(member.Name, file);

            if (AuthApis.TryGetValue(name, out var kind))
            {
                var scheme = args.Count > 0 && args[0].Expression is LiteralExpressionSyntax { Token.Value: string s } ? s : null;
                _facts.Authentication.Add(new AuthSchemeFacts { Kind = kind, Api = name, Scheme = scheme, Location = location });
            }
            else if (name == "AddAuthentication")
            {
                if (args.Count > 0 && args[0].Expression is not LambdaExpressionSyntax) _facts.DefaultAuthenticationScheme = Attributes.StringOf(args[0].Expression);
            }
            else if (name == "AddPolicy" && member.Expression.ToString().Contains("options", StringComparison.OrdinalIgnoreCase) && args.Count >= 2 && !IsInsideCors(invocation))
            {
                var policy = new PolicyFacts { Name = Attributes.StringOf(args[0].Expression) ?? "?", Location = location };
                foreach (var req in args[1].Expression.DescendantNodesAndSelf().OfType<InvocationExpressionSyntax>())
                    if (req.Expression is MemberAccessExpressionSyntax rm && rm.Name.Identifier.Text.StartsWith("Require", StringComparison.Ordinal))
                        policy.Requirements.Add(rm.Name.Identifier.Text + (req.ArgumentList.Arguments.Count > 0 ? $"({string.Join(", ", req.ArgumentList.Arguments.Select(a => Attributes.StringOf(a.Expression)))})" : "()"));
                _facts.AuthorizationPolicies.Add(policy);
            }
            else if (name == "AddPolicy" && IsInsideCors(invocation) && args.Count >= 2)
            {
                _facts.Cors.Add(CorsOf(Attributes.StringOf(args[0].Expression), args[1].Expression, location));
            }
            else if (name == "AddDefaultPolicy" && IsInsideCors(invocation) && args.Count >= 1)
            {
                _facts.Cors.Add(CorsOf(null, args[0].Expression, location));
            }
            else if (name.StartsWith("Use", StringComparison.Ordinal) && IsAppBuilder(member.Expression.ToString()))
            {
                var argument = args.Count > 0 ? Attributes.StringOf(args[0].Expression) : null;
                if (argument is { Length: > 200 }) argument = argument[..200];
                _facts.Middleware.Add(new MiddlewareFacts { Api = name, Order = ++_middlewareOrder, Location = location, Argument = args.Count > 0 && args[0].Expression is LambdaExpressionSyntax ? "<lambda>" : argument });
            }
            else if (name is "MapControllers" or "MapControllerRoute" or "MapDefaultControllerRoute" or "MapRazorPages" or "MapHub" or "MapGrpcService" or "MapHealthChecks" or "MapFallbackToFile" or "MapIdentityApi")
            {
                _facts.Middleware.Add(new MiddlewareFacts { Api = name, Order = ++_middlewareOrder, Location = location, Argument = args.Count > 0 ? Attributes.StringOf(args[0].Expression) : null });
            }
            else if (Lifetimes.Contains(name))
            {
                var registration = new ServiceRegistration { Lifetime = name.Replace("TryAdd", "").Replace("Add", "").ToLowerInvariant(), Location = location };
                if (member.Name is GenericNameSyntax generic)
                {
                    registration.Service = generic.TypeArgumentList.Arguments[0].ToString();
                    registration.Implementation = generic.TypeArgumentList.Arguments.Count > 1 ? generic.TypeArgumentList.Arguments[1].ToString() : null;
                }
                else if (args.Count > 0)
                {
                    registration.Service = args[0].Expression is TypeOfExpressionSyntax t ? t.Type.ToString() : args[0].Expression.ToString();
                    registration.Implementation = args.Count > 1 ? args[1].Expression is TypeOfExpressionSyntax t2 ? t2.Type.ToString() : "<factory>" : null;
                }
                if (registration.Service.Length > 0) _facts.Services.Add(registration);
            }
            else if (name is "AddDbContext" or "AddDbContextPool" or "AddDbContextFactory" && member.Name is GenericNameSyntax dbGeneric)
            {
                var provider = invocation.DescendantNodes().OfType<InvocationExpressionSyntax>()
                    .Select(i => i.Expression is MemberAccessExpressionSyntax pm ? pm.Name.Identifier.Text : null)
                    .FirstOrDefault(n => n is not null && n.StartsWith("Use", StringComparison.Ordinal));
                _facts.Services.Add(new ServiceRegistration { Lifetime = "scoped", Service = dbGeneric.TypeArgumentList.Arguments[0].ToString(), Implementation = "DbContext", Provider = provider, Location = location });
            }
            else if (name == "AddHttpClient")
            {
                _facts.Services.Add(new ServiceRegistration { Lifetime = "transient", Service = "HttpClient", Implementation = member.Name is GenericNameSyntax hg ? hg.TypeArgumentList.Arguments[0].ToString() : args.Count > 0 ? Attributes.StringOf(args[0].Expression) : null, Location = location });
            }

            if (OptionApis.Contains(name))
            {
                foreach (var lambda in args.Select(a => a.Expression).OfType<LambdaExpressionSyntax>())
                    CollectSettings(name, lambda, file);
            }
        }

        // options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        foreach (var assignment in root.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (assignment.Left is MemberAccessExpressionSyntax { Name.Identifier.Text: "FallbackPolicy" } && assignment.Right.ToString().Contains("RequireAuthenticatedUser", StringComparison.Ordinal))
                _facts.FallbackPolicyRequiresAuthentication = true;
        }
    }

    private static bool IsAppBuilder(string receiver)
        => receiver is "app" or "builder" or "applicationBuilder" || receiver.EndsWith(".app", StringComparison.Ordinal) || receiver.StartsWith("app.", StringComparison.Ordinal) || receiver.Contains("WebApplication", StringComparison.Ordinal);

    private static bool IsInsideCors(SyntaxNode node)
    {
        for (var n = node.Parent; n is not null; n = n.Parent)
            if (n is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Name.Identifier.Text: "AddCors" } }) return true;
        return false;
    }

    private CorsFacts CorsOf(string? policyName, ExpressionSyntax builderLambda, Location location)
    {
        var cors = new CorsFacts { PolicyName = policyName, Location = location };
        foreach (var call in builderLambda.DescendantNodesAndSelf().OfType<InvocationExpressionSyntax>())
        {
            if (call.Expression is not MemberAccessExpressionSyntax m) continue;
            switch (m.Name.Identifier.Text)
            {
                case "AllowAnyOrigin": cors.AllowAnyOrigin = true; break;
                case "AllowCredentials": cors.AllowCredentials = true; break;
                case "AllowAnyHeader": cors.AllowAnyHeader = true; break;
                case "AllowAnyMethod": cors.AllowAnyMethod = true; break;
                case "WithOrigins":
                    foreach (var a in call.ArgumentList.Arguments)
                        if (Attributes.StringOf(a.Expression) is { } o && a.Expression is LiteralExpressionSyntax) cors.Origins.Add(o);
                        else cors.Origins.Add("<expression>");
                    break;
                case "SetIsOriginAllowed":
                    cors.Origins.Add(call.ArgumentList.Arguments.ToString().Contains("true", StringComparison.Ordinal) ? "<any: SetIsOriginAllowed(_ => true)>" : "<predicate>");
                    if (call.ArgumentList.Arguments.ToString().Contains("=> true", StringComparison.Ordinal)) cors.AllowAnyOrigin = true;
                    break;
            }
        }
        return cors;
    }

    /// <summary>`options.Cookie.HttpOnly = false;` inside the lambda passed to a registration.</summary>
    private void CollectSettings(string api, LambdaExpressionSyntax lambda, string file)
    {
        var parameterName = lambda switch
        {
            SimpleLambdaExpressionSyntax s => s.Parameter.Identifier.Text,
            ParenthesizedLambdaExpressionSyntax p => p.ParameterList.Parameters.FirstOrDefault()?.Identifier.Text,
            _ => null,
        };
        if (parameterName is null) return;
        foreach (var assignment in lambda.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            var left = assignment.Left.ToString();
            var root = left.Split('.')[0];
            if (root != parameterName && !left.StartsWith(parameterName + ".", StringComparison.Ordinal)) continue;
            var path = left.StartsWith(parameterName + ".", StringComparison.Ordinal) ? left[(parameterName.Length + 1)..] : left;
            _facts.Settings.Add(new SettingFacts { Api = api, Path = path, Value = Describe(assignment.Right), Location = LocationOf(assignment, file) });
        }
        // options.AddPolicy("x", ...) / options.TokenValidationParameters = new(){ ... } initialisers
        foreach (var initializer in lambda.DescendantNodes().OfType<InitializerExpressionSyntax>())
        {
            if (initializer.Parent is not (ObjectCreationExpressionSyntax or ImplicitObjectCreationExpressionSyntax)) continue;
            var target = initializer.Parent.Parent is AssignmentExpressionSyntax owner ? owner.Left.ToString() : null;
            if (target is null || !target.StartsWith(parameterName + ".", StringComparison.Ordinal)) continue;
            var prefix = target[(parameterName.Length + 1)..];
            foreach (var expr in initializer.Expressions.OfType<AssignmentExpressionSyntax>())
                _facts.Settings.Add(new SettingFacts { Api = api, Path = $"{prefix}.{expr.Left}", Value = Describe(expr.Right), Location = LocationOf(expr, file) });
        }
    }

    /// <summary>Booleans, numbers and enum members as written; strings only by length, so no secret is copied out.</summary>
    private static string Describe(ExpressionSyntax expression) => expression switch
    {
        LiteralExpressionSyntax { Token.Value: string s } => $"<string, {s.Length} chars>",
        LiteralExpressionSyntax l => l.Token.Text,
        MemberAccessExpressionSyntax m => m.ToString(),
        PrefixUnaryExpressionSyntax u => u.ToString(),
        InvocationExpressionSyntax i when i.ToString().Contains("GetBytes", StringComparison.Ordinal) && i.ToString().Contains('"') => "<key from string literal>",
        InvocationExpressionSyntax i when i.ToString().Contains("Configuration", StringComparison.Ordinal) => "<from configuration>",
        InvocationExpressionSyntax i when i.ToString().Contains("Environment", StringComparison.Ordinal) => "<from environment>",
        ObjectCreationExpressionSyntax o => $"new {o.Type}",
        _ => expression.ToString().Length > 120 ? "<expression>" : expression.ToString(),
    };

    private Location LocationOf(SyntaxNode node, string file)
    {
        var span = node.GetLocation().GetLineSpan();
        return new Location { File = Workspace.Relative(_root, file), Line = span.StartLinePosition.Line + 1, EndLine = span.EndLinePosition.Line + 1 };
    }
}
