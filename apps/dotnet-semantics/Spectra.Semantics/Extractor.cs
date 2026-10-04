using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Spectra.Semantics;

/// <summary>Walks the compilation and fills a <see cref="SemanticsDocument"/>.</summary>
public sealed class Extractor
{
    private readonly string _root;
    private readonly Compilation _compilation;
    private readonly SemanticsDocument _doc = new();
    private readonly HashSet<string> _frameworkTypesResolved = new(StringComparer.Ordinal);
    private int _sinkCounter;

    public Extractor(string root, Compilation compilation)
    {
        _root = root;
        _compilation = compilation;
        _doc.Root = root.Replace('\\', '/');
    }

    public SemanticsDocument Run()
    {
        var trees = _compilation.SyntaxTrees.ToList();
        _doc.Files = trees.Count;
        var startup = new StartupExtractor(_root, _doc.Startup);

        foreach (var tree in trees)
        {
            var model = _compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            var rootNode = tree.GetRoot();

            foreach (var type in rootNode.DescendantNodes().OfType<TypeDeclarationSyntax>())
                VisitType(type, model, tree.FilePath);

            VisitMinimalEndpoints(rootNode, model, tree.FilePath);
            startup.Visit(rootNode, model, tree.FilePath);
        }

        // Fluent chains are visited outermost-first; readers expect source order.
        static int ByLocation(Location a, Location b) => string.CompareOrdinal(a.File, b.File) != 0 ? string.CompareOrdinal(a.File, b.File) : a.Line.CompareTo(b.Line);
        _doc.Startup.Authentication.Sort((a, b) => ByLocation(a.Location, b.Location));
        _doc.Startup.Middleware.Sort((a, b) => ByLocation(a.Location, b.Location));
        for (var i = 0; i < _doc.Startup.Middleware.Count; i++) _doc.Startup.Middleware[i].Order = i + 1;
        _doc.Startup.Services.Sort((a, b) => ByLocation(a.Location, b.Location));
        _doc.Startup.Settings.Sort((a, b) => ByLocation(a.Location, b.Location));

        _doc.Diagnostics.SemanticResolution = _frameworkTypesResolved.Contains("ControllerBase") || _frameworkTypesResolved.Contains("attribute") ? "full" : _frameworkTypesResolved.Count > 0 ? "partial" : "none";
        return _doc;
    }

    private Location LocationOf(SyntaxNode node, string file)
    {
        var span = node.GetLocation().GetLineSpan();
        return new Location { File = Workspace.Relative(_root, file), Line = span.StartLinePosition.Line + 1, EndLine = span.EndLinePosition.Line + 1 };
    }

    private static string MethodId(string typeName, string methodName, Location location) => $"{typeName}.{methodName}@{location.File}:{location.Line}";

    private void VisitType(TypeDeclarationSyntax type, SemanticModel model, string file)
    {
        var symbol = SafeDeclared(model, type) as INamedTypeSymbol;
        var facts = new TypeFacts
        {
            Name = type.Identifier.Text,
            FullName = symbol?.ToDisplayString() ?? QualifiedName(type),
            Kind = type switch { InterfaceDeclarationSyntax => "interface", RecordDeclarationSyntax => "record", StructDeclarationSyntax => "struct", _ => "class" },
            Location = LocationOf(type, file),
            Resolution = symbol is null ? "syntactic" : "semantic",
        };
        if (symbol is not null)
        {
            for (var b = symbol.BaseType; b is not null && b.SpecialType != SpecialType.System_Object; b = b.BaseType) facts.BaseTypes.Add(b.Name);
            facts.Interfaces.AddRange(symbol.AllInterfaces.Select(i => i.Name).Distinct());
            if (facts.BaseTypes.Contains("ControllerBase")) _frameworkTypesResolved.Add("ControllerBase");
        }
        if (type.BaseList is not null && facts.BaseTypes.Count == 0 && facts.Interfaces.Count == 0)
        {
            foreach (var b in type.BaseList.Types)
            {
                var name = b.Type switch { GenericNameSyntax g => g.Identifier.Text, QualifiedNameSyntax q => q.Right.Identifier.Text, _ => b.Type.ToString() };
                if (name.StartsWith('I') && name.Length > 1 && char.IsUpper(name[1])) facts.Interfaces.Add(name); else facts.BaseTypes.Add(name);
            }
        }

        var isController = facts.BaseTypes.Contains("ControllerBase") || facts.BaseTypes.Contains("Controller")
            || Attributes.Has(type.AttributeLists, "ApiController")
            || (facts.BaseTypes.Count == 0 || facts.BaseTypes.Any(b => b.EndsWith("Controller", StringComparison.Ordinal))) && facts.Name.EndsWith("Controller", StringComparison.Ordinal) && !type.Modifiers.Any(SyntaxKind.AbstractKeyword);

        ControllerFacts? controller = null;
        if (isController && type is ClassDeclarationSyntax)
        {
            var (prefixes, _) = Attributes.RoutesAndVerbs(type.AttributeLists);
            controller = new ControllerFacts
            {
                Name = facts.Name,
                FullName = facts.FullName,
                Location = facts.Location,
                BaseType = facts.BaseTypes.FirstOrDefault(),
                IsApiController = Attributes.Has(type.AttributeLists, "ApiController") || symbol is not null && HasAttributeInChain(symbol, "ApiControllerAttribute"),
                RoutePrefixes = prefixes,
                Area = Attributes.All(type.AttributeLists).Where(a => Attributes.Name(a) == "Area").Select(Attributes.FirstString).FirstOrDefault(),
                Authorization = Attributes.Authorization(type.AttributeLists),
                Resolution = facts.Resolution,
            };
            if (Attributes.All(type.AttributeLists).Any()) _frameworkTypesResolved.Add("attribute");
        }

        foreach (var member in type.Members.OfType<MethodDeclarationSyntax>())
        {
            var methodSymbol = SafeDeclared(model, member) as IMethodSymbol;
            var location = LocationOf(member, file);
            var method = new MethodFacts
            {
                Name = member.Identifier.Text,
                Location = location,
                IsPublic = member.Modifiers.Any(SyntaxKind.PublicKeyword),
                IsStatic = member.Modifiers.Any(SyntaxKind.StaticKeyword),
                ReturnType = member.ReturnType.ToString(),
            };
            method.Id = MethodId(facts.Name, method.Name, location);

            var isAction = controller is not null && method.IsPublic && !method.IsStatic && !Attributes.Has(member.AttributeLists, "NonAction") && !member.Modifiers.Any(SyntaxKind.OverrideKeyword);
            var (templates, verbs) = Attributes.RoutesAndVerbs(member.AttributeLists);
            var controllerName = facts.Name.EndsWith("Controller", StringComparison.Ordinal) ? facts.Name[..^"Controller".Length] : facts.Name;
            var routeTemplates = new List<string>();
            if (controller is not null)
            {
                var prefixes = controller.RoutePrefixes.Count > 0 ? controller.RoutePrefixes : new List<string> { string.Empty };
                var own = templates.Count > 0 ? templates : new List<string?> { null }!;
                foreach (var prefix in prefixes)
                    foreach (var template in own)
                    {
                        var combined = controller.RoutePrefixes.Count == 0 && templates.Count == 0
                            ? Attributes.Combine(null, "[controller]/[action]", controllerName, method.Name, controller.Area)
                            : Attributes.Combine(prefix.Length == 0 ? null : prefix, template, controllerName, method.Name, controller.Area);
                        if (!routeTemplates.Contains(combined)) routeTemplates.Add(combined);
                    }
            }

            foreach (var parameter in member.ParameterList.Parameters)
                method.Parameters.Add(ParameterOf(parameter, model, routeTemplates, controller?.IsApiController ?? false, minimalApi: false));
            facts.Methods.Add(method);

            SyntaxNode? body = (SyntaxNode?)member.Body ?? member.ExpressionBody;
            var sinkIds = new List<string>();
            var callIds = new List<string>();
            if (body is not null) VisitBody(body, model, file, facts.Name, method.Name, method.Id, method.Parameters, sinkIds, callIds);

            if (isAction && controller is not null)
            {
                if (verbs.Count == 0) verbs.Add(InferVerb(method.Name));
                var action = new ActionFacts
                {
                    Id = method.Id,
                    Name = method.Name,
                    Location = location,
                    HttpMethods = verbs,
                    RouteTemplates = routeTemplates,
                    Authorization = Attributes.Combine(controller.Authorization, Attributes.Authorization(member.AttributeLists)),
                    Parameters = method.Parameters,
                    ReturnType = method.ReturnType,
                    Sinks = sinkIds,
                    Calls = callIds,
                };
                controller.Actions.Add(action);
            }
        }

        // Constructors and property bodies can hold sinks too (rare, but a repository may build SQL in a field initialiser).
        foreach (var ctor in type.Members.OfType<ConstructorDeclarationSyntax>())
        {
            SyntaxNode? body = (SyntaxNode?)ctor.Body ?? ctor.ExpressionBody;
            if (body is null) continue;
            var location = LocationOf(ctor, file);
            var id = MethodId(facts.Name, ".ctor", location);
            var parameters = ctor.ParameterList.Parameters.Select(p => ParameterOf(p, model, Array.Empty<string>(), false, false)).ToList();
            VisitBody(body, model, file, facts.Name, ".ctor", id, parameters, new List<string>(), new List<string>());
        }

        _doc.Types.Add(facts);
        if (controller is not null)
        {
            controller.Authorization.Effective = controller.Authorization.AllowAnonymous ? "anonymous" : controller.Authorization.Authorize ? "required" : "unknown";
            _doc.Controllers.Add(controller);
        }
    }

    private static bool HasAttributeInChain(INamedTypeSymbol symbol, string attributeName)
    {
        for (var t = symbol; t is not null; t = t.BaseType)
            if (t.GetAttributes().Any(a => a.AttributeClass?.Name == attributeName)) return true;
        return false;
    }

    private static string InferVerb(string actionName)
    {
        foreach (var (prefix, verb) in new[] { ("Get", "GET"), ("Post", "POST"), ("Put", "PUT"), ("Delete", "DELETE"), ("Patch", "PATCH"), ("Create", "POST"), ("Update", "PUT"), ("Remove", "DELETE") })
            if (actionName.StartsWith(prefix, StringComparison.Ordinal)) return verb;
        return "GET";
    }

    private ParameterFacts ParameterOf(ParameterSyntax parameter, SemanticModel model, IReadOnlyList<string> routeTemplates, bool apiController, bool minimalApi)
    {
        var typeText = parameter.Type?.ToString() ?? "object";
        var symbol = SafeDeclared(model, parameter) as IParameterSymbol;
        var type = symbol?.Type is { TypeKind: not TypeKind.Error } t ? t : null;
        var binding = Attributes.All(parameter.AttributeLists).Select(Attributes.Name).FirstOrDefault(Attributes.BindingAttributes.Contains);
        var bindingAttribute = Attributes.All(parameter.AttributeLists).FirstOrDefault(a => Attributes.Name(a) == binding);
        var boundName = bindingAttribute is null ? null : Attributes.Named(bindingAttribute, "Name");
        var valueKind = Attributes.ValueKindOf(typeText, type);
        var facts = new ParameterFacts
        {
            Name = parameter.Identifier.Text,
            Type = typeText,
            ValueKind = valueKind,
            BindingAttribute = binding,
            BoundName = string.IsNullOrEmpty(boundName) ? parameter.Identifier.Text : boundName,
        };
        facts.Location = Attributes.LocationOf(binding, valueKind, typeText, facts.BoundName, routeTemplates, apiController, type, minimalApi);
        return facts;
    }

    /// <summary>Sinks and calls inside one method body.</summary>
    private void VisitBody(SyntaxNode body, SemanticModel model, string file, string typeName, string methodName, string methodId, IReadOnlyList<ParameterFacts> parameters, List<string> sinkIds, List<string> callIds)
    {
        foreach (var node in body.DescendantNodesAndSelf())
        {
            switch (node)
            {
                case InvocationExpressionSyntax invocation:
                {
                    var spec = Sinks.ForInvocation(invocation, model, out var resolvedType, out var resolution);
                    if (spec is not null)
                    {
                        var args = invocation.ArgumentList.Arguments;
                        var arguments = ArgumentsFor(spec, args.Select(a => a.Expression).ToList());
                        var formattable = false;
                        if (spec.FormattableIsSafe)
                        {
                            var method = SafeSymbol(model, invocation) as IMethodSymbol;
                            var parameterType = method?.Parameters.Skip(method.IsExtensionMethod && method.ReducedFrom is null ? 1 : 0).FirstOrDefault()?.Type.Name;
                            formattable = parameterType == "FormattableString" || spec.Api is "FromSqlInterpolated" or "ExecuteSqlInterpolated" or "ExecuteSqlInterpolatedAsync";
                        }
                        AddSink(spec, arguments, Anchor(invocation), model, file, typeName, methodName, methodId, parameters, body, resolvedType, resolution, formattable, sinkIds);
                    }
                    AddCall(invocation, model, file, methodId, callIds);
                    break;
                }
                case ObjectCreationExpressionSyntax creation:
                {
                    var spec = Sinks.ForCreation(creation, model, out var resolvedType, out var resolution);
                    if (spec is null) break;
                    var args = creation.ArgumentList?.Arguments ?? default;
                    var arguments = ArgumentsFor(spec, args.Select(a => a.Expression).ToList());
                    // `new SqlCommand()` then `.CommandText = ...`, `new ProcessStartInfo { ... }`: reported where the text is assigned, not here.
                    if (spec.ArgumentIndex != SinkSpec.None && arguments.Count == 0) break;
                    AddSink(spec, arguments, creation, model, file, typeName, methodName, methodId, parameters, body, resolvedType, resolution, false, sinkIds);
                    break;
                }
                case AssignmentExpressionSyntax assignment:
                {
                    if (Sinks.ForSetting(assignment) is { } setting)
                    {
                        var facts = new SinkFacts
                        {
                            Id = $"sink-{++_sinkCounter}",
                            Category = setting.Spec.Category,
                            Api = setting.Spec.Api,
                            Location = LocationOf(assignment, file),
                            EnclosingType = typeName,
                            EnclosingMethod = methodName,
                            EnclosingMethodId = methodId,
                            Argument = new ArgumentFacts { Kind = "setting", Text = assignment.Right.ToString().Trim(), Injectable = false, Reason = setting.Safe ? "a safe value" : "a value that enables the dangerous behaviour" },
                            Verdict = setting.Safe ? "safe" : "unsafe",
                            Resolution = "syntactic",
                        };
                        _doc.Sinks.Add(facts);
                        sinkIds.Add(facts.Id);
                        break;
                    }
                    var spec = Sinks.ForAssignment(assignment, model, out var resolvedType, out var resolution);
                    if (spec is null) break;
                    AddSink(spec, new[] { assignment.Right }, assignment, model, file, typeName, methodName, methodId, parameters, body, resolvedType, resolution, false, sinkIds);
                    break;
                }
            }
        }
    }

    /// <summary>The method-name token of a call: the line a reader points at, even inside a multi-line chain.</summary>
    private static SyntaxNode Anchor(InvocationExpressionSyntax invocation)
        => invocation.Expression is MemberAccessExpressionSyntax m ? m.Name : invocation;

    private static IReadOnlyList<ExpressionSyntax> ArgumentsFor(SinkSpec spec, IReadOnlyList<ExpressionSyntax> all)
    {
        if (spec.ArgumentIndex == SinkSpec.All) return all;
        if (spec.ArgumentIndex >= 0 && spec.ArgumentIndex < all.Count) return new[] { all[spec.ArgumentIndex] };
        return Array.Empty<ExpressionSyntax>();
    }

    private void AddSink(SinkSpec spec, IReadOnlyList<ExpressionSyntax> argument, SyntaxNode at, SemanticModel model, string file, string typeName, string methodName, string methodId, IReadOnlyList<ParameterFacts> parameters, SyntaxNode body, string? resolvedType, string resolution, bool formattable, List<string> sinkIds)
    {
        var facts = new SinkFacts
        {
            Id = $"sink-{++_sinkCounter}",
            Category = spec.Category,
            Api = spec.Api,
            ResolvedType = resolvedType,
            Location = LocationOf(at, file),
            EnclosingType = typeName,
            EnclosingMethod = methodName,
            EnclosingMethodId = methodId,
            Argument = Sinks.Analyse(argument, spec, body, parameters, model, formattable),
            Resolution = resolution,
        };
        facts.Verdict = spec.ArgumentIndex == SinkSpec.None ? "unsafe"
            : facts.Argument.Injectable ? "unsafe"
            : facts.Argument.Guards.Count > 0 ? "review"
            : facts.Argument.Kind == "unknown" && facts.Argument.Parameters.Count > 0 ? "review"
            : "safe";
        _doc.Sinks.Add(facts);
        sinkIds.Add(facts.Id);
    }

    private void AddCall(InvocationExpressionSyntax invocation, SemanticModel model, string file, string fromId, List<string> callIds)
    {
        var symbol = SafeSymbol(model, invocation) as IMethodSymbol;
        string to;
        string resolution;
        if (symbol is not null && symbol.ContainingType is not null)
        {
            var target = symbol.ReducedFrom ?? symbol.OriginalDefinition;
            to = $"{target.ContainingType.Name}.{target.Name}";
            resolution = "semantic";
            // Only calls into this code base matter for the chain; framework calls would drown the graph.
            if (!target.DeclaringSyntaxReferences.Any()) return;
        }
        else
        {
            var name = invocation.Expression switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                _ => null,
            };
            if (name is null) return;
            var receiver = invocation.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : string.Empty;
            // Unresolved: keep calls on injected members and on local identifiers (services, repositories).
            if (!(receiver.StartsWith('_') || receiver.Length > 0 && char.IsLower(receiver[0]) || receiver.Length == 0)) return;
            if (name is "Ok" or "NotFound" or "BadRequest" or "Created" or "NoContent" or "Unauthorized" or "Forbid" or "File" or "Content" or "Json" or "Redirect" or "View" or "ToList" or "ToListAsync" or "FirstOrDefault" or "Any" or "Select" or "Where") return;
            to = string.IsNullOrEmpty(receiver) ? name : $"{receiver}.{name}";
            resolution = "syntactic";
        }
        var edge = new CallEdge { From = fromId, To = to, Location = LocationOf(Anchor(invocation), file), Resolution = resolution };
        _doc.Calls.Add(edge);
        callIds.Add(to);
    }

    /// <summary>`app.MapGet("/x", handler)` and friends, with `MapGroup` prefixes and `.RequireAuthorization()` chains.</summary>
    private void VisitMinimalEndpoints(SyntaxNode root, SemanticModel model, string file)
    {
        var groups = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var declarator in root.DescendantNodes().OfType<VariableDeclaratorSyntax>())
        {
            if (declarator.Initializer?.Value is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Name.Identifier.Text: "MapGroup" } } group && group.ArgumentList.Arguments.Count > 0)
                groups[declarator.Identifier.Text] = Attributes.StringOf(group.ArgumentList.Arguments[0].Expression) ?? string.Empty;
        }

        foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            if (invocation.Expression is not MemberAccessExpressionSyntax member) continue;
            var name = member.Name.Identifier.Text;
            var verbs = name switch
            {
                "MapGet" => new List<string> { "GET" },
                "MapPost" => new List<string> { "POST" },
                "MapPut" => new List<string> { "PUT" },
                "MapDelete" => new List<string> { "DELETE" },
                "MapPatch" => new List<string> { "PATCH" },
                "MapMethods" => new List<string>(),
                "Map" => new List<string> { "GET", "POST", "PUT", "DELETE", "PATCH" },
                _ => null,
            };
            if (verbs is null) continue;
            var args = invocation.ArgumentList.Arguments;
            if (args.Count < 2) continue;
            var template = Attributes.StringOf(args[0].Expression) ?? string.Empty;
            var receiver = member.Expression.ToString();
            if (groups.TryGetValue(receiver, out var prefix)) template = "/" + (prefix.Trim('/') + "/" + template.Trim('/')).Trim('/');
            else if (!template.StartsWith('/')) template = "/" + template;
            ExpressionSyntax handler = args[^1].Expression;
            if (name == "MapMethods" && args.Count >= 3)
            {
                if (args[1].Expression is CollectionExpressionSyntax or ImplicitArrayCreationExpressionSyntax or ArrayCreationExpressionSyntax)
                    foreach (var literal in args[1].Expression.DescendantNodes().OfType<LiteralExpressionSyntax>()) verbs.Add(literal.Token.ValueText.ToUpperInvariant());
                handler = args[2].Expression;
            }

            var location = LocationOf(invocation, file);
            var endpoint = new EndpointFacts
            {
                Id = $"minimal@{location.File}:{location.Line}",
                Location = location,
                HttpMethods = verbs,
                RouteTemplate = template,
            };

            var parameters = new List<ParameterFacts>();
            SyntaxNode? body = null;
            switch (handler)
            {
                case ParenthesizedLambdaExpressionSyntax lambda:
                    endpoint.HandlerKind = "lambda";
                    foreach (var p in lambda.ParameterList.Parameters) parameters.Add(ParameterOf(p, model, new[] { template }, true, minimalApi: true));
                    body = (SyntaxNode?)lambda.Block ?? lambda.ExpressionBody;
                    break;
                case SimpleLambdaExpressionSyntax simple:
                    endpoint.HandlerKind = "lambda";
                    parameters.Add(ParameterOf(simple.Parameter, model, new[] { template }, true, minimalApi: true));
                    body = (SyntaxNode?)simple.Block ?? simple.ExpressionBody;
                    break;
                case IdentifierNameSyntax or MemberAccessExpressionSyntax:
                {
                    endpoint.HandlerKind = "method";
                    endpoint.HandlerName = handler.ToString();
                    var methodName = handler is MemberAccessExpressionSyntax hm ? hm.Name.Identifier.Text : handler.ToString();
                    var declaration = root.DescendantNodes().OfType<MethodDeclarationSyntax>().FirstOrDefault(m => m.Identifier.Text == methodName);
                    if (declaration is not null)
                    {
                        foreach (var p in declaration.ParameterList.Parameters) parameters.Add(ParameterOf(p, model, new[] { template }, true, minimalApi: true));
                        body = (SyntaxNode?)declaration.Body ?? declaration.ExpressionBody;
                    }
                    else
                    {
                        var localFn = root.DescendantNodes().OfType<LocalFunctionStatementSyntax>().FirstOrDefault(l => l.Identifier.Text == methodName);
                        if (localFn is not null)
                        {
                            foreach (var p in localFn.ParameterList.Parameters) parameters.Add(ParameterOf(p, model, new[] { template }, true, minimalApi: true));
                            body = (SyntaxNode?)localFn.Body ?? localFn.ExpressionBody;
                        }
                    }
                    break;
                }
            }
            endpoint.Parameters = parameters;

            // The chain after the Map call: .RequireAuthorization("policy"), .AllowAnonymous()
            var auth = new AuthorizationFacts();
            for (SyntaxNode? n = invocation.Parent; n is not null; n = n.Parent)
            {
                if (n is MemberAccessExpressionSyntax chain && chain.Parent is InvocationExpressionSyntax chainCall)
                {
                    switch (chain.Name.Identifier.Text)
                    {
                        case "RequireAuthorization":
                            auth.Authorize = true;
                            foreach (var a in chainCall.ArgumentList.Arguments)
                                if (Attributes.StringOf(a.Expression) is { Length: > 0 } policy && a.Expression is LiteralExpressionSyntax) auth.Policies.Add(policy);
                            break;
                        case "AllowAnonymous":
                            auth.AllowAnonymous = true;
                            break;
                    }
                    n = chainCall;
                    continue;
                }
                if (n is InvocationExpressionSyntax or ArgumentSyntax or ArgumentListSyntax) continue;
                break;
            }
            auth.Effective = auth.AllowAnonymous ? "anonymous" : auth.Authorize ? "required" : "unknown";
            endpoint.Authorization = auth;

            if (body is not null)
                VisitBody(body, model, file, "<minimal>", endpoint.HandlerName ?? $"{name} {template}", endpoint.Id, parameters, endpoint.Sinks, endpoint.Calls);
            _doc.MinimalEndpoints.Add(endpoint);
        }
    }

    private static string QualifiedName(TypeDeclarationSyntax type)
    {
        var parts = new List<string> { type.Identifier.Text };
        for (SyntaxNode? n = type.Parent; n is not null; n = n.Parent)
        {
            switch (n)
            {
                case TypeDeclarationSyntax outer: parts.Insert(0, outer.Identifier.Text); break;
                case BaseNamespaceDeclarationSyntax ns: parts.Insert(0, ns.Name.ToString()); break;
            }
        }
        return string.Join(".", parts);
    }

    private static ISymbol? SafeDeclared(SemanticModel model, SyntaxNode node)
    {
        try { return model.GetDeclaredSymbol(node); } catch (ArgumentException) { return null; }
    }

    private static ISymbol? SafeSymbol(SemanticModel model, SyntaxNode node)
    {
        try { return model.GetSymbolInfo(node).Symbol; } catch (ArgumentException) { return null; }
    }
}
