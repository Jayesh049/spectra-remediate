using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Spectra.Semantics;

/// <summary>
/// A place where a value the caller controls would do harm, and which argument carries it.
/// ArgumentIndex -1: the construction itself is the fact (weak algorithm, dangerous formatter); -2: every argument matters.
/// </summary>
public sealed record SinkSpec(string Category, string Api, int ArgumentIndex, bool ReceiverIsSql = false, bool FormattableIsSafe = false)
{
    public const int None = -1;
    public const int All = -2;
}

/// <summary>
/// The sink catalogue and the reasoning about how a sink's argument was built. Everything here is
/// intra-procedural on purpose: it says what this method does with its own inputs; the call graph
/// lets the correlation layer chain methods together.
/// </summary>
public static class Sinks
{
    /// <summary>Method names, by category. Receiver types are checked semantically when the compiler knows them, by name otherwise.</summary>
    private static readonly Dictionary<string, SinkSpec> Invocations = new(StringComparer.Ordinal)
    {
        // Entity Framework Core / EF6
        ["FromSqlRaw"] = new("sql", "FromSqlRaw", 0),
        ["ExecuteSqlRaw"] = new("sql", "ExecuteSqlRaw", 0),
        ["ExecuteSqlRawAsync"] = new("sql", "ExecuteSqlRawAsync", 0),
        ["SqlQueryRaw"] = new("sql", "SqlQueryRaw", 0),
        ["FromSql"] = new("sql", "FromSql", 0, FormattableIsSafe: true),
        ["FromSqlInterpolated"] = new("sql", "FromSqlInterpolated", 0, FormattableIsSafe: true),
        ["ExecuteSqlInterpolated"] = new("sql", "ExecuteSqlInterpolated", 0, FormattableIsSafe: true),
        ["ExecuteSqlInterpolatedAsync"] = new("sql", "ExecuteSqlInterpolatedAsync", 0, FormattableIsSafe: true),
        ["ExecuteSql"] = new("sql", "ExecuteSql", 0, FormattableIsSafe: true),
        ["ExecuteSqlAsync"] = new("sql", "ExecuteSqlAsync", 0, FormattableIsSafe: true),
        ["SqlQuery"] = new("sql", "SqlQuery", 0, FormattableIsSafe: true),
        ["ExecuteSqlCommand"] = new("sql", "ExecuteSqlCommand", 0),
        ["ExecuteSqlCommandAsync"] = new("sql", "ExecuteSqlCommandAsync", 0),
        // Dapper
        ["Query"] = new("sql", "Query", 0, ReceiverIsSql: true),
        ["QueryAsync"] = new("sql", "QueryAsync", 0, ReceiverIsSql: true),
        ["QueryFirst"] = new("sql", "QueryFirst", 0, ReceiverIsSql: true),
        ["QueryFirstAsync"] = new("sql", "QueryFirstAsync", 0, ReceiverIsSql: true),
        ["QueryFirstOrDefault"] = new("sql", "QueryFirstOrDefault", 0, ReceiverIsSql: true),
        ["QueryFirstOrDefaultAsync"] = new("sql", "QueryFirstOrDefaultAsync", 0, ReceiverIsSql: true),
        ["QuerySingle"] = new("sql", "QuerySingle", 0, ReceiverIsSql: true),
        ["QuerySingleAsync"] = new("sql", "QuerySingleAsync", 0, ReceiverIsSql: true),
        ["QuerySingleOrDefault"] = new("sql", "QuerySingleOrDefault", 0, ReceiverIsSql: true),
        ["QuerySingleOrDefaultAsync"] = new("sql", "QuerySingleOrDefaultAsync", 0, ReceiverIsSql: true),
        ["QueryMultiple"] = new("sql", "QueryMultiple", 0, ReceiverIsSql: true),
        ["QueryMultipleAsync"] = new("sql", "QueryMultipleAsync", 0, ReceiverIsSql: true),
        ["Execute"] = new("sql", "Execute", 0, ReceiverIsSql: true),
        ["ExecuteAsync"] = new("sql", "ExecuteAsync", 0, ReceiverIsSql: true),
        ["ExecuteScalar"] = new("sql", "ExecuteScalar", 0, ReceiverIsSql: true),
        ["ExecuteScalarAsync"] = new("sql", "ExecuteScalarAsync", 0, ReceiverIsSql: true),
        ["ExecuteReader"] = new("sql", "ExecuteReader", 0, ReceiverIsSql: true),
        ["ExecuteReaderAsync"] = new("sql", "ExecuteReaderAsync", 0, ReceiverIsSql: true),
        // OS command: the file name and the arguments both matter
        ["Start"] = new("command", "Process.Start", SinkSpec.All),
        // Files
        ["ReadAllText"] = new("path", "File.ReadAllText", 0),
        ["ReadAllTextAsync"] = new("path", "File.ReadAllTextAsync", 0),
        ["ReadAllBytes"] = new("path", "File.ReadAllBytes", 0),
        ["ReadAllBytesAsync"] = new("path", "File.ReadAllBytesAsync", 0),
        ["ReadAllLines"] = new("path", "File.ReadAllLines", 0),
        ["WriteAllText"] = new("path", "File.WriteAllText", 0),
        ["WriteAllTextAsync"] = new("path", "File.WriteAllTextAsync", 0),
        ["WriteAllBytes"] = new("path", "File.WriteAllBytes", 0),
        ["WriteAllBytesAsync"] = new("path", "File.WriteAllBytesAsync", 0),
        ["OpenRead"] = new("path", "File.OpenRead", 0),
        ["OpenWrite"] = new("path", "File.OpenWrite", 0),
        ["Delete"] = new("path", "File.Delete", 0),
        ["Exists"] = new("path", "File.Exists", 0),
        ["PhysicalFile"] = new("path", "PhysicalFile", 0),
        ["GetFiles"] = new("path", "Directory.GetFiles", 0),
        ["EnumerateFiles"] = new("path", "Directory.EnumerateFiles", 0),
        ["CreateDirectory"] = new("path", "Directory.CreateDirectory", 0),
        // Outbound requests
        ["GetAsync"] = new("ssrf", "HttpClient.GetAsync", 0),
        ["GetStringAsync"] = new("ssrf", "HttpClient.GetStringAsync", 0),
        ["GetStreamAsync"] = new("ssrf", "HttpClient.GetStreamAsync", 0),
        ["GetByteArrayAsync"] = new("ssrf", "HttpClient.GetByteArrayAsync", 0),
        ["PostAsync"] = new("ssrf", "HttpClient.PostAsync", 0),
        ["PutAsync"] = new("ssrf", "HttpClient.PutAsync", 0),
        ["DeleteAsync"] = new("ssrf", "HttpClient.DeleteAsync", 0),
        ["SendAsync"] = new("ssrf", "HttpClient.SendAsync", 0),
        ["DownloadString"] = new("ssrf", "WebClient.DownloadString", 0),
        // Redirects
        ["Redirect"] = new("redirect", "Redirect", 0),
        ["RedirectPermanent"] = new("redirect", "RedirectPermanent", 0),
        ["RedirectPreserveMethod"] = new("redirect", "RedirectPreserveMethod", 0),
        ["LocalRedirect"] = new("redirect", "LocalRedirect", 0),
        ["LocalRedirectPermanent"] = new("redirect", "LocalRedirectPermanent", 0),
        // Deserialisation and XML
        ["Deserialize"] = new("deserialization", "Deserialize", 0),
        ["DeserializeObject"] = new("deserialization", "JsonConvert.DeserializeObject", 0),
        ["UnsafeDeserialize"] = new("deserialization", "UnsafeDeserialize", 0),
        ["SelectNodes"] = new("xpath", "SelectNodes", 0),
        ["SelectSingleNode"] = new("xpath", "SelectSingleNode", 0),
        ["XPathSelectElements"] = new("xpath", "XPathSelectElements", 0),
        // HTML output
        ["Raw"] = new("xss", "Html.Raw", 0),
        ["Content"] = new("xss", "Content", 0),
        ["WriteAsync"] = new("xss", "Response.WriteAsync", 0),
        // Scripting and templates
        ["EvaluateAsync"] = new("eval", "CSharpScript.EvaluateAsync", 0),
        ["RunAsync"] = new("eval", "CSharpScript.RunAsync", 0),
        ["RunCompile"] = new("ssti", "Razor.RunCompile", 0),
        ["Compile"] = new("ssti", "Template.Compile", 0),
        // Document databases
        ["Find"] = new("nosql", "Collection.Find", 0),
        ["FindAsync"] = new("nosql", "Collection.FindAsync", 0),
        ["FindOneAndUpdate"] = new("nosql", "Collection.FindOneAndUpdate", 0),
        ["DeleteMany"] = new("nosql", "Collection.DeleteMany", 0),
        ["UpdateMany"] = new("nosql", "Collection.UpdateMany", 0),
        ["CountDocuments"] = new("nosql", "Collection.CountDocuments", 0),
        // Session trust — value is the second argument
        ["SetString"] = new("trust", "Session.SetString", 1),
        ["SetInt32"] = new("trust", "Session.SetInt32", 1),
        ["SetObject"] = new("trust", "Session.SetObject", 1),
    };

    /// <summary>Options whose value decides safety. Value → safe when it ends with one of the listed members.</summary>
    private static readonly Dictionary<string, (string Category, string Api, string[] SafeValues)> Settings = new(StringComparer.Ordinal)
    {
        ["TypeNameHandling"] = ("deserialization", "JsonSerializerSettings.TypeNameHandling", new[] { "None" }),
        ["DtdProcessing"] = ("xxe", "XmlReaderSettings.DtdProcessing", new[] { "Prohibit", "Ignore" }),
        ["XmlResolver"] = ("xxe", "XmlReaderSettings.XmlResolver", new[] { "null" }),
        ["ProhibitDtd"] = ("xxe", "XmlReaderSettings.ProhibitDtd", new[] { "true" }),
    };

    private static readonly Dictionary<string, SinkSpec> Constructions = new(StringComparer.Ordinal)
    {
        ["SqlCommand"] = new("sql", "SqlCommand", 0),
        ["SqliteCommand"] = new("sql", "SqliteCommand", 0),
        ["NpgsqlCommand"] = new("sql", "NpgsqlCommand", 0),
        ["MySqlCommand"] = new("sql", "MySqlCommand", 0),
        ["OracleCommand"] = new("sql", "OracleCommand", 0),
        ["OleDbCommand"] = new("sql", "OleDbCommand", 0),
        ["OdbcCommand"] = new("sql", "OdbcCommand", 0),
        ["SqlDataAdapter"] = new("sql", "SqlDataAdapter", 0),
        ["ProcessStartInfo"] = new("command", "ProcessStartInfo", SinkSpec.All),
        ["HtmlString"] = new("xss", "HtmlString", 0),
        ["DirectoryEntry"] = new("ldap", "DirectoryEntry", 0),
        ["DirectorySearcher"] = new("ldap", "DirectorySearcher", 0),
        ["FileStream"] = new("path", "FileStream", 0),
        ["StreamReader"] = new("path", "StreamReader", 0),
        ["StreamWriter"] = new("path", "StreamWriter", 0),
        ["BinaryFormatter"] = new("deserialization", "BinaryFormatter", -1),
        ["LosFormatter"] = new("deserialization", "LosFormatter", -1),
        ["NetDataContractSerializer"] = new("deserialization", "NetDataContractSerializer", -1),
        ["SoapFormatter"] = new("deserialization", "SoapFormatter", -1),
        ["ObjectStateFormatter"] = new("deserialization", "ObjectStateFormatter", -1),
        ["XmlSerializer"] = new("deserialization", "XmlSerializer", 0),
        ["DataContractSerializer"] = new("deserialization", "DataContractSerializer", 0),
        ["Uri"] = new("ssrf", "Uri", 0),
        ["WebClient"] = new("ssrf", "WebClient", -1),
        ["MD5CryptoServiceProvider"] = new("crypto", "MD5", -1),
        ["SHA1CryptoServiceProvider"] = new("crypto", "SHA1", -1),
        ["DESCryptoServiceProvider"] = new("crypto", "DES", -1),
        ["TripleDESCryptoServiceProvider"] = new("crypto", "TripleDES", -1),
        ["RC2CryptoServiceProvider"] = new("crypto", "RC2", -1),
        ["RijndaelManaged"] = new("crypto", "Rijndael", -1),
    };

    /// <summary>Property assignments that are sinks: `cmd.CommandText = ...`, `searcher.Filter = ...`.</summary>
    private static readonly Dictionary<string, SinkSpec> Assignments = new(StringComparer.Ordinal)
    {
        ["CommandText"] = new("sql", "CommandText", 0),
        ["Filter"] = new("ldap", "DirectorySearcher.Filter", 0),
        ["FileName"] = new("command", "ProcessStartInfo.FileName", 0),
        ["Arguments"] = new("command", "ProcessStartInfo.Arguments", 0),
        ["InnerHtml"] = new("xss", "InnerHtml", 0),
    };

    private static readonly HashSet<string> SqlReceiverTypes = new(StringComparer.Ordinal)
    {
        "SqlConnection", "IDbConnection", "DbConnection", "SqliteConnection", "NpgsqlConnection", "MySqlConnection", "OracleConnection", "OleDbConnection", "OdbcConnection",
        "SqlCommand", "IDbCommand", "DbCommand", "SqliteCommand", "NpgsqlCommand", "MySqlCommand", "OracleCommand", "SqlDataAdapter",
    };

    private static readonly HashSet<string> RequestMembers = new(StringComparer.Ordinal) { "Query", "Form", "Headers", "Cookies", "RouteValues", "Body", "QueryString", "Path", "Host" };

    private static readonly HashSet<string> Transforms = new(StringComparer.Ordinal)
    {
        "Parse", "TryParse", "ToInt32", "ToInt64", "ToDecimal", "ToDouble", "ToBoolean", "GetFileName", "GetFileNameWithoutExtension", "GetFullPath", "HtmlEncode", "UrlEncode", "JavaScriptStringEncode", "Encode", "Replace", "Trim", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "Substring", "IsMatch", "ToString", "Escape",
    };

    /// <summary>Method names whose result is a typed value, not text the caller controls.</summary>
    private static readonly HashSet<string> TypedTransforms = new(StringComparer.Ordinal) { "Parse", "ToInt32", "ToInt64", "ToDecimal", "ToDouble", "ToBoolean", "ToInt16", "ToByte" };

    /// <summary>Transforms that neutralise a value for one category. Escaping quotes is deliberately not a SQL sanitiser.</summary>
    private static readonly Dictionary<string, HashSet<string>> Sanitizers = new(StringComparer.Ordinal)
    {
        ["path"] = new(StringComparer.Ordinal) { "GetFileName", "GetFileNameWithoutExtension" },
        ["xss"] = new(StringComparer.Ordinal) { "HtmlEncode", "Encode", "JavaScriptStringEncode", "UrlEncode", "HtmlAttributeEncode" },
        ["ldap"] = new(StringComparer.Ordinal) { "EscapeFilter", "EscapeLdap", "EscapeDn" },
        ["ssrf"] = new(StringComparer.Ordinal) { "IsAllowedHost", "IsAllowedUrl" },
        // Typed filter builders carry values as operands, not as query text.
        ["nosql"] = new(StringComparer.Ordinal) { "Eq", "Ne", "Gt", "Gte", "Lt", "Lte", "In", "Nin", "And", "Or", "Not", "Regex", "Where", "Exists", "ElemMatch", "AnyEq", "AnyIn" },
    };

    /// <summary>APIs that refuse the dangerous input themselves; the sink is recorded, the verdict is safe.</summary>
    private static readonly Dictionary<string, string> SafeByDesign = new(StringComparer.Ordinal)
    {
        ["LocalRedirect"] = "LocalRedirect rejects absolute and protocol-relative URLs",
        ["LocalRedirectPermanent"] = "LocalRedirectPermanent rejects absolute and protocol-relative URLs",
    };

    /// <summary>Receivers whose Parse/To* produce a typed value; `BsonDocument.Parse` is not one of them.</summary>
    private static readonly HashSet<string> TypedReceivers = new(StringComparer.Ordinal)
    {
        "int", "long", "short", "byte", "sbyte", "uint", "ulong", "ushort", "decimal", "double", "float", "bool", "Guid", "DateTime", "DateTimeOffset", "DateOnly", "TimeOnly", "TimeSpan",
        "Int32", "Int64", "Int16", "Byte", "Decimal", "Double", "Single", "Boolean", "Convert", "Enum",
    };

    /// <summary>Calls that, when applied to a flowing value in the same method, decide whether it is used at all.</summary>
    private static readonly Dictionary<string, HashSet<string>> Guards = new(StringComparer.Ordinal)
    {
        ["redirect"] = new(StringComparer.Ordinal) { "IsLocalUrl" },
        ["path"] = new(StringComparer.Ordinal) { "GetFullPath" },
        ["ssrf"] = new(StringComparer.Ordinal) { "TryCreate", "IsWellFormedUriString" },
    };

    public static SinkSpec? ForInvocation(InvocationExpressionSyntax invocation, SemanticModel model, out string? resolvedType, out string resolution)
    {
        resolvedType = null;
        resolution = "syntactic";
        var name = invocation.Expression switch
        {
            MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
            IdentifierNameSyntax i => i.Identifier.Text,
            MemberBindingExpressionSyntax b => b.Name.Identifier.Text,
            GenericNameSyntax g => g.Identifier.Text,
            _ => null,
        };
        if (name is null || !Invocations.TryGetValue(name, out var spec)) return null;

        var symbol = SafeSymbol(model, invocation) as IMethodSymbol;
        var receiverType = symbol?.ReceiverType ?? symbol?.ContainingType;
        if (symbol is not null)
        {
            resolution = "semantic";
            resolvedType = (receiverType ?? symbol.ContainingType)?.ToDisplayString();
            if (symbol.IsExtensionMethod && symbol.ReducedFrom is not null && invocation.Expression is MemberAccessExpressionSyntax ma)
                resolvedType = SafeType(model, ma.Expression)?.ToDisplayString() ?? resolvedType;
        }

        var receiverText = invocation.Expression is MemberAccessExpressionSyntax mae ? mae.Expression.ToString() : string.Empty;
        var receiverTypeName = symbol is null && invocation.Expression is MemberAccessExpressionSyntax mae2 ? SafeType(model, mae2.Expression)?.Name : receiverType?.Name;

        // Names that are common: keep them only when the receiver says what they are.
        switch (spec.Category)
        {
            case "sql" when spec.ReceiverIsSql:
                // `cmd.ExecuteReader()` carries no SQL of its own; the text was set at construction or on CommandText.
                if (invocation.ArgumentList.Arguments.Count == 0) return null;
                if (receiverTypeName is not null && SqlReceiverTypes.Contains(receiverTypeName)) return spec;
                if (receiverTypeName is null && LooksLikeConnection(receiverText)) return spec;
                return null;
            case "command":
                return receiverText.EndsWith("Process", StringComparison.Ordinal) || receiverTypeName == "Process" ? spec : null;
            case "path":
                return receiverText.EndsWith("File", StringComparison.Ordinal) || receiverText.EndsWith("Directory", StringComparison.Ordinal) || receiverTypeName is "File" or "Directory" || spec.Api == "PhysicalFile" ? spec : null;
            case "ssrf":
                return receiverTypeName is "HttpClient" or "WebClient" || receiverText.Contains("client", StringComparison.OrdinalIgnoreCase) || receiverText.Contains("http", StringComparison.OrdinalIgnoreCase) ? spec : null;
            case "xss":
                if (spec.Api == "Content")
                {
                    // Content(text, "text/html") only.
                    var args = invocation.ArgumentList.Arguments;
                    return args.Count >= 2 && args[1].Expression.ToString().Contains("html", StringComparison.OrdinalIgnoreCase) ? spec : null;
                }
                if (spec.Api == "Response.WriteAsync") return receiverText.EndsWith("Response", StringComparison.Ordinal) || receiverText.EndsWith("Body", StringComparison.Ordinal) ? spec : null;
                return receiverText.EndsWith("Html", StringComparison.Ordinal) ? spec : null;
            case "deserialization":
                if (spec.Api == "Deserialize")
                    return receiverTypeName is "BinaryFormatter" or "LosFormatter" or "NetDataContractSerializer" or "SoapFormatter" or "ObjectStateFormatter" || receiverText.Contains("Formatter", StringComparison.Ordinal) || receiverText.Contains("XmlSerializer", StringComparison.Ordinal) ? spec : null;
                return spec;
            case "eval":
                return receiverText.Contains("Script", StringComparison.Ordinal) ? spec : null;
            case "ssti":
                return receiverText.EndsWith("Razor", StringComparison.Ordinal) || receiverText.Contains("Handlebars", StringComparison.Ordinal) || receiverText.Contains("Template", StringComparison.Ordinal) || receiverText.Contains("Scriban", StringComparison.Ordinal) ? spec : null;
            case "nosql":
            {
                // Mongo collections: the receiver is a collection field or the argument is a parsed document / filter text.
                var first = invocation.ArgumentList.Arguments.FirstOrDefault()?.Expression;
                var parsedDocument = first is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Name.Identifier.Text: "Parse" } pm } && pm.Expression.ToString().Contains("Bson", StringComparison.Ordinal);
                var filterBuilder = first?.ToString().Contains("Builders<", StringComparison.Ordinal) == true || first?.ToString().Contains("Filter.", StringComparison.Ordinal) == true;
                var collectionReceiver = receiverTypeName?.StartsWith("IMongoCollection", StringComparison.Ordinal) == true || receiverText.Contains("collection", StringComparison.OrdinalIgnoreCase);
                return parsedDocument || filterBuilder || collectionReceiver && first is LiteralExpressionSyntax or InterpolatedStringExpressionSyntax or BinaryExpressionSyntax ? spec : null;
            }
            case "trust":
                return receiverTypeName is "ISession" or "DistributedSession"
                    || receiverText.EndsWith("Session", StringComparison.OrdinalIgnoreCase)
                    || receiverText.Contains(".Session", StringComparison.Ordinal) ? spec : null;
            default:
                return spec;
        }
    }

    /// <summary>`TypeNameHandling = TypeNameHandling.All`, `settings.DtdProcessing = DtdProcessing.Parse`: the value is the fact.</summary>
    public static (SinkSpec Spec, bool Safe)? ForSetting(AssignmentExpressionSyntax assignment)
    {
        var name = assignment.Left switch
        {
            IdentifierNameSyntax i => i.Identifier.Text,
            MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
            _ => null,
        };
        if (name is null || !Settings.TryGetValue(name, out var setting)) return null;
        var value = assignment.Right.ToString().Trim();
        var safe = setting.SafeValues.Any(v => value == v || value.EndsWith("." + v, StringComparison.Ordinal));
        return (new SinkSpec(setting.Category, setting.Api, 0), safe);
    }

    /// <summary>A literal `https://host/` prefix pins the destination; the caller then shapes the path only.</summary>
    private static bool HasFixedHostPrefix(ExpressionSyntax argument)
    {
        string? prefix = argument switch
        {
            InterpolatedStringExpressionSyntax i when i.Contents.FirstOrDefault() is InterpolatedStringTextSyntax t => t.TextToken.ValueText,
            BinaryExpressionSyntax b => Leftmost(b) is LiteralExpressionSyntax { Token.Value: string s } ? s : null,
            _ => null,
        };
        if (prefix is null) return false;
        var scheme = prefix.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) return false;
        var afterScheme = prefix[(scheme + 3)..];
        var slash = afterScheme.IndexOf('/');
        // The host is complete only if a path separator follows it inside the literal.
        return slash > 0;

        static ExpressionSyntax Leftmost(BinaryExpressionSyntax b) => b.Left is BinaryExpressionSyntax inner ? Leftmost(inner) : b.Left;
    }

    public static SinkSpec? ForCreation(ObjectCreationExpressionSyntax creation, SemanticModel model, out string? resolvedType, out string resolution)
    {
        resolvedType = null;
        resolution = "syntactic";
        var name = creation.Type switch
        {
            IdentifierNameSyntax i => i.Identifier.Text,
            QualifiedNameSyntax q => q.Right.Identifier.Text,
            GenericNameSyntax g => g.Identifier.Text,
            _ => creation.Type.ToString(),
        };
        if (!Constructions.TryGetValue(name, out var spec)) return null;
        var type = SafeType(model, creation);
        if (type is not null && type.TypeKind != TypeKind.Error)
        {
            resolution = "semantic";
            resolvedType = type.ToDisplayString();
        }
        return spec;
    }

    public static SinkSpec? ForAssignment(AssignmentExpressionSyntax assignment, SemanticModel model, out string? resolvedType, out string resolution)
    {
        resolvedType = null;
        resolution = "syntactic";
        // Session indexer: Session["k"] = requestValue
        if (assignment.Left is ElementAccessExpressionSyntax element)
        {
            var recvText = element.Expression.ToString();
            var recvType = SafeType(model, element.Expression);
            var isSession = recvType?.Name is "ISession" or "DistributedSession"
                || recvText.EndsWith("Session", StringComparison.OrdinalIgnoreCase)
                || recvText.Contains(".Session", StringComparison.Ordinal);
            if (!isSession) return null;
            if (recvType is not null && recvType.TypeKind != TypeKind.Error)
            {
                resolution = "semantic";
                resolvedType = recvType.ToDisplayString();
            }
            return new SinkSpec("trust", "Session[]", 0);
        }
        if (assignment.Left is not MemberAccessExpressionSyntax member) return null;
        if (!Assignments.TryGetValue(member.Name.Identifier.Text, out var spec)) return null;
        var receiver = SafeType(model, member.Expression);
        if (receiver is not null && receiver.TypeKind != TypeKind.Error)
        {
            resolution = "semantic";
            resolvedType = receiver.ToDisplayString();
            if (spec.Category == "sql" && !SqlReceiverTypes.Contains(receiver.Name) && !receiver.Name.EndsWith("Command", StringComparison.Ordinal)) return null;
            if (spec.Category == "command" && receiver.Name != "ProcessStartInfo") return null;
            if (spec.Category == "ldap" && receiver.Name != "DirectorySearcher") return null;
        }
        else if (spec.Category == "sql" && !LooksLikeCommand(member.Expression.ToString()))
        {
            return null;
        }
        return spec;
    }

    private static bool LooksLikeConnection(string receiver) => receiver.Contains("conn", StringComparison.OrdinalIgnoreCase) || receiver.Contains("db", StringComparison.OrdinalIgnoreCase) || receiver.Contains("sql", StringComparison.OrdinalIgnoreCase);
    private static bool LooksLikeCommand(string receiver) => receiver.Contains("cmd", StringComparison.OrdinalIgnoreCase) || receiver.Contains("command", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Classify how the argument is built and what reaches it, following locals within the method.
    /// </summary>
    public static ArgumentFacts Analyse(IReadOnlyList<ExpressionSyntax> arguments, SinkSpec spec, SyntaxNode methodBody, IReadOnlyList<ParameterFacts> parameters, SemanticModel model, bool formattableOverload)
    {
        var facts = new ArgumentFacts();
        if (spec.ArgumentIndex == SinkSpec.None)
        {
            facts.Kind = "none";
            facts.Injectable = false;
            facts.Reason = "the construction itself is the fact; no argument carries input";
            return facts;
        }
        if (arguments.Count == 0)
        {
            facts.Kind = "unknown";
            facts.Injectable = false;
            facts.Reason = "no argument at the expected position";
            return facts;
        }
        facts.Text = Collapse(string.Join(", ", arguments.Select(a => a.ToString())));
        var flow = new Flow(methodBody, parameters, model);
        var kind = arguments.Select(a => flow.Classify(a, 0)).Aggregate(Flow.Worst);
        var argument = arguments[0];
        facts.Kind = kind;
        facts.Parameters = flow.Parameters.Distinct().ToList();
        facts.RequestSources = flow.RequestSources.Distinct().ToList();
        facts.ViaLocals = flow.Locals.Distinct().ToList();
        facts.Transforms = flow.Transforms.Distinct().ToList();
        facts.Guards = GuardsIn(methodBody, spec.Category, facts.Parameters);

        // FormattableString overloads carry values as parameters even when the text is interpolated.
        if (spec.FormattableIsSafe && (formattableOverload || kind == "interpolated" && argument is InterpolatedStringExpressionSyntax))
        {
            facts.Parameterized = true;
            facts.Kind = "parameterized";
            facts.Injectable = false;
            facts.Reason = "FormattableString overload: values travel as parameters";
            return facts;
        }

        var untypedFlow = flow.UntypedParameters.Any() || flow.RequestSources.Any();
        if (SafeByDesign.TryGetValue(spec.Api, out var safeReason))
        {
            facts.Injectable = false;
            facts.Reason = safeReason;
            return facts;
        }
        if (untypedFlow && spec.Category == "ssrf" && HasFixedHostPrefix(argument))
        {
            facts.Injectable = false;
            facts.Reason = "the scheme and host are a literal prefix; the caller shapes the path only";
            return facts;
        }
        if (untypedFlow && Sanitizers.TryGetValue(spec.Category, out var sanitizers) && facts.Transforms.FirstOrDefault(sanitizers.Contains) is { } sanitizer)
        {
            facts.Injectable = false;
            facts.Reason = $"caller-controlled text passes through {sanitizer} before the {spec.Category} sink";
            return facts;
        }
        if (untypedFlow && facts.Guards.Count > 0)
        {
            facts.Injectable = false;
            facts.Reason = $"the value is checked by {string.Join(", ", facts.Guards)} in the same method; a reviewer should confirm the check covers this use";
            return facts;
        }
        switch (facts.Kind)
        {
            case "literal":
            case "constant":
                facts.Injectable = false;
                facts.Reason = "constant text";
                break;
            case "interpolated":
            case "concatenation":
            case "format":
            case "builder":
                facts.Injectable = untypedFlow;
                facts.Reason = untypedFlow
                    ? $"caller-controlled text is built into the {spec.Category} argument"
                    : flow.Parameters.Any() || flow.Locals.Any()
                        ? "only typed values (numbers, booleans, guids) are built in"
                        : "built from values this method does not receive from a caller";
                break;
            case "identifier":
            case "request":
                facts.Injectable = untypedFlow;
                facts.Reason = untypedFlow ? "a caller-controlled value is the argument" : "a typed value is the argument";
                break;
            case "call":
                facts.Injectable = untypedFlow;
                facts.Reason = facts.Injectable ? "the argument is computed from caller-controlled text" : "the argument is computed; nothing caller-controlled was traced into it";
                break;
            default:
                facts.Injectable = untypedFlow;
                facts.Reason = "argument shape not recognised";
                break;
        }
        return facts;
    }

    /// <summary>Guard calls in the body that mention one of the flowing parameters.</summary>
    private static List<string> GuardsIn(SyntaxNode body, string category, IReadOnlyList<string> parameters)
    {
        var guards = new List<string>();
        if (!Guards.TryGetValue(category, out var names) || parameters.Count == 0) return guards;
        foreach (var invocation in body.DescendantNodes().OfType<InvocationExpressionSyntax>())
        {
            var name = invocation.Expression switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                _ => null,
            };
            if (name is null || !names.Contains(name)) continue;
            var text = invocation.ArgumentList.ToString();
            if (parameters.Any(p => text.Contains(p, StringComparison.Ordinal)))
            {
                var receiver = invocation.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() + "." : string.Empty;
                guards.Add(receiver + name);
            }
        }
        return guards.Distinct().ToList();
    }

    private static string Collapse(string text)
    {
        var collapsed = string.Join(" ", text.Split(new[] { '\r', '\n', '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries));
        return collapsed.Length <= 400 ? collapsed : collapsed[..400] + "…";
    }

    private static ISymbol? SafeSymbol(SemanticModel model, SyntaxNode node)
    {
        try { return model.GetSymbolInfo(node).Symbol; } catch (ArgumentException) { return null; }
    }

    private static ITypeSymbol? SafeType(SemanticModel model, SyntaxNode node)
    {
        try
        {
            var info = model.GetTypeInfo(node);
            var type = info.Type ?? info.ConvertedType;
            // A type the compilation could not resolve (a package or sibling project that is not referenced)
            // is unknown, not "some type with an empty name": the name heuristics must still get their turn.
            return type is null || type.TypeKind == TypeKind.Error ? null : type;
        }
        catch (ArgumentException) { return null; }
    }

    /// <summary>Intra-procedural flow: which parameters, request reads and locals feed an expression.</summary>
    private sealed class Flow
    {
        private readonly SyntaxNode _body;
        private readonly Dictionary<string, ParameterFacts> _parameters;
        private readonly SemanticModel _model;
        private readonly HashSet<string> _visiting = new(StringComparer.Ordinal);

        public List<string> Parameters { get; } = new();
        public List<string> UntypedParameters { get; } = new();
        public List<string> RequestSources { get; } = new();
        public List<string> Locals { get; } = new();
        public List<string> Transforms { get; } = new();

        public Flow(SyntaxNode body, IReadOnlyList<ParameterFacts> parameters, SemanticModel model)
        {
            _body = body;
            _parameters = parameters.GroupBy(p => p.Name).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
            _model = model;
        }

        public string Classify(ExpressionSyntax expression, int depth)
        {
            if (depth > 12) return "unknown";
            switch (expression)
            {
                case ParenthesizedExpressionSyntax p:
                    return Classify(p.Expression, depth + 1);
                case LiteralExpressionSyntax:
                    return "literal";
                case InterpolatedStringExpressionSyntax interpolated:
                {
                    var holes = interpolated.Contents.OfType<InterpolationSyntax>().ToList();
                    if (holes.Count == 0) return "literal";
                    foreach (var hole in holes) Classify(hole.Expression, depth + 1);
                    return "interpolated";
                }
                case BinaryExpressionSyntax { RawKind: (int)SyntaxKind.AddExpression } add:
                {
                    var left = Classify(add.Left, depth + 1);
                    var right = Classify(add.Right, depth + 1);
                    return left == "literal" && right == "literal" ? "literal" : "concatenation";
                }
                case ConditionalExpressionSyntax cond:
                {
                    var a = Classify(cond.WhenTrue, depth + 1);
                    var b = Classify(cond.WhenFalse, depth + 1);
                    return a == "literal" && b == "literal" ? "literal" : Worst(a, b);
                }
                case CastExpressionSyntax cast:
                    return Classify(cast.Expression, depth + 1);
                case AwaitExpressionSyntax await:
                    return Classify(await.Expression, depth + 1);
                case IdentifierNameSyntax id:
                    return ClassifyIdentifier(id, depth);
                case MemberAccessExpressionSyntax member:
                    return ClassifyMemberAccess(member, depth);
                case ElementAccessExpressionSyntax element:
                {
                    // Request.Query["x"], form["x"], args[0]
                    var target = element.Expression.ToString();
                    if (IsRequestRead(element.Expression))
                    {
                        RequestSources.Add(RequestSourceName(element.Expression));
                        return "request";
                    }
                    if (element.Expression is IdentifierNameSyntax arr && _parameters.ContainsKey(arr.Identifier.Text))
                    {
                        Note(_parameters[arr.Identifier.Text], elementOfArray: true);
                        return "identifier";
                    }
                    Classify(element.Expression, depth + 1);
                    return target.Length > 0 ? "call" : "unknown";
                }
                case InvocationExpressionSyntax invocation:
                    return ClassifyInvocation(invocation, depth);
                case ObjectCreationExpressionSyntax creation:
                {
                    foreach (var arg in creation.ArgumentList?.Arguments ?? default) Classify(arg.Expression, depth + 1);
                    return "call";
                }
                case ImplicitObjectCreationExpressionSyntax implicitCreation:
                {
                    foreach (var arg in implicitCreation.ArgumentList.Arguments) Classify(arg.Expression, depth + 1);
                    return "call";
                }
                default:
                    return "unknown";
            }
        }

        public static string Worst(string a, string b)
        {
            var order = new[] { "literal", "constant", "parameterized", "unknown", "call", "identifier", "request", "format", "builder", "interpolated", "concatenation" };
            return Array.IndexOf(order, a) >= Array.IndexOf(order, b) ? a : b;
        }

        private string ClassifyIdentifier(IdentifierNameSyntax id, int depth)
        {
            var name = id.Identifier.Text;
            if (_parameters.TryGetValue(name, out var parameter))
            {
                Note(parameter, elementOfArray: false);
                return "identifier";
            }
            // A local: follow its declaration and every assignment within the body.
            if (!_visiting.Add(name)) return "identifier";
            try
            {
                var declarator = _body.DescendantNodes().OfType<VariableDeclaratorSyntax>().FirstOrDefault(v => v.Identifier.Text == name);
                var assignments = _body.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                    .Where(a => a.Left is IdentifierNameSyntax l && l.Identifier.Text == name && a.SpanStart < id.SpanStart)
                    .ToList();
                var builderAppends = _body.DescendantNodes().OfType<InvocationExpressionSyntax>()
                    .Where(i => i.Expression is MemberAccessExpressionSyntax m && m.Expression is IdentifierNameSyntax r && r.Identifier.Text == name && m.Name.Identifier.Text is "Append" or "AppendFormat" or "AppendLine" or "Insert" && i.SpanStart < id.SpanStart)
                    .ToList();
                // psi.Arguments = target; the object carries what was assigned to its members.
                var memberAssignments = _body.DescendantNodes().OfType<AssignmentExpressionSyntax>()
                    .Where(a => a.Left is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax owner } && owner.Identifier.Text == name && a.SpanStart < id.SpanStart)
                    .ToList();
                // document.Load(Request.Body): what was fed into the object before this use.
                var fills = _body.DescendantNodes().OfType<InvocationExpressionSyntax>()
                    .Where(i => i.Expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax owner } m && owner.Identifier.Text == name && i.ArgumentList.Arguments.Count > 0 && i.SpanStart < id.SpanStart
                        && m.Name.Identifier.Text is "Load" or "LoadXml" or "LoadAsync" or "Parse" or "Add" or "AddRange" or "Write" or "WriteAsync" or "CopyTo" or "CopyToAsync" or "Push" or "Enqueue")
                    .ToList();
                // foreach (var item in source): the variable is the source's content.
                var foreachSource = _body.DescendantNodes().OfType<ForEachStatementSyntax>().FirstOrDefault(f => f.Identifier.Text == name)?.Expression;
                if (declarator is null && assignments.Count == 0 && builderAppends.Count == 0 && memberAssignments.Count == 0 && fills.Count == 0 && foreachSource is null)
                {
                    // A field or property: not a local, not a parameter. Constant-looking names are constants.
                    var symbol = SafeSymbol(_model, id);
                    if (symbol is IFieldSymbol { IsConst: true } || symbol is IFieldSymbol { IsReadOnly: true, IsStatic: true }) return "constant";
                    return symbol is IFieldSymbol or IPropertySymbol ? "identifier" : "unknown";
                }
                Locals.Add(name);
                var kinds = new List<string>();
                if (declarator?.Initializer is { } init)
                {
                    kinds.Add(Classify(init.Value, depth + 1));
                    if (init.Value is ObjectCreationExpressionSyntax { Type: IdentifierNameSyntax { Identifier.Text: "StringBuilder" } } or ImplicitObjectCreationExpressionSyntax && builderAppends.Count > 0) kinds.Add("builder");
                    // new ProcessStartInfo { FileName = "x", Arguments = target }
                    var initializer = init.Value switch { ObjectCreationExpressionSyntax oc => oc.Initializer, ImplicitObjectCreationExpressionSyntax ic => ic.Initializer, _ => null };
                    foreach (var member in initializer?.Expressions.OfType<AssignmentExpressionSyntax>() ?? Enumerable.Empty<AssignmentExpressionSyntax>())
                        kinds.Add(Classify(member.Right, depth + 1));
                }
                foreach (var member in memberAssignments)
                    kinds.Add(Classify(member.Right, depth + 1));
                foreach (var fill in fills)
                    foreach (var arg in fill.ArgumentList.Arguments) kinds.Add(Classify(arg.Expression, depth + 1));
                if (foreachSource is not null) kinds.Add(Classify(foreachSource, depth + 1));
                foreach (var assignment in assignments)
                {
                    var k = Classify(assignment.Right, depth + 1);
                    kinds.Add(assignment.IsKind(SyntaxKind.AddAssignmentExpression) ? (k == "literal" ? "concatenation" : Worst("concatenation", k)) : k);
                }
                foreach (var append in builderAppends)
                {
                    foreach (var arg in append.ArgumentList.Arguments) Classify(arg.Expression, depth + 1);
                    kinds.Add("builder");
                }
                if (kinds.Count == 0) return "identifier";
                var worst = kinds.Aggregate(Worst);
                // `var sql = "..." + name;` then `Query(sql)`: the sink sees a concatenation, through a local.
                return worst == "literal" && kinds.Count > 1 ? "concatenation" : worst;
            }
            finally
            {
                _visiting.Remove(name);
            }
        }

        private string ClassifyMemberAccess(MemberAccessExpressionSyntax member, int depth)
        {
            if (IsRequestRead(member))
            {
                RequestSources.Add(RequestSourceName(member));
                return "request";
            }
            // param.Property, model.Name: the parameter's data.
            var root = member;
            while (root.Expression is MemberAccessExpressionSyntax inner) root = inner;
            if (root.Expression is IdentifierNameSyntax id)
            {
                if (_parameters.TryGetValue(id.Identifier.Text, out var parameter))
                {
                    // Reading a property of a bound object: string-typed unless the compiler says otherwise.
                    var type = SafeType(_model, member);
                    var typed = type is not null && Attributes.ValueKindOf(type.ToDisplayString(), type) is "number" or "boolean";
                    Parameters.Add(parameter.Name);
                    if (!typed && parameter.ValueKind is not ("number" or "boolean")) UntypedParameters.Add(parameter.Name);
                    return "identifier";
                }
                if (member.Name.Identifier.Text is "Length" or "Count") return "call";
                return ClassifyIdentifier(id, depth + 1) == "unknown" ? "unknown" : "identifier";
            }
            if (root.Expression is InvocationExpressionSyntax inv) return ClassifyInvocation(inv, depth + 1);
            var symbol = SafeSymbol(_model, member);
            if (symbol is IFieldSymbol { IsConst: true }) return "constant";
            return "unknown";
        }

        private string ClassifyInvocation(InvocationExpressionSyntax invocation, int depth)
        {
            var name = invocation.Expression switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                _ => string.Empty,
            };
            var receiverText = invocation.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : string.Empty;

            if (name is "Format" or "Concat" or "Join" && receiverText is "string" or "String")
            {
                foreach (var arg in invocation.ArgumentList.Arguments) Classify(arg.Expression, depth + 1);
                return "format";
            }
            if (name is "ToString" && invocation.Expression is MemberAccessExpressionSyntax ts)
            {
                var inner = Classify(ts.Expression, depth + 1);
                if (inner == "builder") return "builder";
                Transforms.Add("ToString");
                return inner == "literal" ? "literal" : inner;
            }
            var typedReceiver = invocation.Expression is MemberAccessExpressionSyntax tr && (tr.Expression is PredefinedTypeSyntax || tr.Expression is IdentifierNameSyntax { Identifier.Text: var rn } && TypedReceivers.Contains(rn));
            if (Transforms.Contains(name) || TypedTransforms.Contains(name))
            {
                Transforms.Add(name);
                if (invocation.Expression is MemberAccessExpressionSyntax tm && !typedReceiver && tm.Expression is not IdentifierNameSyntax { Identifier.Text: "Path" or "WebUtility" or "HttpUtility" or "HtmlEncoder" or "Regex" or "Uri" or "string" or "String" })
                    Classify(tm.Expression, depth + 1);
                foreach (var arg in invocation.ArgumentList.Arguments) Classify(arg.Expression, depth + 1);
                if (TypedTransforms.Contains(name) && typedReceiver)
                {
                    // int.Parse(text): what comes out is a number; the parameter is noted but not as untyped.
                    UntypedParameters.Clear();
                    RequestSources.Clear();
                }
                return "call";
            }
            // Any other call: its arguments may carry the flow (`Sanitize(name)`), its receiver may be a builder.
            foreach (var arg in invocation.ArgumentList.Arguments) Classify(arg.Expression, depth + 1);
            if (invocation.Expression is MemberAccessExpressionSyntax rm && rm.Expression is IdentifierNameSyntax) Classify(rm.Expression, depth + 1);
            if (name.Length > 0) Transforms.Add(name);
            return "call";
        }

        private void Note(ParameterFacts parameter, bool elementOfArray)
        {
            Parameters.Add(parameter.Name);
            var kind = parameter.ValueKind;
            if (elementOfArray && kind == "array") kind = "string";
            if (kind is not ("number" or "boolean")) UntypedParameters.Add(parameter.Name);
        }

        private bool IsRequestRead(ExpressionSyntax expression)
        {
            if (expression is MemberAccessExpressionSyntax m)
            {
                if (RequestMembers.Contains(m.Name.Identifier.Text))
                {
                    var receiver = m.Expression.ToString();
                    if (receiver.EndsWith("Request", StringComparison.Ordinal) || receiver.EndsWith("request", StringComparison.Ordinal) || receiver.EndsWith("HttpContext.Request", StringComparison.Ordinal) || receiver.EndsWith("context.Request", StringComparison.Ordinal))
                        return true;
                    if (_parameters.TryGetValue(receiver, out var p) && p.Type.TrimEnd('?') is "HttpRequest") return true;
                }
            }
            return false;
        }

        private static string RequestSourceName(ExpressionSyntax expression)
        {
            var text = expression.ToString();
            var idx = text.LastIndexOf("Request.", StringComparison.OrdinalIgnoreCase);
            return idx >= 0 ? "Request." + text[(idx + "Request.".Length)..] : text;
        }
    }
}
