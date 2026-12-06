using System.Text.RegularExpressions;
using Xunit;

namespace Spectra.Semantics.Tests;

/// <summary>The extractor against the API's C# rule fixtures, whose `// ruleid:` and `// ok:` lines are the expected verdicts.</summary>
public class FixtureTests
{
    private static readonly Lazy<(SemanticsDocument Document, string Json)> Result = new(() => Harness.Extract(Harness.CSharpFixtures()));

    [Fact]
    public void Framework_types_resolve_from_the_shared_frameworks()
    {
        var (doc, _) = Result.Value;
        Assert.Equal("full", doc.Diagnostics.SemanticResolution);
        Assert.Equal(7, doc.Files);
        Assert.Contains(doc.Diagnostics.Notes, n => n.StartsWith("Microsoft.AspNetCore.App:", StringComparison.Ordinal) && !n.Contains("not found", StringComparison.Ordinal));
    }

    [Fact]
    public void Every_annotated_line_gets_the_annotated_verdict()
    {
        var (doc, _) = Result.Value;
        var disagreements = new List<string>();
        var missing = new List<string>();
        var checked_ = 0;
        foreach (var file in Directory.EnumerateFiles(Harness.CSharpFixtures(), "*.cs"))
        {
            var lines = File.ReadAllLines(file);
            var name = Path.GetFileName(file);
            for (var i = 0; i < lines.Length - 1; i++)
            {
                var m = Regex.Match(lines[i], @"//\s*(ruleid|ok):\s*([\w.-]+)");
                if (!m.Success) continue;
                checked_++;
                var target = i + 2; // the annotated line is the next one, 1-based
                var sinks = doc.Sinks.Where(s => s.Location.File == name && s.Location.Line == target).ToList();
                if (sinks.Count == 0)
                {
                    missing.Add($"{name}:{target} {m.Groups[1].Value} {m.Groups[2].Value}");
                    continue;
                }
                var expectUnsafe = m.Groups[1].Value == "ruleid";
                var unsafe_ = sinks.Any(s => s.Verdict == "unsafe");
                if (unsafe_ != expectUnsafe)
                    disagreements.Add($"{name}:{target} expected {(expectUnsafe ? "unsafe" : "safe")} got {string.Join(";", sinks.Select(s => $"{s.Api}/{s.Verdict}/{s.Argument.Kind}: {s.Argument.Reason}"))}");
            }
        }
        Assert.True(checked_ >= 40, $"only {checked_} annotations found");
        Assert.Empty(missing);
        Assert.Empty(disagreements);
    }

    [Fact]
    public void Controllers_routes_verbs_and_parameters_are_read_as_the_framework_would()
    {
        var (doc, _) = Result.Value;
        var users = Assert.Single(doc.Controllers, c => c.Name == "UsersController");
        Assert.True(users.IsApiController);
        Assert.Equal(new[] { "api/[controller]" }, users.RoutePrefixes);
        Assert.Equal("ControllerBase", users.BaseType);
        Assert.Equal("semantic", users.Resolution);

        var delete = Assert.Single(users.Actions, a => a.Name == "Delete");
        Assert.Equal(new[] { "DELETE" }, delete.HttpMethods);
        Assert.Equal(new[] { "/api/Users/{id}" }, delete.RouteTemplates);
        var id = Assert.Single(delete.Parameters);
        Assert.Equal("path", id.Location);
        Assert.Equal("string", id.ValueKind);
        Assert.Null(id.BindingAttribute);

        var byEmail = Assert.Single(users.Actions, a => a.Name == "ByEmail");
        Assert.Equal("/api/Users/by-email", byEmail.RouteTemplates.Single());
        Assert.Equal("FromQuery", byEmail.Parameters.Single().BindingAttribute);
        Assert.Equal("query", byEmail.Parameters.Single().Location);

        var safe = Assert.Single(users.Actions, a => a.Name == "Safe");
        Assert.Equal("number", safe.Parameters.Single(p => p.Name == "age").ValueKind);
        Assert.Equal(3, safe.Sinks.Count);
        Assert.All(safe.Sinks.Select(sid => doc.Sinks.Single(s => s.Id == sid)), s => Assert.Equal("safe", s.Verdict));

        var dapper = Assert.Single(users.Actions, a => a.Name == "Dapper");
        Assert.Empty(dapper.Parameters);
        var dapperSink = doc.Sinks.Single(s => s.Id == dapper.Sinks.Single());
        Assert.Equal("Query", dapperSink.Api);
        Assert.Equal(new[] { "Request.Query" }, dapperSink.Argument.RequestSources);
        Assert.Equal(new[] { "sql", "city" }, dapperSink.Argument.ViaLocals);
        Assert.Equal("concatenation", dapperSink.Argument.Kind);

        var account = Assert.Single(doc.Controllers, c => c.Name == "AccountController");
        Assert.Empty(account.RoutePrefixes);
        Assert.Contains(account.Actions, a => a.RouteTemplates.Contains("/Account/Back"));
    }

    [Fact]
    public void Minimal_api_handlers_are_endpoints_with_bound_and_injected_parameters_told_apart()
    {
        var (doc, _) = Result.Value;
        var lookup = Assert.Single(doc.MinimalEndpoints, e => e.RouteTemplate == "/lookup");
        Assert.Equal(new[] { "GET" }, lookup.HttpMethods);
        Assert.Equal("lambda", lookup.HandlerKind);
        Assert.Equal("query", lookup.Parameters.Single(p => p.Name == "name").Location);
        Assert.Equal("none", lookup.Parameters.Single(p => p.Name == "conn").Location);
        var sink = doc.Sinks.Single(s => s.Id == lookup.Sinks.Single());
        Assert.Equal("SqlCommand", sink.Api);
        Assert.Equal("unsafe", sink.Verdict);
        Assert.Equal(new[] { "name" }, sink.Argument.Parameters);

        var page = Assert.Single(doc.MinimalEndpoints, e => e.RouteTemplate == "/page");
        Assert.Equal("number", page.Parameters.Single(p => p.Name == "page").ValueKind);
        Assert.Equal("safe", doc.Sinks.Single(s => s.Id == page.Sinks.Single()).Verdict);

        var exec = Assert.Single(doc.MinimalEndpoints, e => e.RouteTemplate == "/exec");
        var execSink = doc.Sinks.Single(s => s.Id == exec.Sinks.Single());
        Assert.Equal("Process.Start", execSink.Api);
        Assert.Contains("Request.Query", execSink.Argument.RequestSources);
        Assert.Equal("unsafe", execSink.Verdict);
    }

    [Fact]
    public void Sql_sinks_say_how_the_statement_was_built()
    {
        var (doc, _) = Result.Value;
        var sql = doc.Sinks.Where(s => s.Category == "sql" && s.Location.File == "UsersController.cs").ToList();
        Assert.Equal(7, sql.Count);
        Assert.Equal("concatenation", sql.Single(s => s.Api == "SqlCommand" && s.EnclosingMethod == "Search").Argument.Kind);
        Assert.Equal("interpolated", sql.Single(s => s.Api == "FromSqlRaw").Argument.Kind);
        Assert.Equal("concatenation", sql.Single(s => s.Api == "CommandText").Argument.Kind);
        var interpolated = sql.Single(s => s.Api == "FromSqlInterpolated");
        Assert.True(interpolated.Argument.Parameterized);
        Assert.Equal("parameterized", interpolated.Argument.Kind);
        var typed = sql.Single(s => s.Api == "SqlCommand" && s.EnclosingMethod == "Safe");
        Assert.False(typed.Argument.Injectable);
        Assert.Equal(new[] { "age" }, typed.Argument.Parameters);
        Assert.Contains("typed values", typed.Argument.Reason);
    }

    [Fact]
    public void Output_is_camel_case_json_without_source_secrets()
    {
        var (_, json) = Result.Value;
        Assert.Contains("\"routeTemplates\"", json);
        Assert.Contains("\"boundName\"", json);
        Assert.Contains("\"enclosingMethodId\"", json);
        Assert.DoesNotContain("\"RouteTemplates\"", json);
        Assert.DoesNotContain("\"Verdict\"", json);
    }
}
