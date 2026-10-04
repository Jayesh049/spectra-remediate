// Fixtures for ASP.NET Core minimal APIs: handler parameters bound from the request, and redirects.
using System.Data.SqlClient;
using System.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/lookup", (string name, SqlConnection conn) =>
{
    // ruleid: aise.csharp.sqli.tainted-sql-string
    var cmd = new SqlCommand("SELECT * FROM Items WHERE Name = '" + name + "'", conn);
    return cmd.ExecuteScalar();
});

app.MapGet("/page", (int page, SqlConnection conn) =>
{
    // ok: aise.csharp.sqli.tainted-sql-string
    var cmd = new SqlCommand("SELECT * FROM Items ORDER BY Id OFFSET " + page + " ROWS", conn);
    return cmd.ExecuteScalar();
});

app.MapGet("/exec", (HttpRequest request) =>
{
    // ruleid: aise.csharp.cmdi.tainted-command
    Process.Start("sh", "-c " + request.Query["cmd"]);
});

app.MapGet("/go", (string returnUrl) =>
{
    // ruleid: aise.csharp.redirect.tainted-url
    return Results.Redirect(returnUrl);
});

app.Run();
