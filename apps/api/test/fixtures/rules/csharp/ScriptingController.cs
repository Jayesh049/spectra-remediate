// Fixtures for code, NoSQL and template injection in C# (coverage wave 1).
using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using MongoDB.Bson;
using MongoDB.Driver;
using RazorEngine;
using RazorEngine.Templating;

public class ScriptingController : Controller
{
    private readonly IMongoCollection<BsonDocument> _users;

    public ScriptingController(IMongoCollection<BsonDocument> users) => _users = users;

    public async Task<IActionResult> Calculate(string expression)
    {
        // ruleid: aise.csharp.codei.tainted-script
        var result = await CSharpScript.EvaluateAsync<int>(expression);
        // ok: aise.csharp.codei.tainted-script
        var fixedResult = await CSharpScript.EvaluateAsync<int>("1 + 2");
        return Ok(result + fixedResult);
    }

    public async Task<IActionResult> Search(string filter, string name)
    {
        // ruleid: aise.csharp.nosqli.tainted-filter
        var found = await _users.Find(BsonDocument.Parse(filter)).ToListAsync();
        // ok: aise.csharp.nosqli.tainted-filter
        var byName = await _users.Find(Builders<BsonDocument>.Filter.Eq("name", name)).ToListAsync();
        return Ok(new { found, byName });
    }

    public IActionResult Preview(string template, string name)
    {
        // ruleid: aise.csharp.ssti.tainted-template
        var html = Engine.Razor.RunCompile(template, "preview", null, new { Name = name });
        // ok: aise.csharp.ssti.tainted-template
        var safe = Engine.Razor.RunCompile("<p>Hello @Model.Name</p>", "greeting", null, new { Name = name });
        return Ok(new { html, safe });
    }
}
