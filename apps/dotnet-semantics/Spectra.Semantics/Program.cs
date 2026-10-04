using System.Diagnostics;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Spectra.Semantics;

// spectra-semantics <root> [--out <file>] [--compact]
// Reads every .cs under <root>, writes semantics.json (to stdout when --out is absent). Exit 0 on success,
// 2 on bad arguments, 1 on failure. Never modifies anything under <root>.

var arguments = args.ToList();
if (arguments.Count == 0 || arguments[0] is "-h" or "--help")
{
    Console.Error.WriteLine("usage: spectra-semantics <root> [--out <file>] [--compact]");
    return 2;
}

var root = Path.GetFullPath(arguments[0]);
if (!Directory.Exists(root))
{
    Console.Error.WriteLine($"not a directory: {root}");
    return 2;
}
string? outPath = null;
var compact = false;
for (var i = 1; i < arguments.Count; i++)
{
    switch (arguments[i])
    {
        case "--out" when i + 1 < arguments.Count:
            outPath = Path.GetFullPath(arguments[++i]);
            break;
        case "--compact":
            compact = true;
            break;
        default:
            Console.Error.WriteLine($"unknown argument: {arguments[i]}");
            return 2;
    }
}

var watch = Stopwatch.StartNew();
try
{
    var files = Workspace.FindSourceFiles(root);
    var (compilation, _, notes) = Workspace.Compile(root, files);
    var extractor = new Extractor(root, compilation);
    var document = extractor.Run();
    document.Diagnostics.Notes.AddRange(notes);
    document.Diagnostics.ReferenceAssemblies = compilation.References.Count();
    document.Diagnostics.CompilationErrors = compilation.GetDiagnostics().Count(d => d.Severity == DiagnosticSeverity.Error);
    document.Diagnostics.DurationMs = watch.ElapsedMilliseconds;

    var options = new JsonSerializerOptions(SemanticsJsonContext.Default.Options) { WriteIndented = !compact };
    var json = JsonSerializer.Serialize(document, typeof(SemanticsDocument), new SemanticsJsonContext(options));
    if (outPath is null)
    {
        Console.Out.Write(json);
    }
    else
    {
        Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
        File.WriteAllText(outPath, json);
        Console.Error.WriteLine($"semantics: {document.Controllers.Count} controllers, {document.Controllers.Sum(c => c.Actions.Count)} actions, {document.MinimalEndpoints.Count} minimal endpoints, {document.Sinks.Count} sinks, {document.Calls.Count} calls from {document.Files} files in {document.Diagnostics.DurationMs} ms ({document.Diagnostics.SemanticResolution} resolution) -> {outPath}");
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"spectra-semantics failed: {ex.GetType().Name}: {ex.Message}");
    return 1;
}
