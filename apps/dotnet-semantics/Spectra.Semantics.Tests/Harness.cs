using System.Text.Json;

namespace Spectra.Semantics.Tests;

/// <summary>Runs the extractor in-process on a folder and hands back the document and its JSON.</summary>
public static class Harness
{
    public static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "apps", "api", "test", "fixtures")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repository root not found above " + AppContext.BaseDirectory);
    }

    public static string CSharpFixtures() => Path.Combine(RepoRoot(), "apps", "api", "test", "fixtures", "rules", "csharp");

    public static (SemanticsDocument Document, string Json) Extract(string root)
    {
        var files = Workspace.FindSourceFiles(root);
        var (compilation, _, notes) = Workspace.Compile(root, files);
        var document = new Extractor(root, compilation).Run();
        document.Diagnostics.Notes.AddRange(notes);
        var json = JsonSerializer.Serialize(document, typeof(SemanticsDocument), SemanticsJsonContext.Default);
        return (document, json);
    }

    /// <summary>A throw-away project folder with the given files, deleted with the returned handle.</summary>
    public static TempProject Project(params (string Name, string Content)[] files)
    {
        var dir = Path.Combine(Path.GetTempPath(), "spectra-semantics-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        foreach (var (name, content) in files)
        {
            var path = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
        }
        return new TempProject(dir);
    }

    public sealed class TempProject : IDisposable
    {
        public string Root { get; }
        public TempProject(string root) => Root = root;
        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (IOException) { }
        }
    }
}
