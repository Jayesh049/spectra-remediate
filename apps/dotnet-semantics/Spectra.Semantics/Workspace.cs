using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Spectra.Semantics;

/// <summary>
/// Turns a folder of C# into one compilation. Framework assemblies come from the runtime that is
/// running us and its ASP.NET Core sibling, so controller and binding types resolve without a
/// restore; package types (EF Core, Dapper, SqlClient) are recognised by name instead.
/// </summary>
public static class Workspace
{
    private static readonly string[] SkippedDirectories = { "bin", "obj", "node_modules", ".git", ".vs", "TestResults", "packages", "artifacts" };

    public static IReadOnlyList<string> FindSourceFiles(string root)
    {
        var files = new List<string>();
        Walk(new DirectoryInfo(root), files, 0);
        files.Sort(StringComparer.OrdinalIgnoreCase);
        return files;

        static void Walk(DirectoryInfo dir, List<string> files, int depth)
        {
            if (depth > 40) return;
            IEnumerable<FileSystemInfo> entries;
            try { entries = dir.EnumerateFileSystemInfos(); }
            catch (UnauthorizedAccessException) { return; }
            catch (IOException) { return; }
            foreach (var entry in entries)
            {
                if (entry is DirectoryInfo sub)
                {
                    if (SkippedDirectories.Contains(sub.Name, StringComparer.OrdinalIgnoreCase)) continue;
                    if (sub.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    Walk(sub, files, depth + 1);
                }
                else if (entry is FileInfo file && file.Extension.Equals(".cs", StringComparison.OrdinalIgnoreCase))
                {
                    if (file.Name.EndsWith(".g.cs", StringComparison.OrdinalIgnoreCase) || file.Name.EndsWith(".designer.cs", StringComparison.OrdinalIgnoreCase)) continue;
                    if (file.Name.EndsWith("AssemblyInfo.cs", StringComparison.OrdinalIgnoreCase) || file.Name.EndsWith("GlobalUsings.cs", StringComparison.OrdinalIgnoreCase)) continue;
                    files.Add(file.FullName);
                }
            }
        }
    }

    /// <summary>Reference assemblies: the running runtime's directory plus the matching Microsoft.AspNetCore.App.</summary>
    public static (List<MetadataReference> References, List<string> Notes) FrameworkReferences()
    {
        var references = new List<MetadataReference>();
        var notes = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddDirectory(string dir, string label)
        {
            if (!Directory.Exists(dir))
            {
                notes.Add($"{label} not found at {dir}");
                return;
            }
            var count = 0;
            foreach (var dll in Directory.EnumerateFiles(dir, "*.dll"))
            {
                var name = Path.GetFileName(dll);
                if (name.StartsWith("Microsoft.VisualBasic", StringComparison.OrdinalIgnoreCase) || name.Contains("Native", StringComparison.OrdinalIgnoreCase)) continue;
                if (!seen.Add(name)) continue;
                try
                {
                    references.Add(MetadataReference.CreateFromFile(dll));
                    count++;
                }
                catch (Exception ex) when (ex is BadImageFormatException or IOException)
                {
                    // Not a managed assembly; skip.
                }
            }
            notes.Add($"{label}: {count} assemblies from {dir}");
        }

        var runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location) ?? string.Empty;
        AddDirectory(runtimeDir, "Microsoft.NETCore.App");

        // C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.x -> ..\..\Microsoft.AspNetCore.App\10.0.x
        var version = Path.GetFileName(runtimeDir);
        var shared = Path.GetDirectoryName(Path.GetDirectoryName(runtimeDir));
        if (shared is not null)
        {
            var aspnet = Path.Combine(shared, "Microsoft.AspNetCore.App", version);
            if (!Directory.Exists(aspnet))
            {
                // Same major, any patch.
                var aspnetRoot = Path.Combine(shared, "Microsoft.AspNetCore.App");
                if (Directory.Exists(aspnetRoot))
                {
                    var major = version.Split('.')[0];
                    aspnet = Directory.EnumerateDirectories(aspnetRoot)
                        .Where(d => Path.GetFileName(d).StartsWith(major + ".", StringComparison.Ordinal))
                        .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                        .FirstOrDefault() ?? aspnet;
                }
            }
            AddDirectory(aspnet, "Microsoft.AspNetCore.App");
        }
        return (references, notes);
    }

    public static (CSharpCompilation Compilation, List<SyntaxTree> Trees, List<string> Notes) Compile(string root, IReadOnlyList<string> files)
    {
        var trees = new List<SyntaxTree>(files.Count);
        var options = new CSharpParseOptions(LanguageVersion.Latest, DocumentationMode.None);
        foreach (var file in files)
        {
            string text;
            try { text = File.ReadAllText(file); }
            catch (IOException) { continue; }
            trees.Add(CSharpSyntaxTree.ParseText(text, options, path: file));
        }
        var (references, notes) = FrameworkReferences();
        var compilation = CSharpCompilation.Create(
            "spectra-semantics-target",
            trees,
            references,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Disable, allowUnsafe: true));
        return (compilation, trees, notes);
    }

    public static string Relative(string root, string path)
    {
        var rel = Path.GetRelativePath(root, path);
        return rel.Replace('\\', '/');
    }
}
