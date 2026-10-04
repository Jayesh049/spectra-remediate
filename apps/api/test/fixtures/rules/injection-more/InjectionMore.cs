// Fixtures for the extra injection and file-handling rules in C# (coverage wave 1).
using System;
using System.IO;
using System.IO.Compression;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

public class SearchController : Controller
{
    private readonly ILogger<SearchController> _logger;

    public SearchController(ILogger<SearchController> logger) => _logger = logger;

    public IActionResult Find(string pattern, string text)
    {
        // ruleid: aise.generic.redos.tainted-regex
        var loose = new Regex(pattern);
        // ok: aise.generic.redos.tainted-regex
        var bounded = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(100));
        // ok: aise.generic.redos.tainted-regex
        var escaped = new Regex(Regex.Escape(pattern));
        // ruleid: aise.generic.redos.tainted-regex
        var hit = Regex.IsMatch(text, pattern);
        return Ok(new { loose, bounded, escaped, hit });
    }

    public IActionResult Login(string user)
    {
        // ruleid: aise.generic.logi.tainted-log
        _logger.LogInformation($"Login attempt for {user}");
        // ok: aise.generic.logi.tainted-log
        _logger.LogInformation("Login attempt for {User}", user);
        return Ok();
    }

    [HttpPost]
    public async Task<IActionResult> Edit(int id)
    {
        var entity = await Load(id);
        // ruleid: aise.generic.massassign.whole-request
        await TryUpdateModelAsync(entity);
        // ok: aise.generic.massassign.whole-request
        await TryUpdateModelAsync(entity, "", e => e.Name);
        return Ok(entity);
    }

    private Task<Customer> Load(int id) => Task.FromResult(new Customer());
}

public class Customer
{
    public string Name { get; set; } = "";
}

public class UploadController : Controller
{
    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file)
    {
        // ruleid: aise.generic.upload.client-file-name
        var target = Path.Combine("wwwroot", "uploads", file.FileName);
        // ok: aise.generic.upload.client-file-name
        var safe = Path.Combine("uploads", Guid.NewGuid() + Path.GetExtension(file.FileName));
        using var stream = System.IO.File.Create(safe);
        await file.CopyToAsync(stream);
        return Ok(target);
    }
}

public static class Archives
{
    public static void Unpack(string archive, string dest)
    {
        using var zip = ZipFile.OpenRead(archive);
        foreach (var entry in zip.Entries)
        {
            // ruleid: aise.generic.path.zip-slip
            var path = Path.Combine(dest, entry.FullName);
            entry.ExtractToFile(path, true);
        }
    }
}
