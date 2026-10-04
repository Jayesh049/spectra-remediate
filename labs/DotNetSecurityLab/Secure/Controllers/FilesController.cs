using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Secure.Controllers;

[Authorize]
[ApiController]
[Route("api/files")]
public class FilesController : ControllerBase
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase) { ".txt", ".png", ".jpg" };

    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file, [FromServices] IWebHostEnvironment environment)
    {
        var extension = Path.GetExtension(file.FileName);
        if (!Extensions.Contains(extension)) return BadRequest(new { error = "extension not allowed" });
        var folder = Path.Combine(environment.ContentRootPath, "uploads");
        Directory.CreateDirectory(folder);
        var stored = Guid.NewGuid().ToString("N") + extension;
        var path = Path.Combine(folder, stored);
        var full = Path.GetFullPath(path);
        if (!full.StartsWith(Path.GetFullPath(folder), StringComparison.OrdinalIgnoreCase)) return BadRequest();
        await using var stream = System.IO.File.Create(full);
        await file.CopyToAsync(stream);
        return Ok(new { name = stored });
    }

    [HttpGet("{name}")]
    public IActionResult Download(string name, [FromServices] IWebHostEnvironment environment)
    {
        var folder = Path.GetFullPath(Path.Combine(environment.ContentRootPath, "uploads"));
        var fileName = Path.GetFileName(name);
        var full = Path.GetFullPath(Path.Combine(folder, fileName));
        if (!full.StartsWith(folder, StringComparison.OrdinalIgnoreCase) || !System.IO.File.Exists(full)) return NotFound();
        return PhysicalFile(full, "application/octet-stream");
    }
}
