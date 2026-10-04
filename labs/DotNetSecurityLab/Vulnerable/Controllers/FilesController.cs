using Microsoft.AspNetCore.Mvc;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/files")]
public class FilesController : ControllerBase
{
    /// <summary>The stored name is the one the client chose.</summary>
    [HttpPost]
    public async Task<IActionResult> Upload(IFormFile file, [FromServices] IWebHostEnvironment environment)
    {
        var folder = Path.Combine(environment.ContentRootPath, "uploads");
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, file.FileName);
        await using var stream = System.IO.File.Create(path);
        await file.CopyToAsync(stream);
        return Ok(new { path });
    }

    [HttpGet("{name}")]
    public IActionResult Download(string name, [FromServices] IWebHostEnvironment environment)
    {
        var path = Path.Combine(environment.ContentRootPath, "uploads", name);
        return PhysicalFile(path, "application/octet-stream");
    }
}
