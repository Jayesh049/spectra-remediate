using Microsoft.AspNetCore.Mvc;

namespace Lab.Secure.Controllers;

[ApiController]
[Route("api/preview")]
public class PreviewController : ControllerBase
{
    private static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase) { "example.test", "app.example.test" };

    /// <summary>Caller URLs are never fetched. An identifier maps to a host on the allow-list, or the call is refused.</summary>
    [HttpGet]
    public IActionResult Get(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !Allowed.Contains(uri.Host))
        {
            return BadRequest(new { error = "host is not on the allow-list" });
        }
        return Ok(new { host = uri.Host });
    }
}
