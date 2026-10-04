using Microsoft.AspNetCore.Mvc;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/preview")]
public class PreviewController : ControllerBase
{
    /// <summary>The server fetches whatever URL the caller sends.</summary>
    [HttpGet]
    public async Task<IActionResult> Get(string url, [FromServices] IHttpClientFactory factory)
    {
        var client = factory.CreateClient();
        var body = await client.GetStringAsync(url);
        return Content(body, "text/plain");
    }
}
