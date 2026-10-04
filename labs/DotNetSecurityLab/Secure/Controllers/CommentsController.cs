using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Secure.Controllers;

[Route("api/comments")]
public class CommentsController : Controller
{
    /// <summary>Caller text is HTML-encoded before it is written into the response.</summary>
    [HttpGet("preview")]
    public IActionResult Preview(string q)
    {
        return Content("<p>" + HtmlEncoder.Default.Encode(q ?? "") + "</p>", "text/html");
    }

    [HttpGet]
    public IActionResult Index(string q = "")
    {
        ViewBag.Q = q;
        return View();
    }

    [ValidateAntiForgeryToken]
    [HttpPost]
    public IActionResult Create(string body)
    {
        return RedirectToAction(nameof(Index), new { q = body });
    }
}
