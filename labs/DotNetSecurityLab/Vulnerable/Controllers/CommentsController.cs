using Lab.Shared;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Vulnerable.Controllers;

[Route("api/comments")]
public class CommentsController : Controller
{
    /// <summary>Caller text is written into an HTML response without encoding.</summary>
    [HttpGet("preview")]
    public IActionResult Preview(string q)
    {
        return Content("<p>" + q + "</p>", "text/html");
    }

    [HttpGet]
    public IActionResult Index(string q = "")
    {
        ViewBag.Q = q;
        return View();
    }

    [IgnoreAntiforgeryToken]
    [HttpPost]
    public IActionResult Create(string body)
    {
        return RedirectToAction(nameof(Index), new { q = body });
    }
}
