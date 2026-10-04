using Lab.Shared;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/accounts")]
public class AccountsController : ControllerBase
{
    /// <summary>A session cookie without HttpOnly, set after a hardcoded password check.</summary>
    [HttpPost("login")]
    public IActionResult Login(string user, string password)
    {
        if (password != "password") return Unauthorized();
        Response.Cookies.Append("session", user, new CookieOptions { HttpOnly = false, Secure = false });
        return Ok(new { user });
    }

    [HttpGet("{id:int}")]
    public IActionResult Get(int id, [FromServices] LabDb db)
    {
        var row = db.Users.FirstOrDefault(u => u.Id == id);
        return row is null ? NotFound() : Ok(row);
    }
}
