using System.Security.Claims;
using Lab.Shared;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Lab.Secure.Controllers;

[ApiController]
[Route("api/accounts")]
public class AccountsController : ControllerBase
{
    [AllowAnonymous]
    [HttpPost("login")]
    public async Task<IActionResult> Login(string user, string password)
    {
        if (password != "correct-horse") return Unauthorized();
        var known = Seed.Users.FirstOrDefault(u => u.Name == user);
        if (known is null) return Unauthorized();
        var identity = new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, known.Id.ToString()), new Claim(ClaimTypes.Name, known.Name), new Claim(ClaimTypes.Role, known.Role)],
            CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
        return Ok(new { user = known.Name, id = known.Id });
    }

    [Authorize]
    [HttpGet("{id:int}")]
    public IActionResult Get(int id, [FromServices] LabDb db)
    {
        var self = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "0");
        if (self != id && !User.IsInRole("admin")) return Forbid();
        var row = db.Users.FirstOrDefault(u => u.Id == id);
        return row is null ? NotFound() : Ok(new { row.Id, row.Name, row.Role });
    }
}
