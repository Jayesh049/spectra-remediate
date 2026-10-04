using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Spectra.Observer.Tests;

/// <summary>A small but real ASP.NET Core application, observed, on a loopback Kestrel port.</summary>
public sealed class ObservedApp : IAsyncDisposable
{
    private readonly WebApplication _app;
    public HttpClient Client { get; }
    public string BaseUrl { get; }

    private ObservedApp(WebApplication app)
    {
        _app = app;
        BaseUrl = app.Urls.First();
        Client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = new Uri(BaseUrl) };
    }

    public static async Task<ObservedApp> StartAsync(Action<SpectraObserverOptions> configure)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddControllers().AddApplicationPart(typeof(ObservedApp).Assembly);
        builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, HeaderPrincipalHandler>("Test", _ => { });
        builder.Services.AddAuthorization();
        builder.Services.AddSpectraObserver(configure: configure);

        var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseSpectraObserver(); // before authorization: denied requests are observed as well
        app.UseAuthorization();
        app.MapControllers();
        app.MapGet("/health", () => Results.Ok("healthy"));
        app.MapGet("/minimal/{name}", (string name, int? count) => Results.Ok(new { name, count }));
        await app.StartAsync();
        return new ObservedApp(app);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>Authenticates a request that carries <c>x-test-user</c>, so tests can exercise the authenticated path without a real identity provider.</summary>
public sealed class HeaderPrincipalHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public HeaderPrincipalHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : base(options, logger, encoder) { }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var user = Request.Headers["x-test-user"].ToString();
        if (string.IsNullOrEmpty(user)) return Task.FromResult(AuthenticateResult.NoResult());
        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, user),
            new Claim(ClaimTypes.Name, user),
            new Claim(ClaimTypes.Role, "admin"),
            new Claim("tenant", "acme"),
        }, "Test");
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), "Test")));
    }
}

public sealed record CreateUser(string Email, string Password, int Age);

[ApiController]
[Route("api/users")]
public sealed class UsersController : ControllerBase
{
    [HttpGet("{id:int}")]
    public IActionResult Get(int id, [FromQuery] string? fields) => Ok(new { id, fields });

    [HttpPost]
    public IActionResult Create([FromBody] CreateUser body) => Created($"/api/users/42?welcome={body.Email}", new { id = 42 });

    [HttpGet("me")]
    [Authorize]
    public IActionResult Me() => Ok(new { name = User.Identity?.Name });

    [HttpPost("{id:int}/avatar")]
    public IActionResult Avatar(int id, [FromForm] string caption, IFormFile file) => Ok(new { id, caption, size = file.Length });

    [HttpGet("search")]
    public IActionResult Search([FromHeader(Name = "x-search-mode")] string? mode, [FromQuery] string term) => Ok(new { mode, term });

    [HttpGet("boom")]
    public IActionResult Boom() => throw new InvalidOperationException("controller failure");
}
