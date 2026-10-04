// Fixtures for the web configuration rules in C# (coverage wave 1).
using System;
using System.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;

public static class Startup
{
    public static void Configure(WebApplicationBuilder builder, WebApplication app)
    {
        builder.Services.AddAuthentication().AddJwtBearer(options =>
        {
            options.TokenValidationParameters = new TokenValidationParameters
            {
                // ruleid: aise.generic.auth.jwt-validation-disabled
                ValidateIssuerSigningKey = false,
                // ok: aise.generic.auth.jwt-validation-disabled
                ValidateAudience = true,
            };
            // ruleid: aise.generic.auth.jwt-validation-disabled
            options.TokenValidationParameters.ValidateLifetime = false;
        });

        builder.Services.AddCors(options =>
        {
            options.AddPolicy("open", policy =>
                // ruleid: aise.generic.config.cors-any-origin-credentials
                policy.SetIsOriginAllowed(_ => true).AllowAnyHeader().AllowCredentials());
            options.AddPolicy("app", policy =>
                // ok: aise.generic.config.cors-any-origin-credentials
                policy.WithOrigins("https://app.example.org").AllowAnyHeader().AllowCredentials());
        });

        builder.Services.ConfigureApplicationCookie(options =>
        {
            // ruleid: aise.generic.config.insecure-cookie
            options.Cookie.HttpOnly = false;
            // ruleid: aise.generic.config.insecure-cookie
            options.Cookie.SecurePolicy = CookieSecurePolicy.None;
        });

        if (app.Environment.IsDevelopment())
        {
            // ok: aise.generic.config.error-details-exposed
            app.UseDeveloperExceptionPage();
        }

        // ruleid: aise.generic.config.error-details-exposed
        app.UseDeveloperExceptionPage();
    }
}

public class Gateway
{
    private readonly HttpClient client = new HttpClient
    {
        // ruleid: aise.generic.transport.cleartext-url
        BaseAddress = new Uri("http://payments.example.org/"),
    };

    public HttpClient Local() => new HttpClient
    {
        // ok: aise.generic.transport.cleartext-url
        BaseAddress = new Uri("http://localhost:5000/"),
    };
}

public class AccountController : Controller
{
    [HttpPost]
    // ruleid: aise.generic.config.csrf-disabled
    [IgnoreAntiforgeryToken]
    public IActionResult ChangeEmail(string email) => Ok();

    [HttpPost]
    // ok: aise.generic.config.csrf-disabled
    [ValidateAntiForgeryToken]
    public IActionResult ChangePassword(string password) => Ok();

    public IActionResult Login(string user)
    {
        var token = Guid.NewGuid().ToString();
        // ruleid: aise.generic.config.insecure-cookie
        Response.Cookies.Append("auth_token", token);
        // ok: aise.generic.config.insecure-cookie
        Response.Cookies.Append("auth_token", token, new CookieOptions { HttpOnly = true, Secure = true });
        return Ok();
    }

    public IActionResult Report()
    {
        try
        {
            return Ok(Build());
        }
        catch (Exception ex)
        {
            // ruleid: aise.generic.config.error-details-exposed
            return Problem(ex.ToString());
        }
    }

    public IActionResult Report2()
    {
        try
        {
            return Ok(Build());
        }
        catch (Exception ex)
        {
            // ok: aise.generic.config.error-details-exposed
            return Problem("The report could not be built.");
        }
    }

    private object Build() => new object();
}
