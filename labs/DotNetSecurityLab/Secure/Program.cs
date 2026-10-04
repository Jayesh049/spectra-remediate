// DotNetSecurityLab / Secure: the same endpoints as Vulnerable, written the way they should be.
using System.Text;
using Lab.Shared;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Spectra.Observer;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services.AddHttpClient();
builder.Services.AddLabDatabase(builder.Configuration, "secure");
builder.Services.AddSpectraObserver(builder.Configuration, o => o.ApplicationId ??= "lab-secure");
builder.Services.AddCors(options => options.AddPolicy("front", policy =>
{
    policy.WithOrigins("https://app.example.test").AllowAnyHeader().AllowAnyMethod();
}));
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.Events.OnRedirectToLogin = context =>
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };
        options.Events.OnRedirectToAccessDenied = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
    })
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("lab-secure-signing-key-32bytes!!")),
            ValidateLifetime = true,
            RequireSignedTokens = true,
            ValidateIssuer = false,
            ValidateAudience = false,
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.SeedLabDatabase();
if (!app.Environment.IsEnvironment("Development"))
{
    app.UseHttpsRedirection();
    app.UseHsts();
}
app.UseRouting();
app.UseCors("front");
app.UseAuthentication();
app.UseAuthorization();
app.UseSpectraObserver();
app.MapGet("/health", () => Results.Ok(new { status = "ok", lab = "secure" }));
app.MapControllers();
app.Run();

namespace Lab.Secure
{
    /// <summary>Marker type for WebApplicationFactory; the entry point is the top-level Program.</summary>
    public sealed class SecureApp { }
}
