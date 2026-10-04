// DotNetSecurityLab / Vulnerable: every module here contains a weakness on purpose. Run it only locally.
using Lab.Shared;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Spectra.Observer;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services.AddHttpClient();
builder.Services.AddLabDatabase(builder.Configuration, "vulnerable");
builder.Services.AddSpectraObserver(builder.Configuration, o => o.ApplicationId ??= "lab-vulnerable");
builder.Services.AddCors(options => options.AddDefaultPolicy(policy => policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()));
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuerSigningKey = false,
        ValidateLifetime = false,
        RequireSignedTokens = false,
        ValidateIssuer = false,
        ValidateAudience = false,
    };
});

var app = builder.Build();
app.SeedLabDatabase();
app.UseDeveloperExceptionPage();
app.UseRouting();
app.UseCors();
app.UseSpectraObserver();
app.MapGet("/health", () => Results.Ok(new { status = "ok", lab = "vulnerable" }));
app.MapControllers();
app.Run();

namespace Lab.Vulnerable
{
    /// <summary>Marker type for WebApplicationFactory; the entry point is the top-level Program.</summary>
    public sealed class VulnerableApp { }
}
