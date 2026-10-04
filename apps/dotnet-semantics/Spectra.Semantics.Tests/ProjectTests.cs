using Xunit;

namespace Spectra.Semantics.Tests;

/// <summary>Small purpose-built projects: startup wiring, the cross-type call graph, authorization inheritance.</summary>
public class ProjectTests
{
    private const string ProgramCs = """
        using Microsoft.AspNetCore.Authentication.JwtBearer;
        using Microsoft.EntityFrameworkCore;
        using Microsoft.IdentityModel.Tokens;
        using System.Text;

        var builder = WebApplication.CreateBuilder(args);
        builder.Services.AddControllers();
        builder.Services.AddDbContext<AppDb>(o => o.UseSqlServer(builder.Configuration.GetConnectionString("Default")));
        builder.Services.AddScoped<IUserRepository, UserRepository>();
        builder.Services.AddSingleton(typeof(IClock), typeof(SystemClock));
        builder.Services.AddHttpClient<PaymentsClient>();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            {
                options.RequireHttpsMetadata = false;
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = false,
                    ValidateAudience = false,
                    ValidateLifetime = true,
                    IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("super-secret-signing-key-value-123"))
                };
            })
            .AddCookie(options =>
            {
                options.Cookie.HttpOnly = false;
                options.Cookie.SecurePolicy = CookieSecurePolicy.None;
                options.Cookie.SameSite = SameSiteMode.None;
            });
        builder.Services.AddAuthorization(options =>
        {
            options.AddPolicy("AdminOnly", p => p.RequireRole("Admin").RequireAuthenticatedUser());
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        });
        builder.Services.AddCors(options =>
        {
            options.AddPolicy("Open", p => p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
            options.AddPolicy("Partners", p => p.WithOrigins("https://partner.example").AllowCredentials());
        });

        var app = builder.Build();
        app.UseCors("Open");
        app.UseAuthorization();
        app.UseAuthentication();
        app.MapControllers();
        app.Run();
        """;

    private const string RepositoryCs = """
        using System.Data.SqlClient;
        namespace Demo.Data
        {
            public interface IUserRepository { object Find(string name); object FindById(int id); }
            public class UserRepository : IUserRepository
            {
                private readonly SqlConnection _connection;
                public UserRepository(SqlConnection connection) { _connection = connection; }
                public object Find(string name)
                {
                    var command = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", _connection);
                    return command.ExecuteScalar();
                }
                public object FindById(int id)
                {
                    var command = new SqlCommand("SELECT * FROM Users WHERE Id = " + id, _connection);
                    return command.ExecuteScalar();
                }
            }
        }
        """;

    private const string ControllerCs = """
        using Microsoft.AspNetCore.Authorization;
        using Microsoft.AspNetCore.Mvc;
        using Demo.Data;
        namespace Demo.Controllers
        {
            [ApiController]
            [Route("api/v{version}/[controller]")]
            [Authorize(Roles = "User,Admin")]
            public class ProfilesController : ControllerBase
            {
                private readonly IUserRepository _repository;
                public ProfilesController(IUserRepository repository) { _repository = repository; }

                [HttpGet("search")]
                public IActionResult Search([FromQuery(Name = "q")] string query) => Ok(_repository.Find(query));

                [HttpGet("{id:int}")]
                [AllowAnonymous]
                public IActionResult Get(int id) => Ok(_repository.FindById(id));

                [HttpPost]
                [Authorize(Policy = "AdminOnly")]
                public IActionResult Create([FromBody] ProfileDto dto, [FromHeader(Name = "X-Request-Id")] string requestId) => Created("/api/v1/profiles/1", dto);

                [NonAction]
                public void Helper() { }
            }
            public record ProfileDto(string Name, int Age);
        }
        """;

    [Fact]
    public void Startup_wiring_is_read_without_copying_secrets()
    {
        using var project = Harness.Project(("Program.cs", ProgramCs));
        var (doc, json) = Harness.Extract(project.Root);
        var startup = doc.Startup;

        Assert.Equal(new[] { "jwt", "cookie" }, startup.Authentication.Select(a => a.Kind).ToArray());
        Assert.Equal("JwtBearerDefaults.AuthenticationScheme", startup.DefaultAuthenticationScheme);
        var admin = Assert.Single(startup.AuthorizationPolicies);
        Assert.Equal("AdminOnly", admin.Name);
        Assert.Contains("RequireRole(Admin)", admin.Requirements);
        Assert.True(startup.FallbackPolicyRequiresAuthentication);

        var open = Assert.Single(startup.Cors, c => c.PolicyName == "Open");
        Assert.True(open.AllowAnyOrigin);
        Assert.False(open.AllowCredentials);
        var partners = Assert.Single(startup.Cors, c => c.PolicyName == "Partners");
        Assert.True(partners.AllowCredentials);
        Assert.Equal(new[] { "https://partner.example" }, partners.Origins);

        Assert.Equal(new[] { "UseCors", "UseAuthorization", "UseAuthentication", "MapControllers" }, startup.Middleware.OrderBy(m => m.Order).Select(m => m.Api).ToArray());
        Assert.Equal("Open", startup.Middleware.Single(m => m.Api == "UseCors").Argument);

        var repo = Assert.Single(startup.Services, s => s.Service == "IUserRepository");
        Assert.Equal("UserRepository", repo.Implementation);
        Assert.Equal("scoped", repo.Lifetime);
        Assert.Equal("SystemClock", Assert.Single(startup.Services, s => s.Service == "IClock").Implementation);
        var db = Assert.Single(startup.Services, s => s.Service == "AppDb");
        Assert.Equal("UseSqlServer", db.Provider);
        Assert.Contains(startup.Services, s => s.Service == "HttpClient" && s.Implementation == "PaymentsClient");

        var settings = startup.Settings.ToDictionary(s => $"{s.Api}:{s.Path}", s => s.Value);
        Assert.Equal("false", settings["AddJwtBearer:TokenValidationParameters.ValidateIssuer"]);
        Assert.Equal("false", settings["AddJwtBearer:TokenValidationParameters.ValidateAudience"]);
        Assert.Equal("true", settings["AddJwtBearer:TokenValidationParameters.ValidateLifetime"]);
        Assert.Equal("false", settings["AddJwtBearer:RequireHttpsMetadata"]);
        Assert.Equal("new SymmetricSecurityKey", settings["AddJwtBearer:TokenValidationParameters.IssuerSigningKey"]);
        Assert.Equal("false", settings["AddCookie:Cookie.HttpOnly"]);
        Assert.Equal("CookieSecurePolicy.None", settings["AddCookie:Cookie.SecurePolicy"]);
        Assert.Equal("SameSiteMode.None", settings["AddCookie:Cookie.SameSite"]);
        Assert.DoesNotContain("super-secret-signing-key-value-123", json);
    }

    [Fact]
    public void Calls_link_an_action_to_the_repository_where_the_sink_lives()
    {
        using var project = Harness.Project(("Data/UserRepository.cs", RepositoryCs), ("Controllers/ProfilesController.cs", ControllerCs));
        var (doc, _) = Harness.Extract(project.Root);

        var controller = Assert.Single(doc.Controllers);
        var search = Assert.Single(controller.Actions, a => a.Name == "Search");
        Assert.Empty(search.Sinks);
        var edge = Assert.Single(doc.Calls, c => c.From == search.Id);
        Assert.Equal("IUserRepository.Find", edge.To);
        Assert.Equal("semantic", edge.Resolution);

        var repository = Assert.Single(doc.Types, t => t.Name == "UserRepository");
        Assert.Contains("IUserRepository", repository.Interfaces);
        var find = Assert.Single(repository.Methods, m => m.Name == "Find");
        var sink = Assert.Single(doc.Sinks, s => s.EnclosingMethodId == find.Id);
        Assert.Equal("SqlCommand", sink.Api);
        Assert.Equal("unsafe", sink.Verdict);
        Assert.Equal(new[] { "name" }, sink.Argument.Parameters);

        var findById = Assert.Single(repository.Methods, m => m.Name == "FindById");
        Assert.Equal("safe", Assert.Single(doc.Sinks, s => s.EnclosingMethodId == findById.Id).Verdict);
    }

    [Fact]
    public void Authorization_combines_class_and_method_attributes_and_parameters_keep_their_bound_names()
    {
        using var project = Harness.Project(("Data/UserRepository.cs", RepositoryCs), ("Controllers/ProfilesController.cs", ControllerCs));
        var (doc, _) = Harness.Extract(project.Root);
        var controller = Assert.Single(doc.Controllers);
        Assert.Equal("required", controller.Authorization.Effective);
        Assert.Equal(new[] { "User", "Admin" }, controller.Authorization.Roles);
        Assert.DoesNotContain(controller.Actions, a => a.Name == "Helper");

        var search = controller.Actions.Single(a => a.Name == "Search");
        Assert.Equal("/api/v{version}/Profiles/search", search.RouteTemplates.Single());
        Assert.Equal("required", search.Authorization.Effective);
        var query = search.Parameters.Single();
        Assert.Equal("query", query.Name);
        Assert.Equal("q", query.BoundName);
        Assert.Equal("query", query.Location);

        var get = controller.Actions.Single(a => a.Name == "Get");
        Assert.Equal("anonymous", get.Authorization.Effective);
        Assert.Equal("/api/v{version}/Profiles/{id:int}", get.RouteTemplates.Single());
        Assert.Equal("path", get.Parameters.Single().Location);

        var create = controller.Actions.Single(a => a.Name == "Create");
        Assert.Equal(new[] { "POST" }, create.HttpMethods);
        Assert.Equal("required", create.Authorization.Effective);
        Assert.Contains("AdminOnly", create.Authorization.Policies);
        Assert.Equal("body", create.Parameters.Single(p => p.Name == "dto").Location);
        Assert.Equal("object", create.Parameters.Single(p => p.Name == "dto").ValueKind);
        var header = create.Parameters.Single(p => p.Name == "requestId");
        Assert.Equal("header", header.Location);
        Assert.Equal("X-Request-Id", header.BoundName);
    }

    [Fact]
    public void An_empty_folder_yields_an_empty_document_not_a_failure()
    {
        using var project = Harness.Project();
        var (doc, _) = Harness.Extract(project.Root);
        Assert.Equal(0, doc.Files);
        Assert.Empty(doc.Controllers);
        Assert.Empty(doc.Sinks);
    }
}
