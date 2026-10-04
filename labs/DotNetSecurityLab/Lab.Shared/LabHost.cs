using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lab.Shared;

/// <summary>
/// Everything the twins share: one SQLite file per process under the temp directory, seeded on start,
/// and an ADO.NET connection factory for the endpoints that bypass EF Core.
/// </summary>
public static class LabHost
{
    public const string ConnectionStringKey = "Lab:ConnectionString";

    public static string DefaultConnectionString(string name)
        => $"Data Source={Path.Combine(Path.GetTempPath(), $"spectra-lab-{name}-{Environment.ProcessId}-{Guid.NewGuid():N}.db")};Cache=Shared";

    public static IServiceCollection AddLabDatabase(this IServiceCollection services, IConfiguration configuration, string name)
    {
        var connectionString = configuration[ConnectionStringKey] ?? DefaultConnectionString(name);
        services.AddSingleton(new LabConnectionString(connectionString));
        services.AddDbContext<LabDb>(o => o.UseSqlite(connectionString));
        return services;
    }

    public static void SeedLabDatabase(this WebApplication app)
    {
        using var scope = app.Services.CreateScope();
        Seed.Apply(scope.ServiceProvider.GetRequiredService<LabDb>());
    }

    public static SqliteConnection OpenConnection(this LabConnectionString connectionString)
    {
        var connection = new SqliteConnection(connectionString.Value);
        connection.Open();
        return connection;
    }
}

public sealed record LabConnectionString(string Value);
