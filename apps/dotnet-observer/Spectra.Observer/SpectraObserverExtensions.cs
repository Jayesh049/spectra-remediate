using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Spectra.Observer;

public static class SpectraObserverExtensions
{
    /// <summary>
    /// Registers the observer. Reads <c>Spectra:Observer</c> from configuration; nothing runs until
    /// <c>Enabled</c> is true there or in <paramref name="configure"/>.
    /// </summary>
    public static IServiceCollection AddSpectraObserver(this IServiceCollection services, IConfiguration? configuration = null, Action<SpectraObserverOptions>? configure = null)
    {
        var builder = services.AddOptions<SpectraObserverOptions>();
        if (configuration is not null) builder.Bind(configuration.GetSection(SpectraObserverOptions.SectionName));
        if (configure is not null) builder.Configure(configure);
        services.AddHttpClient(nameof(HttpObserverSink));
        services.TryAddSingleton<HttpObserverSink>(sp =>
        {
            var factory = sp.GetRequiredService<IHttpClientFactory>();
            return new HttpObserverSink(
                factory.CreateClient(nameof(HttpObserverSink)),
                sp.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<SpectraObserverOptions>>(),
                sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<HttpObserverSink>>());
        });
        services.TryAddSingleton<IObserverSink>(sp => sp.GetRequiredService<HttpObserverSink>());
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<HttpObserverSink>());
        return services;
    }

    /// <summary>
    /// Adds the middleware. Place it after <c>UseRouting</c> and <c>UseAuthentication</c>, so the matched endpoint and
    /// the principal are visible, and before <c>UseAuthorization</c>, so requests the application refuses are observed
    /// too: an anonymous request that is denied is exactly the fact the exposure map needs.
    /// </summary>
    public static IApplicationBuilder UseSpectraObserver(this IApplicationBuilder app)
        => app.UseMiddleware<SpectraObserverMiddleware>();
}
