using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Soar.ServiceDefaults;

/// <summary>
/// Aspire service defaults: OpenTelemetry to the Aspire dashboard and a liveness health check.
/// </summary>
/// <remarks>
/// Only switched on when the Aspire AppHost runs the process (<see cref="IsAspireHosted"/>). In Azure the responder keeps
/// exactly what <c>infra/</c> configures: Application Insights through the Functions host and no extra endpoints.
/// <para>
/// Resilience is deliberately not added here. Every Graph, Defender and Sentinel client already has the kit's
/// <c>RetryPolicy</c> (Soar.Clients), which retries 5xx only for GET (DESIGN.md 11.6, C7). Aspire's default
/// <c>AddStandardResilienceHandler</c> on all clients would stack a second pipeline that retries POSTs such as
/// <c>isolate</c>, so the harness would behave differently from production.
/// </para>
/// </remarks>
public static class Extensions
{
    /// <summary>Set by the AppHost on every resource it starts. Never set by <c>infra/</c>.</summary>
    public const string AspireHostedKey = "SOAR_ASPIRE_HOSTED";

    /// <summary>Name of the liveness check, tagged <c>live</c>.</summary>
    public const string LivenessCheck = "self";

    /// <summary>True only when the Aspire AppHost started this process.</summary>
    public static bool IsAspireHosted(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return bool.TryParse(configuration[AspireHostedKey], out var hosted) && hosted;
    }

    /// <summary>
    /// Adds OpenTelemetry and a liveness health check when Aspire hosts the process. Does nothing otherwise.
    /// Service discovery isn't added: the responder calls no Aspire-hosted service, and its API clients use absolute
    /// Microsoft endpoints that must resolve exactly as in Azure.
    /// </summary>
    public static TBuilder AddServiceDefaults<TBuilder>(this TBuilder builder) where TBuilder : IHostApplicationBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (!IsAspireHosted(builder.Configuration))
        {
            return builder;
        }

        builder.ConfigureOpenTelemetry();
        builder.Services.AddHealthChecks().AddCheck(LivenessCheck, () => HealthCheckResult.Healthy(), ["live"]);
        return builder;
    }

    /// <summary>Traces, metrics and logs, exported over OTLP when the AppHost supplies an endpoint.</summary>
    public static TBuilder ConfigureOpenTelemetry<TBuilder>(this TBuilder builder) where TBuilder : IHostApplicationBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeFormattedMessage = true;
            logging.IncludeScopes = true;
        });

        builder.Services.AddOpenTelemetry()
            .WithMetrics(metrics => metrics.AddHttpClientInstrumentation().AddRuntimeInstrumentation())
            .WithTracing(tracing => tracing
                .AddSource(builder.Environment.ApplicationName)
                .AddSource("Soar.*")
                .AddHttpClientInstrumentation());

        if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
        {
            builder.Services.AddOpenTelemetry().UseOtlpExporter();
        }

        return builder;
    }
}
