using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Soar.ServiceDefaults;

namespace Soar.Responder.Tests;

/// <summary>
/// The Aspire service defaults are wired into the responder but must change nothing in Azure, where the AppHost flag
/// is never set (infra/ doesn't know it).
/// </summary>
public class ServiceDefaultsTests
{
    [Fact]
    public void Without_the_aspire_flag_nothing_is_registered()
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        var before = builder.Services.Count;

        builder.AddServiceDefaults();

        Assert.Equal(before, builder.Services.Count);
    }

    [Fact]
    public async Task With_the_aspire_flag_telemetry_otlp_and_liveness_health_check_are_added()
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Configuration[Extensions.AspireHostedKey] = "true";
        builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://localhost:19280";

        builder.AddServiceDefaults();

        Assert.Contains(builder.Services, d => d.ServiceType == typeof(HealthCheckService));
        Assert.Contains(builder.Services, d => d.ServiceType.FullName == "OpenTelemetry.Trace.TracerProvider");

        using var provider = builder.Services.BuildServiceProvider();
        var health = provider.GetRequiredService<HealthCheckService>();
        var report = await health.CheckHealthAsync(r => r.Tags.Contains("live"), TestContext.Current.CancellationToken);
        Assert.Equal(HealthStatus.Healthy, report.Status);
        Assert.Contains(Extensions.LivenessCheck, report.Entries.Keys);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("false", false)]
    [InlineData("1", false)]
    [InlineData("yes", false)]
    [InlineData("true", true)]
    [InlineData("True", true)]
    public void Only_the_apphost_flag_switches_it_on(string? value, bool hosted)
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Configuration[Extensions.AspireHostedKey] = value;
        Assert.Equal(hosted, Extensions.IsAspireHosted(builder.Configuration));
    }
}
