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
    public void With_the_aspire_flag_telemetry_and_health_checks_are_added()
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Configuration[Extensions.AspireHostedKey] = "true";

        builder.AddServiceDefaults();

        Assert.Contains(builder.Services, d => d.ServiceType == typeof(HealthCheckService));
        Assert.Contains(builder.Services, d => d.ServiceType.FullName == "OpenTelemetry.Trace.TracerProvider");
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("false", false)]
    [InlineData("true", true)]
    public void Only_the_apphost_flag_switches_it_on(string? value, bool hosted)
    {
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Configuration[Extensions.AspireHostedKey] = value;
        Assert.Equal(hosted, Extensions.IsAspireHosted(builder.Configuration));
    }
}
