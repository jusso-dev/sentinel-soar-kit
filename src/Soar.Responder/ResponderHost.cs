using Microsoft.Azure.Functions.Worker.OpenTelemetry;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using Soar.Clients;
using Soar.Core;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Parsing;
using Soar.Core.Playbooks;
using Soar.Core.Validation;
using Soar.Responder.Local;
using Soar.ServiceDefaults;

namespace Soar.Responder;

/// <summary>
/// Service registration and startup configuration checks for the Functions worker host,
/// factored out of <c>Program.cs</c> so DI wiring and startup diagnostics are unit-testable.
/// </summary>
internal static class ResponderHost
{
    public static void Configure(IHostApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        // Aspire local harness only (src/Soar.AppHost): OpenTelemetry to the dashboard and health checks.
        // No-op in Azure, where SOAR_ASPIRE_HOSTED is never set.
        builder.AddServiceDefaults();
        if (Extensions.IsAspireHosted(builder.Configuration))
        {
            builder.Services.AddOpenTelemetry().UseFunctionsWorkerDefaults();
        }

        ConfigureServices(builder.Services, builder.Configuration, builder.Environment);
    }

    public static void ConfigureServices(IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        services.Configure<SoarOptions>(configuration.GetSection(SoarOptions.SectionName));
        services.PostConfigure<SoarOptions>(options =>
        {
            // ConfigurationBinder accepts numeric strings (e.g. "99") for enums; clamp undefined values to DryRun.
            if (!Enum.IsDefined(options.Mode))
            {
                options.Mode = SoarMode.DryRun;
            }
        });

        var gitSha = configuration["Soar:GitSha"];
        services.AddSingleton(new BuildInfo(string.IsNullOrWhiteSpace(gitSha) ? "unknown" : gitSha.Trim()));
        services.AddSoarCore();
        services.AddSoarClients(configuration);
        services.AddHostedService<StartupConfigValidator>();

        // Local only: run the whole host with no tenant. Ignored outside Development.
        if (environment.IsDevelopment() && IsTrue(configuration, "Soar:Clients:Offline"))
        {
            OfflineClients.Register(services);
            if (configuration["Soar:Clients:PlaybooksFolder"] is { } folder && !string.IsNullOrWhiteSpace(folder))
            {
                var trimmed = folder.Trim();
                services.Replace(ServiceDescriptor.Singleton<IPlaybookSource>(sp =>
                    new FolderPlaybookSource(trimmed, sp.GetRequiredService<ILogger<FolderPlaybookSource>>())));
            }
        }
    }

    internal static bool IsTrue(IConfiguration configuration, string key) =>
        bool.TryParse(configuration[key], out var value) && value;
}

internal sealed record StartupDiagnostic(LogLevel Level, string Message);

/// <summary>
/// Logs actionable startup errors and warnings for unsafe or malformed configuration without crashing host boot
/// (for example during initial deployment before Key Vault references settle). Never logs secret values.
/// </summary>
internal sealed class StartupConfigValidator(
    IConfiguration configuration,
    IHostEnvironment environment,
    ILogger<StartupConfigValidator> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        foreach (var diagnostic in Diagnose(configuration, environment))
        {
            logger.Log(diagnostic.Level, "{Message}", diagnostic.Message);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    internal static IReadOnlyList<StartupDiagnostic> Diagnose(IConfiguration configuration, IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        var diagnostics = new List<StartupDiagnostic>();
        var rawMode = configuration["Soar:Mode"];
        if (!string.IsNullOrWhiteSpace(rawMode)
            && (!char.IsAsciiLetter(rawMode.Trim()[0])
                || !Enum.TryParse<SoarMode>(rawMode.Trim(), ignoreCase: true, out var parsedMode)
                || !Enum.IsDefined(parsedMode)))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:Mode is not a valid mode name (Off, DryRun, ApprovalOnly, Enforce)."));
        }

        var workspaceId = configuration["Soar:Callers:AllowedWorkspaceResourceId"];
        if (!string.IsNullOrWhiteSpace(workspaceId) && !SentinelIncidentParser.IsWorkspaceResourceId(workspaceId))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:Callers:AllowedWorkspaceResourceId is not a valid Sentinel workspace resource ID; all incident requests will be rejected with 403."));
        }

        if (environment.IsDevelopment())
        {
            return diagnostics;
        }

        if (ResponderHost.IsTrue(configuration, "Soar:Callers:AllowUnauthenticatedLocal"))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:Callers:AllowUnauthenticatedLocal is true outside Development and is ignored."));
        }

        if (ResponderHost.IsTrue(configuration, "Soar:Clients:Offline"))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:Clients:Offline is true outside Development and is ignored."));
        }

        if (!EntityValidator.IsGuid(configuration["Soar:TenantId"]))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:TenantId is missing or not a valid GUID; all HTTP requests will be rejected."));
        }

        var allowedApps = configuration.GetSection("Soar:Callers:AllowedAppIds").GetChildren()
            .Select(c => c.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .ToList();
        if (allowedApps.Count == 0 || !allowedApps.Any(EntityValidator.IsGuid))
        {
            diagnostics.Add(new(LogLevel.Error, "Soar:Callers:AllowedAppIds has no valid GUIDs; all HTTP requests will be rejected."));
        }

        if (!EntityValidator.IsGuid(configuration["Soar:ProtectedIdentities:GroupId"]))
        {
            diagnostics.Add(new(LogLevel.Warning, "Soar:ProtectedIdentities:GroupId is missing or not a valid GUID; user actions will fail closed."));
        }

        if (!EntityValidator.IsGuid(configuration["Soar:Approvals:ApproverGroupId"]))
        {
            diagnostics.Add(new(LogLevel.Warning, "Soar:Approvals:ApproverGroupId is missing or not a valid GUID; approvals will be refused."));
        }

        return diagnostics;
    }
}
