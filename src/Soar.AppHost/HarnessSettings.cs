using Microsoft.Extensions.Configuration;

namespace Soar.AppHost;

/// <summary>Resource and parameter names shared by the AppHost and its tests.</summary>
public static class ResourceNames
{
    public const string Responder = "responder";
    public const string Replay = "replay";
    public const string HostTables = "host-tables";
    public const string ModeParameter = "soar-mode";
    public const string AppInsightsParameter = "appinsights-connection-string";

    /// <summary>Optional secret parameters for a dev Logic App, mapped to the responder settings they feed.</summary>
    public static readonly (string Parameter, string Setting)[] WorkflowUrlParameters =
    [
        ("approval-workflow-url", "Soar__Clients__ApprovalWorkflowUrl"),
        ("post-card-workflow-url", "Soar__Clients__PostCardWorkflowUrl"),
    ];
}

/// <summary>Bound from the <c>SoarHarness</c> section (appsettings, user secrets or <c>--SoarHarness:Fixture=...</c>).</summary>
public sealed record HarnessSettings(string Fixture, string Playbook, string Mode, bool PersistStorage)
{
    private static readonly string[] ValidModes = ["Off", "DryRun", "ApprovalOnly", "Enforce"];

    public static HarnessSettings From(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection("SoarHarness");
        var fixture = section["Fixture"] ?? "identity-high.json";
        if (string.IsNullOrWhiteSpace(fixture)
            || fixture is "." or ".."
            || fixture.Contains("..", StringComparison.Ordinal)
            || fixture.Contains('/', StringComparison.Ordinal)
            || fixture.Contains('\\', StringComparison.Ordinal)
            || Path.GetFileName(fixture) != fixture)
        {
            throw new InvalidOperationException("SoarHarness:Fixture is a file name in tests/fixtures/incidents, not a path.");
        }

        var rawPlaybook = section["Playbook"];
        var playbook = string.IsNullOrWhiteSpace(rawPlaybook) ? "respond-user" : rawPlaybook.Trim();
        if (playbook.Contains('/', StringComparison.Ordinal) || playbook.Contains('\\', StringComparison.Ordinal) || playbook.Any(char.IsControl))
        {
            throw new InvalidOperationException("SoarHarness:Playbook must be a playbook route name.");
        }

        var rawMode = section["Mode"];
        var mode = string.IsNullOrWhiteSpace(rawMode) ? "DryRun" : rawMode.Trim();
        var canonicalMode = ValidModes.FirstOrDefault(m => string.Equals(m, mode, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"SoarHarness:Mode must be one of {string.Join(", ", ValidModes)}.");

        return new(fixture, playbook, canonicalMode, section.GetValue<bool>("PersistStorage"));
    }
}

/// <summary>
/// The responder settings the local run needs, mirroring <c>src/Soar.Responder/local.settings.sample.json</c>.
/// All placeholder GUIDs; offline API clients; no secret values. Idempotency stays in memory locally, as with
/// <c>func start</c>: the table store authenticates with Entra, which Azurite only accepts over HTTPS.
/// </summary>
public static class LocalResponderSettings
{
    /// <summary>Same key as <c>Soar.ServiceDefaults.Extensions.AspireHostedKey</c>; switches the service defaults on.</summary>
    public const string AspireHostedKey = "SOAR_ASPIRE_HOSTED";

    public static Action<EnvironmentCallbackContext> Apply(IResourceBuilder<ParameterResource> mode) => context =>
    {
        var env = context.EnvironmentVariables;
        env[AspireHostedKey] = "true";

        // Offline clients and the unauthenticated local caller are only honoured in Development (Program.cs,
        // IncidentIntake), so both settings are inert anywhere else.
        env["AZURE_FUNCTIONS_ENVIRONMENT"] = "Development";
        env["Soar__Clients__Offline"] = "true";
        env["Soar__Callers__AllowUnauthenticatedLocal"] = "true";
        env["Soar__Mode"] = mode.Resource;

        env["Soar__TenantId"] = "00000000-0000-0000-0000-000000000000";
        env["Soar__Callers__AllowedAppIds__0"] = "00000000-0000-0000-0000-000000000000";
        env["Soar__ProtectedIdentities__GroupId"] = "00000000-0000-0000-0000-00000000000b";
        env["Soar__ProtectedIdentities__UpnPatterns__0"] = "breakglass*@*";
        env["Soar__Approvals__ApproverGroupId"] = "00000000-0000-0000-0000-00000000000a";
        env["Soar__Clients__SentinelWorkspaceId"] = "00000000-0000-0000-0000-000000000000";
        env["Soar__Report__Schedule"] = "0 0 22 * * 0";
        env["Soar__BusinessHours__TimeZone"] = "AUS Eastern Standard Time";
        env["Soar__Enrichment__SignInTable"] = "EntraIdSignInEvents";
    };
}
