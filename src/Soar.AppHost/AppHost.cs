// Aspire AppHost for local development (docs/development.md, "Run with Aspire").
//
//   dotnet run --project src/Soar.AppHost
//
// Starts Azurite as the Functions host storage (Durable task hub queues, tables and blobs), the responder on the Functions host with offline API
// clients, and the replay tool, which posts one fixture incident. Everything stays on this machine: no Azure
// resource is provisioned and nothing calls Graph, Defender or Sentinel.
//
// Production is deployed only by infra/main.bicep (private endpoints, firewall, AMPLS, Lighthouse, policy, locks).
// This AppHost refuses to run in publish mode so no Aspire manifest or Bicep can compete with it.

using Soar.AppHost;

var builder = DistributedApplication.CreateBuilder(args);
if (builder.ExecutionContext.IsPublishMode)
{
    throw new InvalidOperationException(
        "Soar.AppHost is a local development harness. Deploy with infra/main.bicep and deploy-client.yml, not Aspire publish.");
}

var settings = HarnessSettings.From(builder.Configuration);

// Azurite in a container. Each run starts clean unless SoarHarness:PersistStorage=true.
var storage = builder.AddAzureStorage("storage").RunAsEmulator(emulator =>
{
    if (settings.PersistStorage)
    {
        emulator.WithDataVolume("soar-azurite");
    }
});

// The same Azurite tables, named so tools and the AppHost test can read Durable's instance table.
storage.AddTables(ResourceNames.HostTables);

// Kill switch for the local run. DryRun by default; Enforce exercises the approval path.
var mode = builder.AddParameter(ResourceNames.ModeParameter, settings.Mode);

var responder = builder.AddAzureFunctionsProject<Projects.Soar_Responder>(ResourceNames.Responder)
    .WithHostStorage(storage)
    .WaitFor(storage)
    .WithEnvironment(LocalResponderSettings.Apply(mode))
    .WithEnvironment("Soar__Clients__PlaybooksFolder", Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "..", "playbooks")));

// Optional: send telemetry to a dev Application Insights as well as the dashboard. Set it with
//   dotnet user-secrets --project src/Soar.AppHost set Parameters:appinsights-connection-string "<value>"
// It's a secret parameter, so it's never written to a file in the repo.
if (!string.IsNullOrWhiteSpace(builder.Configuration[$"Parameters:{ResourceNames.AppInsightsParameter}"]))
{
    var appInsights = builder.AddParameter(ResourceNames.AppInsightsParameter, secret: true);
    responder.WithEnvironment("APPLICATIONINSIGHTS_CONNECTION_STRING", appInsights);
}

// Optional: real Teams cards from a dev Logic App. The trigger URLs carry a SAS signature, so they come from user
// secrets as secret parameters, never from a committed file. Without them the offline clients log the cards.
foreach (var (parameter, setting) in ResourceNames.WorkflowUrlParameters)
{
    if (!string.IsNullOrWhiteSpace(builder.Configuration[$"Parameters:{parameter}"]))
    {
        responder.WithEnvironment(setting, builder.AddParameter(parameter, secret: true));
    }
}

builder.AddDotnetProject(ResourceNames.Replay, "../../tools/replay/Replay.csproj")
    .WithReference(responder)
    .WaitFor(responder)
    .WithArgs(Path.Combine(builder.AppHostDirectory, "..", "..", "tests", "fixtures", "incidents", settings.Fixture), settings.Playbook)
    .WithEnvironment(LocalResponderSettings.AspireHostedKey, "true");

builder.Build().Run();
