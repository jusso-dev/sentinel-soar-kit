using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Azure.Functions.Worker.OpenTelemetry;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using OpenTelemetry;
using Soar.Clients;
using Soar.Core;
using Soar.Core.Audit;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.ServiceDefaults;

var builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

// Aspire local harness only (src/Soar.AppHost): OpenTelemetry to the dashboard and health checks.
// No-op in Azure, where SOAR_ASPIRE_HOSTED is never set.
builder.AddServiceDefaults();
if (Extensions.IsAspireHosted(builder.Configuration))
{
    builder.Services.AddOpenTelemetry().UseFunctionsWorkerDefaults();
}

builder.Services.Configure<SoarOptions>(builder.Configuration.GetSection(SoarOptions.SectionName));
builder.Services.AddSingleton(new BuildInfo(builder.Configuration["Soar:GitSha"] ?? "unknown"));
builder.Services.AddSoarCore();
builder.Services.AddSoarClients(builder.Configuration);

// Local only: run the whole host with no tenant. Ignored outside Development.
if (builder.Environment.IsDevelopment() && builder.Configuration.GetValue<bool>("Soar:Clients:Offline"))
{
    Soar.Responder.Local.OfflineClients.Register(builder.Services);
    if (builder.Configuration["Soar:Clients:PlaybooksFolder"] is { Length: > 0 } folder)
    {
        builder.Services.AddSingleton<IPlaybookSource>(sp => new Soar.Responder.Local.FolderPlaybookSource(folder,
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<Soar.Responder.Local.FolderPlaybookSource>>()));
    }
}

builder.Build().Run();
