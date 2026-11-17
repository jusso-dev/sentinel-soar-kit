using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Soar.Clients;
using Soar.Core;
using Soar.Core.Audit;
using Soar.Core.Options;

var builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

builder.Services.Configure<SoarOptions>(builder.Configuration.GetSection(SoarOptions.SectionName));
builder.Services.AddSingleton(new BuildInfo(builder.Configuration["Soar:GitSha"] ?? "unknown"));
builder.Services.AddSoarCore();
builder.Services.AddSoarClients(builder.Configuration);

// Local only: run the whole host with no tenant. Ignored outside Development.
if (builder.Environment.IsDevelopment() && builder.Configuration.GetValue<bool>("Soar:Clients:Offline"))
{
    Soar.Responder.Local.OfflineClients.Register(builder.Services);
}

builder.Build().Run();
