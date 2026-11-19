using Azure.Core;
using Azure.Identity;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using PhishStarter;

var builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

// DryRun unless Phish__DryRun is set to false. Bicep deploys it as true; flip it once you've seen it work.
builder.Services.AddSingleton(new PhishSettings(DryRun: builder.Configuration.GetValue("Phish:DryRun", true)));

// The function app's user-assigned managed identity (AZURE_CLIENT_ID, set by infra/main.bicep) calls Graph.
// There is no secret anywhere. Locally DryRun never asks for a token.
var clientId = builder.Configuration["AZURE_CLIENT_ID"];
var identity = string.IsNullOrEmpty(clientId) ? ManagedIdentityId.SystemAssigned : ManagedIdentityId.FromUserAssignedClientId(clientId);
builder.Services.AddSingleton<TokenCredential>(new ManagedIdentityCredential(identity));
builder.Services.AddHttpClient<PhishRemediator>(c => c.BaseAddress = PhishRemediator.GraphBaseUrl);

builder.Build().Run();
