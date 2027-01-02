// Posts a Sentinel incident trigger payload to a local responder, as the thin Logic App would,
// or lists/inspects sample fixtures offline.
//
//   dotnet run --project tools/replay -- list
//   dotnet run --project tools/replay -- inspect identity-high
//   dotnet run --project tools/replay -- identity-high respond-playbooks --wait
//
// baseUrl defaults to the responder address the Aspire AppHost injects (services__responder__http__0), then
// http://localhost:7071. Only use it against a local Function running with
// Soar__Callers__AllowUnauthenticatedLocal=true and AZURE_FUNCTIONS_ENVIRONMENT=Development.

return await Soar.Replay.ReplayApp.RunAsync(args, Console.Out, Console.Error);
