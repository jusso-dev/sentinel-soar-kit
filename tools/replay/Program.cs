// Posts a Sentinel incident trigger payload to a responder, as the thin Logic App would.
//
//   dotnet run --project tools/replay -- <fixture.json> <playbookType> [baseUrl]
//
// baseUrl defaults to the responder address the Aspire AppHost injects (services__responder__http__0), then
// http://localhost:7071. Only use it against a local Function running with
// Soar__Callers__AllowUnauthenticatedLocal=true and AZURE_FUNCTIONS_ENVIRONMENT=Development.

using System.Text;

if (args.Length < 2)
{
    Console.Error.WriteLine("usage: soar-replay <fixture.json> <playbookType> [baseUrl]");
    Console.Error.WriteLine("playbook types: respond-user, respond-device, respond-email, respond-ioc, respond-inbox-rule, respond-oauth-consent, notify, respond-playbooks, respond-undo");
    return 2;
}

var (path, playbook) = (args[0], args[1]);
var rawUrl = args.Length > 2 ? args[2]
    : Environment.GetEnvironmentVariable("services__responder__http__0") ?? "http://localhost:7071";
if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var baseUrl)
    || baseUrl.Scheme is not ("http" or "https")
    || !baseUrl.IsLoopback)
{
    Console.Error.WriteLine("Refusing to post to an invalid or non-local responder URL. Deployed responders are private and need an Entra token.");
    return 2;
}

if (!File.Exists(path))
{
    Console.Error.WriteLine($"Fixture file not found: {path}");
    return 2;
}

var body = await File.ReadAllTextAsync(path);
using var http = new HttpClient { BaseAddress = baseUrl };
using var content = new StringContent(body, Encoding.UTF8, "application/json");
using var response = await http.PostAsync(new Uri($"api/incidents/{Uri.EscapeDataString(playbook)}", UriKind.Relative), content);

Console.WriteLine($"{(int)response.StatusCode} {response.StatusCode}");
Console.WriteLine(await response.Content.ReadAsStringAsync());
return response.IsSuccessStatusCode ? 0 : 1;
