// Posts a Sentinel incident trigger payload to a responder, as the thin Logic App would.
//
//   dotnet run --project tools/replay -- <fixture.json> <playbookType> [baseUrl]
//
// baseUrl defaults to the responder address the Aspire AppHost injects (services__responder__http__0), then
// http://localhost:7071. Only use it against a local Function running with
// Soar__Callers__AllowUnauthenticatedLocal=true and AZURE_FUNCTIONS_ENVIRONMENT=Development.

using System.Text;
using System.Text.Json;

const long MaxFixtureBytes = 4 * 1024 * 1024;
const string Usage = """
    usage: soar-replay <fixture.json> <playbookType> [baseUrl]
    playbook types: respond-user, respond-device, respond-email, respond-ioc, respond-inbox-rule, respond-oauth-consent, notify, respond-playbooks, respond-undo
    """;

if (args.Length is < 2 or > 3)
{
    Console.Error.WriteLine(Usage);
    return 2;
}

var (path, playbook) = (args[0], args[1]);
if (!IsValidPlaybookSegment(playbook))
{
    Console.Error.WriteLine($"Invalid playbook type \"{playbook}\". Use lower-case letters, digits and hyphens.");
    Console.Error.WriteLine(Usage);
    return 2;
}

var rawUrl = args.Length == 3
    ? args[2]
    : FirstNonEmpty(
        Environment.GetEnvironmentVariable("services__responder__http__0"),
        Environment.GetEnvironmentVariable("services__responder__https__0"))
      ?? "http://localhost:7071";

if (!TryParseLoopbackBaseUrl(rawUrl, out var baseUrl))
{
    Console.Error.WriteLine("Refusing to post to an invalid or non-local responder URL. Deployed responders are private and need an Entra token.");
    return 2;
}

if (string.IsNullOrWhiteSpace(path) || path.Contains('\0', StringComparison.Ordinal))
{
    Console.Error.WriteLine($"Invalid fixture path: {path}");
    return 2;
}

FileInfo fixture;
try
{
    fixture = new FileInfo(path);
}
catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
{
    Console.Error.WriteLine($"Invalid fixture path \"{path}\": {ex.Message}");
    return 2;
}

if (!fixture.Exists)
{
    Console.Error.WriteLine($"Fixture file not found: {path}");
    return 2;
}

if (fixture.Length > MaxFixtureBytes)
{
    Console.Error.WriteLine($"Fixture file is {fixture.Length} bytes, which exceeds the {MaxFixtureBytes} byte limit.");
    return 2;
}

string body;
try
{
    body = await File.ReadAllTextAsync(fixture.FullName, Encoding.UTF8);
    using var doc = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 64 });
}
catch (JsonException ex)
{
    Console.Error.WriteLine($"Fixture file isn't valid JSON: {ex.Message}");
    return 2;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Couldn't read fixture file \"{path}\": {ex.Message}");
    return 2;
}

using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
using var http = new HttpClient(handler, disposeHandler: false)
{
    BaseAddress = baseUrl,
    Timeout = TimeSpan.FromSeconds(30),
};
using var content = new StringContent(body, Encoding.UTF8, "application/json");
HttpResponseMessage response;
try
{
    response = await http.PostAsync(new Uri($"api/incidents/{Uri.EscapeDataString(playbook)}", UriKind.Relative), content);
}
catch (TaskCanceledException)
{
    Console.Error.WriteLine($"Timed out posting to {baseUrl}. Is the local responder running?");
    return 1;
}
catch (HttpRequestException ex)
{
    Console.Error.WriteLine($"Couldn't reach {baseUrl}: {ex.Message}");
    return 1;
}

using (response)
{
    Console.WriteLine($"{(int)response.StatusCode} {response.StatusCode}");
    Console.WriteLine(await response.Content.ReadAsStringAsync());
    return response.IsSuccessStatusCode ? 0 : 1;
}

static string? FirstNonEmpty(params string?[] values) =>
    values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

static bool IsValidPlaybookSegment(string value)
{
    if (string.IsNullOrEmpty(value) || value.Length > 50 || !char.IsAsciiLetterLower(value[0]))
    {
        return false;
    }

    for (var i = 1; i < value.Length; i++)
    {
        var c = value[i];
        if (!char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c != '-')
        {
            return false;
        }
    }

    return true;
}

static bool TryParseLoopbackBaseUrl(string? raw, out Uri? baseUrl)
{
    baseUrl = null;
    if (string.IsNullOrWhiteSpace(raw)
        || !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
        || uri.Scheme is not ("http" or "https")
        || !uri.IsLoopback
        || uri.UserInfo.Length > 0
        || uri.Query.Length > 0
        || uri.Fragment.Length > 0)
    {
        return false;
    }

    baseUrl = uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
    return true;
}
