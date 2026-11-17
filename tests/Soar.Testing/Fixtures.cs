using Soar.Core.Model;
using Soar.Core.Parsing;

namespace Soar.Testing;

/// <summary>Loads the sanitised trigger payloads in <c>tests/fixtures/incidents</c>.</summary>
public static class Fixtures
{
    public static string Directory => Path.Combine(AppContext.BaseDirectory, "fixtures", "incidents");

    public static IEnumerable<string> Names =>
        System.IO.Directory.EnumerateFiles(Directory, "*.json").Select(Path.GetFileNameWithoutExtension).OfType<string>().Order();

    public static string Json(string name) => File.ReadAllText(Path.Combine(Directory, name + ".json"));

    public static IncidentContext Incident(string name) =>
        SentinelIncidentParser.TryParse(Json(name), out var incident, out var error)
            ? incident!
            : throw new InvalidOperationException($"Fixture {name} doesn't parse: {error}");
}
