// The playbook tool: checks, explains, tests and packages JSON playbooks. Reads files in this repository and never
// talks to a tenant. Guide: docs/playbooks.md.
//
//   dotnet run --project tools/soar -- <command>

using System.Globalization;
using Soar.Cli;

const string Usage = """
    usage: soar <command> [--root <repository folder>]

      check                     Check every playbook and client, and run every playbook's tests
      explain <playbook>        Say in plain English what a playbook does
      try <playbook> [--sample <name>]
                                Show what it would do for the sample incidents, or for one of them
      new <id> [--from <playbook>]
                                Start a playbook from a copy of another
      review --base <commit>    Describe what changed since a commit, for a pull request comment
      bundle --client <name> --commit <sha> --out <file>
                                Build the file a client's responder reads
      catalog [--check]         Rewrite the generated files (schema, catalogue, builder data), or check they're current
    """;

try
{
    var (command, name, options) = Parse(args);
    var root = options.GetValueOrDefault("root") ?? FindRoot();
    return command switch
    {
        "check" => Check(PlaybookRepo.Load(root)),
        "explain" => Explain(PlaybookRepo.Load(root), Need(name, "which playbook?")),
        "try" => Try(PlaybookRepo.Load(root), Need(name, "which playbook?"), options.GetValueOrDefault("sample")),
        "new" => New(PlaybookRepo.Load(root), Need(name, "what's the new playbook's id?"), options.GetValueOrDefault("from")),
        "review" => Review(PlaybookRepo.Load(root), Need(options.GetValueOrDefault("base"), "--base is missing.")),
        "bundle" => Bundle(PlaybookRepo.Load(root), options),
        "catalog" => Catalog(root, options.ContainsKey("check")),
        _ => Fail(Usage),
    };
}
catch (CliException ex)
{
    return Fail(ex.Message);
}

static int Check(PlaybookRepo repo)
{
    var tester = new PlaybookTester(repo.Root);
    var failed = false;
    foreach (var file in repo.All)
    {
        var tests = file.Playbook is { } p ? p.Tests.Select(t => tester.Run(p, t)).ToList() : [];
        var bad = file.Playbook is null || tests.Any(t => !t.Passed);
        failed |= bad;
        Console.WriteLine($"{(bad ? "FAIL" : "ok  ")}  {file.Path}{(tests.Count > 0 ? $"  ({tests.Count(t => t.Passed)}/{tests.Count} tests)" : "")}");
        Print(file.Path, file.Issues);
        foreach (var t in tests.Where(t => !t.Passed))
        {
            Console.WriteLine($"      test \"{t.Test}\"");
            t.Problems.ToList().ForEach(x => Console.WriteLine($"        {x}"));
            Annotate(file.Path, $"Test \"{t.Test}\": {string.Join(" ", t.Problems)}", false);
        }
    }

    foreach (var client in repo.Clients)
    {
        var bad = client.Issues.Any(i => !i.IsWarning);
        failed |= bad;
        var running = client.Playbooks.Where(m => m.Value != Soar.Core.Model.SoarMode.Off).Select(m => $"{m.Key} ({m.Value})").ToList();
        Console.WriteLine($"{(bad ? "FAIL" : "ok  ")}  {client.Path}  {(running.Count == 0 ? "no JSON playbooks" : string.Join(", ", running))}");
        Print(client.Path, client.Issues);
    }

    Console.WriteLine(failed ? "\nFix the lines marked FAIL." : "\nAll good.");
    return failed ? 1 : 0;

    static void Print(string path, IReadOnlyList<Soar.Core.Playbooks.PlaybookIssue> issues)
    {
        foreach (var i in issues)
        {
            Console.WriteLine($"      {i}");
            Annotate(path, i.ToString(), i.IsWarning);
        }
    }
}

// Shows the message on the file in the pull request.
static void Annotate(string path, string message, bool warning)
{
    if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
    {
        var file = path.Replace("%", "%25", StringComparison.Ordinal).Replace("\r", "%0D", StringComparison.Ordinal)
            .Replace("\n", "%0A", StringComparison.Ordinal).Replace(":", "%3A", StringComparison.Ordinal).Replace(",", "%2C", StringComparison.Ordinal);
        var text = message.Replace("%", "%25", StringComparison.Ordinal).Replace("\r", "%0D", StringComparison.Ordinal).Replace("\n", "%0A", StringComparison.Ordinal);
        Console.WriteLine($"::{(warning ? "warning" : "error")} file={file}::{text}");
    }
}

static int Explain(PlaybookRepo repo, string id)
{
    Console.WriteLine(Explainer.Explain(Valid(repo, id)));
    return 0;
}

static int Try(PlaybookRepo repo, string id, string? sample)
{
    var playbook = Valid(repo, id);
    var tester = new PlaybookTester(repo.Root);
    foreach (var name in sample is null ? tester.Samples : [sample])
    {
        var incident = tester.Sample(name);
        if (!playbook.Trigger.Matches(incident))
        {
            Console.WriteLine($"{name}: doesn't run (\"{string.Join("\", \"", incident.AlertKinds)}\", {incident.Severity})");
            continue;
        }

        var plan = tester.Plan(playbook, incident);
        Console.WriteLine($"{name}: runs (\"{string.Join("\", \"", incident.AlertKinds)}\", {incident.Severity})");
        plan.Steps.ToList().ForEach(s => Console.WriteLine($"    {(s.Mode == Soar.Core.Model.ActionMode.RequiresApproval ? "asks to " : "does    ")} {Soar.Core.Cards.SoarCards.DescribeStep(s)}"));
        plan.Notes.ToList().ForEach(n => Console.WriteLine($"    note     {n}"));
    }

    Console.WriteLine("\nNothing was looked up, so anything that needs a lookup counts as unknown here. Use a test with \"given\" to try values.");
    return 0;
}

static int New(PlaybookRepo repo, string id, string? from)
{
    if (!Soar.Core.Playbooks.PlaybookReader.IsValidId(id))
    {
        throw new CliException($"\"{id}\" isn't a valid playbook ID: use 1 to 50 lower-case words joined with hyphens, and don't use a reserved name.");
    }

    var source = from is null ? repo.Library.FirstOrDefault(p => p.Playbook is not null) : repo.Find(from);
    if (source is null)
    {
        throw new CliException(from is null ? "There's no playbook to copy." : $"There's no playbook called \"{from}\".");
    }

    var path = Path.Combine(repo.Root, "playbooks", id + ".json");
    if (File.Exists(path))
    {
        throw new CliException($"playbooks/{id}.json already exists.");
    }

    var json = System.Text.RegularExpressions.Regex.Replace(
        source.Json,
        $"(\"id\"\\s*:\\s*)\"{System.Text.RegularExpressions.Regex.Escape(source.Id)}\"",
        m => $"{m.Groups[1].Value}\"{id}\"");
    if (PlaybookRepo.ReadPlaybook($"playbooks/{id}.json", json).Issues.FirstOrDefault(i => !i.IsWarning) is { } problem)
    {
        throw new CliException(problem.ToString());
    }

    File.WriteAllText(path, json);
    Console.WriteLine($"Created playbooks/{id}.json from {source.Id}. Edit it, then run: soar check");
    return 0;
}

static int Review(PlaybookRepo repo, string baseRef)
{
    var start = Reviewer.MergeBase(repo.Root, baseRef);
    var changed = Reviewer.ChangedFiles(repo.Root, baseRef);
    Console.Write(Reviewer.Review(repo, changed, p => Reviewer.FileAt(repo.Root, start, p), new PlaybookTester(repo.Root)));
    return 0;
}

static int Bundle(PlaybookRepo repo, Dictionary<string, string> options)
{
    var json = Bundler.Build(repo, Need(options.GetValueOrDefault("client"), "--client is missing."), Need(options.GetValueOrDefault("commit"), "--commit is missing."));
    var output = Need(options.GetValueOrDefault("out"), "--out is missing.");
    File.WriteAllText(output, json);
    Console.WriteLine($"Wrote {output} ({json.Length} characters).");
    return 0;
}

static int Catalog(string root, bool check)
{
    var stale = 0;
    foreach (var (path, content) in Generated.Files())
    {
        var full = Path.Combine(root, path);
        if (File.Exists(full) && File.ReadAllText(full) == content)
        {
            continue;
        }

        stale++;
        if (check)
        {
            Console.WriteLine($"FAIL  {path} is out of date. Run: dotnet run --project tools/soar -- catalog");
            continue;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        Console.WriteLine($"Wrote {path}");
    }

    if (stale == 0)
    {
        Console.WriteLine("The generated files are current.");
    }

    return check && stale > 0 ? 1 : 0;
}

static Soar.Core.Playbooks.PlaybookDefinition Valid(PlaybookRepo repo, string id)
{
    var file = repo.Find(id);
    if (file is null)
    {
        var near = Soar.Core.Playbooks.PlaybookReader.Nearest(id, repo.All.Select(p => p.Id));
        throw new CliException($"There's no playbook called \"{id}\".{(near is null ? "" : $" Did you mean \"{near}\"?")}");
    }

    return file.Playbook ?? throw new CliException($"{file.Path} has mistakes:\n  {string.Join("\n  ", file.Issues)}");
}

static (string Command, string? Name, Dictionary<string, string> Options) Parse(string[] args)
{
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    var words = new List<string>();
    for (var i = 0; i < args.Length; i++)
    {
        if (!args[i].StartsWith("--", StringComparison.Ordinal))
        {
            words.Add(args[i]);
        }
        else if (args[i] == "--check")
        {
            options["check"] = "true";
        }
        else if (args[i] is "--root" or "--sample" or "--from" or "--base" or "--client" or "--commit" or "--out" && i + 1 < args.Length)
        {
            options[args[i][2..]] = args[++i];
        }
        else
        {
            throw new CliException($"{args[i]} isn't an option, or has no value.\n\n{Usage}");
        }
    }

    return words.Count is 1 or 2 ? (words[0], words.ElementAtOrDefault(1), options) : throw new CliException(Usage);
}

static string FindRoot()
{
    for (var dir = new DirectoryInfo(Directory.GetCurrentDirectory()); dir is not null; dir = dir.Parent)
    {
        if (File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            return dir.FullName;
        }
    }

    throw new CliException("Run this from inside the repository, or pass --root.");
}

static string Need(string? value, string problem) => string.IsNullOrWhiteSpace(value) ? throw new CliException($"{problem}\n\n{Usage}") : value;

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    return 2;
}
