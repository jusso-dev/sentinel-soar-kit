// The playbook tool: checks, explains, tests and packages JSON playbooks. Reads files in this repository and never
// talks to a tenant. Guide: docs/playbooks.md.
//
//   dotnet run --project tools/soar -- <command>

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Soar.Core.Model;
using Soar.Core.Playbooks;

namespace Soar.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NewLine = "\n",
    };

    private static readonly HashSet<string> RepeatableOptions = ["given", "product", "tactic", "has", "tag"];

    internal const string Usage = """
        usage: soar <command> [--root <repository folder>]

          list [--client <name>] [--json]
                                    List available playbooks, or what is enabled for one client
          check [<file>] [--json]   Check every playbook and client (or one playbook file), and run tests
          explain <playbook>        Say in plain English what a playbook does
          match (--alert <name> | --sample <name> | --file <incident.json>)
                [--severity <level>] [--product <name>] [--tactic <name>] [--has <entities>] [--tag <tags>]
                [--given <fact=value>] [--client <name>] [--all] [--json]
                                    Show which playbooks would run on an alert or Sentinel incident, and what they'd do
          try <playbook> [--sample <name> | --file <incident.json>] [--given <fact=value>] [--json]
                                    Show what a playbook would do for the sample incidents, or one file
          new <id> [--from <playbook>]
                                    Start a playbook from a copy of another
          review --base <commit>    Describe what changed since a commit, for a pull request comment
          bundle --client <name> --commit <sha> --out <file>
                                    Build the file a client's responder reads
          catalog [--check]         Rewrite the generated files (schema, catalogue, builder data), or check they're current
        """;

    private static int Main(string[] args) => Run(args, Console.Out, Console.Error);

    internal static int Run(string[] args, TextWriter output, TextWriter error, Func<string, string?>? getEnv = null, string? currentDirectory = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;
        var cwd = currentDirectory ?? Directory.GetCurrentDirectory();
        try
        {
            if (args.Length == 1 && args[0] is "--help" or "-h" or "help")
            {
                output.WriteLine(Usage);
                return 0;
            }

            var (command, name, options) = Parse(args);
            ValidateCommandArguments(command, name, options);

            if (command == "check" && name is not null)
            {
                var checkRoot = options.ContainsKey("root")
                    ? Need(GetOne(options, "root"), "--root is empty.")
                    : TryFindRoot(cwd);
                return CheckFile(name, cwd, checkRoot, options.ContainsKey("json"), output, getEnv);
            }

            var root = options.ContainsKey("root")
                ? Need(GetOne(options, "root"), "--root is empty.")
                : FindRoot(cwd);
            return command switch
            {
                "list" => Simulator.List(PlaybookRepo.Load(root), GetOne(options, "client"), options.ContainsKey("json"), output, JsonOptions),
                "check" => Check(PlaybookRepo.Load(root), options.ContainsKey("json"), output, getEnv),
                "explain" => Explain(PlaybookRepo.Load(root), Need(name, "which playbook?"), output),
                "match" => Simulator.Match(
                    PlaybookRepo.Load(root),
                    cwd,
                    GetOne(options, "sample"),
                    GetOne(options, "file"),
                    GetOne(options, "alert"),
                    GetOne(options, "severity"),
                    GetMany(options, "product"),
                    GetMany(options, "tactic"),
                    GetMany(options, "has"),
                    GetMany(options, "tag"),
                    GetMany(options, "given"),
                    GetOne(options, "client"),
                    options.ContainsKey("all"),
                    options.ContainsKey("json"),
                    output,
                    JsonOptions),
                "try" => Try(PlaybookRepo.Load(root), Need(name, "which playbook?"), cwd, options, output),
                "new" => New(PlaybookRepo.Load(root), Need(name, "what's the new playbook's id?"), GetOne(options, "from"), output),
                "review" => Review(PlaybookRepo.Load(root), Need(GetOne(options, "base"), "--base is missing."), output),
                "bundle" => Bundle(PlaybookRepo.Load(root), options, output),
                "catalog" => Catalog(root, options.ContainsKey("check"), output),
                _ => Fail(Usage, error),
            };
        }
        catch (CliException ex)
        {
            return Fail(ex.Message, error);
        }
    }

    private static void ValidateCommandArguments(string command, string? name, Dictionary<string, List<string>> options)
    {
        string[] allowedOptions = command switch
        {
            "list" => ["root", "client", "json"],
            "check" => ["root", "json"],
            "explain" => ["root"],
            "match" => ["root", "sample", "file", "alert", "severity", "product", "tactic", "has", "tag", "given", "client", "all", "json"],
            "try" => ["root", "sample", "file", "given", "json"],
            "new" => ["root", "from"],
            "review" => ["root", "base"],
            "bundle" => ["root", "client", "commit", "out"],
            "catalog" => ["root", "check"],
            _ => throw new CliException(Usage),
        };

        var takesName = command is "check" or "explain" or "try" or "new";
        if (!takesName && name is not null)
        {
            throw new CliException($"Unexpected argument \"{name}\" for {command}.\n\n{Usage}");
        }

        foreach (var opt in options.Keys)
        {
            if (!allowedOptions.Contains(opt, StringComparer.Ordinal))
            {
                throw new CliException($"--{opt} can't be used with {command}.\n\n{Usage}");
            }
        }
    }

    private static int Check(PlaybookRepo repo, bool asJson, TextWriter output, Func<string, string?> getEnv) =>
        ReportCheck([.. repo.All], repo.Clients, repo.Root, asJson, output, getEnv);

    private static int CheckFile(string fileArg, string cwd, string? root, bool asJson, TextWriter output, Func<string, string?> getEnv)
    {
        if (string.IsNullOrWhiteSpace(fileArg) || fileArg.Contains('\0', StringComparison.Ordinal))
        {
            throw new CliException($"Invalid playbook file path: \"{fileArg}\".");
        }

        string full;
        try
        {
            if (Path.IsPathRooted(fileArg))
            {
                full = Path.GetFullPath(fileArg);
            }
            else
            {
                var fromCwd = Path.GetFullPath(Path.Combine(cwd, fileArg));
                var fromRoot = root is null ? null : Path.GetFullPath(Path.Combine(root, fileArg));
                full = Path.Exists(fromCwd) || PlaybookRepo.IsSymlink(fromCwd) ? fromCwd
                    : fromRoot is not null && (Path.Exists(fromRoot) || PlaybookRepo.IsSymlink(fromRoot)) ? fromRoot
                    : fromCwd;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException($"Invalid playbook file path \"{fileArg}\": {ex.Message}");
        }

        if (Directory.Exists(full))
        {
            throw new CliException($"Not a playbook file (it's a folder): {fileArg}");
        }

        if (!File.Exists(full) && !PlaybookRepo.IsSymlink(full))
        {
            throw new CliException($"Playbook file not found: {fileArg}");
        }

        var display = fileArg.Replace('\\', '/');
        if (root is not null)
        {
            var fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
            if (full.StartsWith(fullRoot, StringComparison.Ordinal))
            {
                display = Path.GetRelativePath(root, full).Replace('\\', '/');
            }
        }

        var file = PlaybookRepo.TryReadTextSafe(full, out var jsonText, out var readError)
            ? PlaybookRepo.ReadPlaybook(display, jsonText)
            : new PlaybookFile(display, Path.GetFileNameWithoutExtension(full), "", null, [new("", readError!)]);

        return ReportCheck([file], [], root ?? Path.GetDirectoryName(full) ?? cwd, asJson, output, getEnv);
    }

    private static int ReportCheck(
        IReadOnlyList<PlaybookFile> playbooks,
        IReadOnlyList<ClientFile> clients,
        string samplesRoot,
        bool asJson,
        TextWriter output,
        Func<string, string?> getEnv)
    {
        var tester = new PlaybookTester(samplesRoot);
        var failed = false;
        var playbookNodes = asJson ? new JsonArray() : null;
        var clientNodes = asJson ? new JsonArray() : null;

        foreach (var file in playbooks)
        {
            var tests = file.Playbook is { } p ? p.Tests.Select(t => tester.Run(p, t)).ToList() : [];
            var bad = file.Playbook is null || tests.Any(t => !t.Passed);
            failed |= bad;

            if (asJson)
            {
                playbookNodes!.Add(new JsonObject
                {
                    ["path"] = file.Path,
                    ["id"] = file.Id,
                    ["ok"] = !bad,
                    ["issues"] = IssueArray(file.Issues),
                    ["tests"] = new JsonArray([.. tests.Select(t => (JsonNode)new JsonObject
                    {
                        ["name"] = t.Test,
                        ["passed"] = t.Passed,
                        ["problems"] = new JsonArray([.. t.Problems.Select(x => (JsonNode)x)]),
                    })]),
                });
                continue;
            }

            output.WriteLine($"{(bad ? "FAIL" : "ok  ")}  {file.Path}{(tests.Count > 0 ? $"  ({tests.Count(t => t.Passed)}/{tests.Count} tests)" : "")}");
            Print(file.Path, file.Issues);
            foreach (var t in tests.Where(t => !t.Passed))
            {
                output.WriteLine($"      test \"{t.Test}\"");
                foreach (var x in t.Problems)
                {
                    output.WriteLine($"        {x}");
                }

                Annotate(file.Path, $"Test \"{t.Test}\": {string.Join(" ", t.Problems)}", false, output, getEnv);
            }
        }

        foreach (var client in clients)
        {
            var bad = client.Issues.Any(i => !i.IsWarning);
            failed |= bad;

            if (asJson)
            {
                var map = new JsonObject();
                foreach (var (id, mode) in client.Playbooks.OrderBy(m => m.Key, StringComparer.Ordinal))
                {
                    map[id] = mode.ToString();
                }

                clientNodes!.Add(new JsonObject
                {
                    ["path"] = client.Path,
                    ["name"] = client.Name,
                    ["ok"] = !bad,
                    ["playbooks"] = map,
                    ["issues"] = IssueArray(client.Issues),
                });
                continue;
            }

            var running = client.Playbooks.Where(m => m.Value != SoarMode.Off).Select(m => $"{m.Key} ({m.Value})").ToList();
            output.WriteLine($"{(bad ? "FAIL" : "ok  ")}  {client.Path}  {(running.Count == 0 ? "no JSON playbooks" : string.Join(", ", running))}");
            Print(client.Path, client.Issues);
        }

        if (asJson)
        {
            var payload = new JsonObject
            {
                ["ok"] = !failed,
                ["playbooks"] = playbookNodes,
                ["clients"] = clientNodes,
            };
            output.WriteLine(payload.ToJsonString(JsonOptions));
            return failed ? 1 : 0;
        }

        output.WriteLine(failed ? "\nFix the lines marked FAIL." : "\nAll good.");
        return failed ? 1 : 0;

        static JsonArray IssueArray(IReadOnlyList<PlaybookIssue> issues) => new([.. issues.Select(i => (JsonNode)new JsonObject
        {
            ["where"] = i.Where,
            ["message"] = i.Message,
            ["severity"] = i.IsWarning ? "warning" : "error",
        })]);

        void Print(string path, IReadOnlyList<PlaybookIssue> issues)
        {
            foreach (var i in issues)
            {
                output.WriteLine($"      {i}");
                Annotate(path, i.ToString(), i.IsWarning, output, getEnv);
            }
        }
    }

    // Shows the message on the file in the pull request.
    internal static void Annotate(string path, string message, bool warning, TextWriter output, Func<string, string?> getEnv)
    {
        if (getEnv("GITHUB_ACTIONS") == "true")
        {
            var file = path.Replace("%", "%25", StringComparison.Ordinal).Replace("\r", "%0D", StringComparison.Ordinal)
                .Replace("\n", "%0A", StringComparison.Ordinal).Replace(":", "%3A", StringComparison.Ordinal).Replace(",", "%2C", StringComparison.Ordinal);
            var text = message.Replace("%", "%25", StringComparison.Ordinal).Replace("\r", "%0D", StringComparison.Ordinal).Replace("\n", "%0A", StringComparison.Ordinal);
            output.WriteLine($"::{(warning ? "warning" : "error")} file={file}::{text}");
        }
    }

    private static int Explain(PlaybookRepo repo, string id, TextWriter output)
    {
        output.WriteLine(Explainer.Explain(Valid(repo, id)));
        return 0;
    }

    private static int Try(PlaybookRepo repo, string id, string cwd, Dictionary<string, List<string>> options, TextWriter output) =>
        Simulator.Try(repo, Valid(repo, id), cwd, GetOne(options, "sample"), GetOne(options, "file"), GetMany(options, "given"), options.ContainsKey("json"), output, JsonOptions);

    private static int New(PlaybookRepo repo, string id, string? from, TextWriter output)
    {
        if (!PlaybookReader.IsValidId(id))
        {
            throw new CliException($"\"{id}\" isn't a valid playbook ID: use 1 to 50 lower-case words joined with hyphens, and don't use a reserved name.");
        }

        var source = from is null ? repo.Library.FirstOrDefault(p => p.Playbook is not null) : repo.Find(from);
        if (source is null)
        {
            throw new CliException(from is null ? "There's no playbook to copy." : $"There's no playbook called \"{from}\".");
        }

        if (source.Playbook is null)
        {
            throw new CliException($"{source.Path} has mistakes, so it can't be copied:\n  {string.Join("\n  ", source.Issues)}");
        }

        var path = Path.Combine(repo.Root, "playbooks", id + ".json");
        if (Path.Exists(path) || PlaybookRepo.IsSymlink(path))
        {
            throw new CliException($"playbooks/{id}.json already exists.");
        }

        var idRegex = new Regex($"(\"id\"\\s*:\\s*)\"{Regex.Escape(source.Id)}\"", RegexOptions.CultureInvariant);
        var json = idRegex.Replace(source.Json, m => $"{m.Groups[1].Value}\"{id}\"", count: 1);
        if (PlaybookRepo.ReadPlaybook($"playbooks/{id}.json", json).Issues.FirstOrDefault(i => !i.IsWarning) is { } problem)
        {
            throw new CliException(problem.ToString());
        }

        WriteTextSafe(path, json);
        output.WriteLine($"Created playbooks/{id}.json from {source.Id}. Edit it, then run: soar check");
        return 0;
    }

    private static int Review(PlaybookRepo repo, string baseRef, TextWriter output)
    {
        var start = Reviewer.MergeBase(repo.Root, baseRef);
        var changed = Reviewer.ChangedFiles(repo.Root, baseRef);
        output.Write(Reviewer.Review(repo, changed, p => Reviewer.FileAt(repo.Root, start, p), new PlaybookTester(repo.Root)));
        return 0;
    }

    private static int Bundle(PlaybookRepo repo, Dictionary<string, List<string>> options, TextWriter output)
    {
        var json = Bundler.Build(repo, Need(GetOne(options, "client"), "--client is missing."), Need(GetOne(options, "commit"), "--commit is missing."));
        var outPath = Need(GetOne(options, "out"), "--out is missing.");
        WriteTextSafe(outPath, json);
        output.WriteLine($"Wrote {outPath} ({json.Length} characters).");
        return 0;
    }

    private static int Catalog(string root, bool check, TextWriter output)
    {
        string fullRoot;
        try
        {
            fullRoot = Path.GetFullPath(root);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException($"Invalid repository path \"{root}\": {ex.Message}");
        }

        if (!Directory.Exists(fullRoot))
        {
            throw new CliException($"Repository folder not found: {fullRoot}");
        }

        var stale = 0;
        foreach (var (path, content) in Generated.Files())
        {
            var full = Path.Combine(fullRoot, path);
            if (PlaybookRepo.IsSymlink(full))
            {
                throw new CliException($"Refusing to read or write symlinked generated file: {path}");
            }

            if (File.Exists(full) && PlaybookRepo.TryReadTextSafe(full, out var existing, out _) && existing == content)
            {
                continue;
            }

            stale++;
            if (check)
            {
                output.WriteLine($"FAIL  {path} is out of date. Run: dotnet run --project tools/soar -- catalog");
                continue;
            }

            WriteTextSafe(full, content);
            output.WriteLine($"Wrote {path}");
        }

        if (stale == 0)
        {
            output.WriteLine("The generated files are current.");
        }

        return check && stale > 0 ? 1 : 0;
    }

    private static void WriteTextSafe(string path, string content)
    {
        try
        {
            var full = Path.GetFullPath(path);
            if (PlaybookRepo.IsSymlink(full))
            {
                throw new CliException($"Refusing to write through symlink: {path}");
            }

            if (Directory.Exists(full))
            {
                throw new CliException($"Output path is a directory: {path}");
            }

            if (Path.GetDirectoryName(full) is { Length: > 0 } dir)
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(full, content);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliException($"Couldn't write {path}: {ex.Message}");
        }
    }

    private static PlaybookDefinition Valid(PlaybookRepo repo, string id)
    {
        var file = repo.Find(id);
        if (file is null)
        {
            var near = PlaybookReader.Nearest(id, repo.All.Select(p => p.Id));
            throw new CliException($"There's no playbook called \"{id}\".{(near is null ? "" : $" Did you mean \"{near}\"?")}");
        }

        return file.Playbook ?? throw new CliException($"{file.Path} has mistakes:\n  {string.Join("\n  ", file.Issues)}");
    }

    internal static (string Command, string? Name, Dictionary<string, List<string>> Options) Parse(string[] args)
    {
        var options = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var words = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                words.Add(args[i]);
            }
            else if (args[i] is "--check" or "--json" or "--all")
            {
                var key = args[i][2..];
                options[key] = ["true"];
            }
            else if (args[i] is "--root" or "--sample" or "--file" or "--alert" or "--severity"
                or "--product" or "--tactic" or "--has" or "--tag" or "--given"
                or "--from" or "--base" or "--client" or "--commit" or "--out"
                && i + 1 < args.Length)
            {
                var key = args[i][2..];
                var value = args[++i];
                if (!options.TryGetValue(key, out var list))
                {
                    options[key] = [value];
                }
                else if (RepeatableOptions.Contains(key))
                {
                    list.Add(value);
                }
                else
                {
                    throw new CliException($"--{key} can only be given once.\n\n{Usage}");
                }
            }
            else
            {
                throw new CliException($"{args[i]} isn't an option, or has no value.\n\n{Usage}");
            }
        }

        return words.Count is 1 or 2 ? (words[0], words.ElementAtOrDefault(1), options) : throw new CliException(Usage);
    }

    private static string? GetOne(Dictionary<string, List<string>> options, string key) =>
        options.TryGetValue(key, out var list) && list.Count > 0 ? list[0] : null;

    private static List<string> GetMany(Dictionary<string, List<string>> options, string key) =>
        options.TryGetValue(key, out var list) ? list : [];

    internal static string? TryFindRoot(string startDirectory)
    {
        for (var dir = new DirectoryInfo(startDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
            {
                return dir.FullName;
            }
        }

        return null;
    }

    internal static string FindRoot(string startDirectory) =>
        TryFindRoot(startDirectory) ?? throw new CliException("Run this from inside the repository, or pass --root.");

    private static string Need(string? value, string problem) => string.IsNullOrWhiteSpace(value) ? throw new CliException($"{problem}\n\n{Usage}") : value;

    private static int Fail(string message, TextWriter error)
    {
        error.WriteLine(message);
        return 2;
    }
}
