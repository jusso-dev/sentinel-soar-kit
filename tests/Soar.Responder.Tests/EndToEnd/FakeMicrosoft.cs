using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>What can go wrong with Microsoft's side of a call.</summary>
[Flags]
public enum Trouble
{
    None = 0,

    /// <summary>The first call to each address gets a 429, and so does every seventh call after that.</summary>
    Throttled = 1,

    /// <summary>The first read of each address gets a 503.</summary>
    Flaky = 2,

    /// <summary>Answers take a while, and not the same while, so calls overtake each other.</summary>
    Slow = 4,

    /// <summary>A token works for ten calls. Later ones have to come with a newer token.</summary>
    ShortTokens = 8,

    All = Throttled | Flaky | Slow | ShortTokens,
}

/// <summary>
/// Graph, Defender, Sentinel, Log Analytics and the two Logic App workflows, as far as the kit uses them. It keeps state, so a
/// second "disable" is told apart from the first, and it hands out lists one item to a page.
/// </summary>
internal sealed class FakeMicrosoft(Trouble trouble) : HttpMessageHandler
{
    private const string Graph = "https://graph.microsoft.com/v1.0/";
    private readonly ConcurrentDictionary<string, int> _calls = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private int _total;
    private int _etag = 1;

    /// <summary>Every change that was carried out, for example <c>isolate 0123…</c>.</summary>
    public ConcurrentQueue<string> Changes { get; } = new();
    public ConcurrentQueue<string> Comments { get; } = new();
    public ConcurrentQueue<JsonNode> ApprovalCards { get; } = new();
    public ConcurrentQueue<JsonNode> Cards { get; } = new();
    public HashSet<string> Labels { get; } = new(StringComparer.OrdinalIgnoreCase);
    public ConcurrentDictionary<string, bool> Disabled { get; } = new(StringComparer.OrdinalIgnoreCase);
    public ConcurrentDictionary<string, string> MachineActions { get; } = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _comments = new(StringComparer.OrdinalIgnoreCase);
    public ConcurrentQueue<string> Unexpected { get; } = new();
    public int Refused;

    /// <summary>The device is switched off: Defender accepts an action and it stays pending.</summary>
    public bool DeviceOff { get; set; }

    /// <summary>Simulates the post-card workflow failing to post to Teams (502 TeamsPostFailed) while still sending email.</summary>
    public bool TeamsPostCardFails { get; set; }

    /// <summary>Optional VPN IP reported for Defender machines.</summary>
    public string? MachineIp { get; set; }

    /// <summary>When true, hunting queries return a clean user-reported mail with no threats.</summary>
    public bool CleanPhishReport { get; set; }

    /// <summary>Optional path substring that persistently returns 403 Forbidden (simulating a missing Entra/Defender app role).</summary>
    public string? ForbiddenPath { get; set; }

    /// <summary>Optional extra observables treated as Threat Intelligence hits.</summary>
    public List<string> ExtraTiHits { get; } = [];

    /// <summary>What's blocked, by ID.</summary>
    public ConcurrentDictionary<string, JsonNode> Blocks { get; } = new(StringComparer.Ordinal);

    /// <summary>The user's inbox rules and app consents, by ID.</summary>
    public ConcurrentDictionary<string, JsonNode> Rules { get; } = new(new[]
    {
        Entry("AQAAAJ5dZp8=", """{"displayName":"..","isEnabled":true,"conditions":{},"actions":{"forwardTo":[{"emailAddress":{"address":"x@evil.example"}}]}}"""),
        Entry("AQAAAJ5dZqA=", """{"displayName":"News","isEnabled":true,"conditions":{"senderContains":["news"]},"actions":{"markAsRead":true}}"""),
    }, StringComparer.Ordinal);

    public ConcurrentDictionary<string, JsonNode> Grants { get; } = new(new[]
    {
        Entry("grantAliceAbcdef", $$"""{"clientId":"sp-client","consentType":"Principal","principalId":"{{Kit.AliceId}}","resourceId":"sp-graph","scope":"Mail.Read offline_access"}"""),
        Entry("grantOtherAbcdef", """{"clientId":"sp-client","consentType":"Principal","principalId":"e0000000-0000-4000-8000-000000000009","resourceId":"sp-graph","scope":"Mail.Read"}"""),
    }, StringComparer.Ordinal);

    private static KeyValuePair<string, JsonNode> Entry(string id, string json)
    {
        var node = JsonNode.Parse(json)!;
        node["id"] = id;
        return new(id, node);
    }

    /// <summary>Carries out the change and then loses the answer, once, for the first change that starts with this.</summary>
    public string? LoseAnswerTo { get; set; }

    /// <summary>One call that goes wrong, by its number, and how: a status to answer with, or 0 to drop the connection before it's carried out.</summary>
    public (int Call, HttpStatusCode Status)? Fails { get; set; }
    public string? Failed { get; private set; }

    public ConcurrentDictionary<string, int> CallsTo { get; } = new(StringComparer.Ordinal);

    /// <summary>A service that stops answering properly at one of the calls to it, and doesn't come back until this is null again.</summary>
    public (string Host, int From, HttpStatusCode Status)? Down { get; set; }
    public int Calls => _total;

    /// <summary>How an analyst closes the incident as soon as the approval card is up. Null: nobody does.</summary>
    public string? ClosedAs { get; set; }

    /// <summary>The app dies when the first change that starts with this has been carried out, before it hears so.</summary>
    public string? DieAfter { get; set; }
    private readonly TaskCompletionSource _over = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Lets go of the call the app died in. The HTTP library waits 30 seconds for it otherwise.</summary>
    public void Finish() => _over.TrySetResult();

    public TaskCompletionSource Died { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public FakeCredential Credential { get; } = new((trouble & Trouble.ShortTokens) != 0 ? 10 : int.MaxValue);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var url = request.RequestUri!;
        var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken) is { Length: > 0 } text ? text : "null");
        var n = _calls.AddOrUpdate($"{request.Method} {url}", 1, (_, c) => c + 1);
        var total = Interlocked.Increment(ref _total);
        if ((trouble & Trouble.Slow) != 0)
        {
            await Task.Delay(total * 7 % 23, cancellationToken);
        }

        if (Fails is { } fails && fails.Call == total)
        {
            Failed = $"{request.Method} {url.Host}{url.AbsolutePath}";
            return fails.Status == 0 ? throw new HttpRequestException("The connection was closed.") : Later(request, fails.Status);
        }

        var toHost = CallsTo.AddOrUpdate(url.Host, 1, (_, c) => c + 1);
        if (Down is { } down && toHost >= down.From && url.Host == down.Host)
        {
            Failed ??= $"{request.Method} {url.Host}{url.AbsolutePath}";
            return Later(request, down.Status);
        }

        if (ForbiddenPath is { Length: > 0 } forbidden && url.AbsolutePath.Contains(forbidden, StringComparison.OrdinalIgnoreCase))
        {
            Failed ??= $"{request.Method} {url.Host}{url.AbsolutePath}";
            return Reply(request, HttpStatusCode.Forbidden, """{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}""");
        }

        if (!url.Host.EndsWith("logic.example", StringComparison.Ordinal) && !Credential.Accepts(request.Headers.Authorization?.Parameter))
        {
            Interlocked.Increment(ref Refused);
            return Reply(request, HttpStatusCode.Unauthorized, """{"error":{"code":"InvalidAuthenticationToken"}}""");
        }

        if ((trouble & Trouble.Throttled) != 0 && (n == 1 || total % 7 == 0))
        {
            return Later(request, HttpStatusCode.TooManyRequests);
        }

        if ((trouble & Trouble.Flaky) != 0 && request.Method == HttpMethod.Get && n == ((trouble & Trouble.Throttled) != 0 ? 2 : 1))
        {
            return Later(request, HttpStatusCode.ServiceUnavailable);
        }

        var before = Changes.Count;
        var (status, answer) = Answer(request.Method, url, Uri.UnescapeDataString(url.PathAndQuery), body, request);
        if (Changes.Count > before && Changes.LastOrDefault() is { } change)
        {
            if (DieAfter is { } last && change.StartsWith(last, StringComparison.Ordinal))
            {
                // The app stops here. Nothing it was doing goes any further.
                DieAfter = null;
                Died.SetResult();
                await _over.Task;
                throw new HttpRequestException("The app is gone.");
            }

            if (LoseAnswerTo is { } lost && change.StartsWith(lost, StringComparison.Ordinal))
            {
                LoseAnswerTo = null;
                throw new HttpRequestException("The connection was closed.");
            }
        }

        return Reply(request, status, answer);
    }

    private static HttpResponseMessage Later(HttpRequestMessage request, HttpStatusCode status)
    {
        var response = Reply(request, status, "{}");
        response.Headers.RetryAfter = new(TimeSpan.Zero);
        return response;
    }

    private static HttpResponseMessage Reply(HttpRequestMessage request, HttpStatusCode status, string body) =>
        new(status) { RequestMessage = request, Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private void Change(string what) => Changes.Enqueue(what);

    private (HttpStatusCode, string) Answer(HttpMethod method, Uri url, string path, JsonNode? body, HttpRequestMessage request)
    {
        lock (_gate)
        {
            return url.Host switch
            {
                "graph.microsoft.com" => AnswerGraph(method, path["/v1.0/".Length..], body),
                "api.security.microsoft.com" => AnswerDefender(method, path["/api/".Length..], body),
                "management.azure.com" => AnswerSentinel(method, path, body, request),
                "api.loganalytics.io" => (HttpStatusCode.OK, LogRows(body!["query"]!.ToString())),
                "approval.logic.example" => Accept(ApprovalCards, body!),
                "post.logic.example" => AnswerPostCard(body!),
                _ => Lost(method, path),
            };
        }
    }

    private (HttpStatusCode, string) AnswerPostCard(JsonNode body)
    {
        Cards.Enqueue(body);
        return TeamsPostCardFails
            ? (HttpStatusCode.BadGateway, """{"error":"TeamsPostFailed","message":"The Teams card was not posted."}""")
            : (HttpStatusCode.Accepted, "");
    }

    private static (HttpStatusCode, string) Accept(ConcurrentQueue<JsonNode> to, JsonNode body)
    {
        to.Enqueue(body);
        return (HttpStatusCode.Accepted, "");
    }

    private (HttpStatusCode, string) Lost(HttpMethod method, string path)
    {
        Unexpected.Enqueue($"{method} {path}");
        return (HttpStatusCode.NotFound, "{}");
    }

    // ----- Graph -----

    private static readonly Dictionary<string, (string Id, string Upn)> Users = new[]
    {
        (Kit.AliceId, Kit.AliceUpn), (Kit.ApproverId, Kit.ApproverUpn), ("d0000000-0000-4000-8000-000000000001", "carol@contoso.com"),
    }.SelectMany(u => new[] { (Key: u.Item1, u), (Key: u.Item2, u) }).ToDictionary(x => x.Key, x => x.u, StringComparer.OrdinalIgnoreCase);

    private (HttpStatusCode, string) AnswerGraph(HttpMethod method, string path, JsonNode? body)
    {
        var segments = path.Split('?')[0].Split('/');
        if (segments[0] == "users" && Users.TryGetValue(segments[1], out var user))
        {
            var rest = string.Join('/', segments.Skip(2));
            switch (rest)
            {
                case "" when method == HttpMethod.Get:
                    return Ok(new JsonObject
                    {
                        ["id"] = user.Id, ["userPrincipalName"] = user.Upn, ["displayName"] = user.Upn, ["accountEnabled"] = !Disabled.ContainsKey(user.Id),
                    });
                case "" when body!["accountEnabled"] is { } enabled:
                    Change($"{(enabled.GetValue<bool>() ? "enable" : "disable")} {user.Upn}");
                    _ = enabled.GetValue<bool>() ? Disabled.TryRemove(user.Id, out _) : Disabled.TryAdd(user.Id, true);
                    return (HttpStatusCode.NoContent, "");
                case "" when body!["passwordProfile"] is not null:
                    Change($"password {user.Upn}");
                    return (HttpStatusCode.NoContent, "");
                case "mailFolders/inbox/messageRules":
                    return Page(path, [.. Rules.Values.OrderBy(r => r["id"]!.ToString(), StringComparer.Ordinal).Select(r => r.DeepClone().AsObject())]);
                case var rule when rule.StartsWith("mailFolders/inbox/messageRules/", StringComparison.Ordinal) && method == HttpMethod.Delete:
                    return Remove(Rules, segments[^1], "delete-rule");
                case "revokeSignInSessions":
                    Change($"revoke {user.Upn}");
                    return (HttpStatusCode.OK, """{"value":true}""");
                case "checkMemberGroups":
                    return Ok(List(body!["groupIds"]!.AsArray().Select(g => g!.ToString()).Where(g => g == Kit.ApproverGroupId && user.Id == Kit.ApproverId).Select(g => (JsonNode)g)));
                case "getMemberGroups":
                    return Ok(List(["70000000-0000-4000-8000-000000000001"]));
                case "transitiveMemberOf/microsoft.graph.directoryRole":
                    return Page(path, [Role("11111111-0000-4000-8000-000000000001"), Role("11111111-0000-4000-8000-000000000002"), Role("11111111-0000-4000-8000-000000000003")]);
            }
        }

        return segments switch
        {
            ["users", _] when method == HttpMethod.Get => (HttpStatusCode.NotFound, """{"error":{"code":"Request_ResourceNotFound"}}"""),
            [var sp] when sp.StartsWith("servicePrincipals(appId=", StringComparison.Ordinal) =>
                (HttpStatusCode.OK, """{"id":"sp-client","appId":"7a7a7a7a-1111-2222-3333-444444444444","displayName":"Mail Helper Pro"}"""),
            ["oauth2PermissionGrants"] when method == HttpMethod.Get => Page(path, [.. Grants.Values.OrderBy(g => g["id"]!.ToString(), StringComparer.Ordinal).Select(g => g.DeepClone().AsObject())]),
            ["oauth2PermissionGrants"] => Regrant(body!),
            ["oauth2PermissionGrants", var grant] when method == HttpMethod.Delete => Remove(Grants, grant, "ungrant"),
            ["roleManagement", "directory", "roleEligibilitySchedules"] => Page(path,
                [.. Enumerable.Range(1, 3).Select(i => new JsonObject { ["principalId"] = $"e0000000-0000-4000-8000-00000000000{i}", ["roleDefinitionId"] = "62e90394-69f5-4237-9190-012177145e10" })]),
            ["identityProtection", "riskyUsers", "confirmCompromised"] => DecideRisk(body!, "confirm", "confirmedCompromised"),
            ["identityProtection", "riskyUsers", "dismiss"] => DecideRisk(body!, "dismiss", "dismissed"),
            ["identityProtection", "riskyUsers", var who] => Ok(new JsonObject { ["riskLevel"] = "high", ["riskState"] = RiskStates.GetValueOrDefault(who, "atRisk") }),
            ["identityProtection", "riskDetections"] => Page(path, [Risk("unfamiliarFeatures"), Risk("anonymizedIPAddress")]),
            ["security", "runHuntingQuery"] => (HttpStatusCode.OK, HuntingRows(body!["query"]!.ToString())),
            ["security", "collaboration", "analyzedEmails", "remediate"] => Done(
                $"{body!["action"]} {string.Join(',', body["analyzedEmails"]!.AsArray().Select(e => e!["recipientEmailAddress"]!.ToString()).Order(StringComparer.Ordinal))}", HttpStatusCode.Accepted),
            _ => Lost(method, path),
        };

        static JsonObject Role(string id) => new() { ["roleTemplateId"] = id };
        static JsonObject Risk(string type) => new() { ["riskEventType"] = type, ["riskLevel"] = "high", ["riskState"] = "atRisk", ["detectedDateTime"] = "2026-11-17T00:00:00Z" };
    }

    /// <summary>What was last decided about a user's risk, by object ID.</summary>
    public ConcurrentDictionary<string, string> RiskStates { get; } = new(StringComparer.OrdinalIgnoreCase);

    private (HttpStatusCode, string) DecideRisk(JsonNode body, string verb, string state)
    {
        var id = body["userIds"]![0]!.ToString();
        RiskStates[id] = state;
        return Done($"{verb} {Users[id].Upn}", HttpStatusCode.NoContent);
    }

    private (HttpStatusCode, string) Remove(ConcurrentDictionary<string, JsonNode> from, string id, string verb) =>
        from.TryRemove(id, out _) ? Done($"{verb} {id}", HttpStatusCode.NoContent) : (HttpStatusCode.NotFound, "{}");

    private (HttpStatusCode, string) Regrant(JsonNode body)
    {
        if (Grants.Values.Any(g => g["principalId"]!.ToString() == body["principalId"]!.ToString()))
        {
            return (HttpStatusCode.Conflict, """{"error":{"code":"Request_MultipleObjectsWithSameKeyValue","message":"Permission entry already exists."}}""");
        }

        body["id"] = "grantAgainAbcdef";
        Grants["grantAgainAbcdef"] = body.DeepClone();
        Change("regrant grantAliceAbcdef");
        return (HttpStatusCode.Created, body.ToJsonString());
    }

    private (HttpStatusCode, string) Done(string change, HttpStatusCode status)
    {
        Change(change);
        return (status, "");
    }

    private static (HttpStatusCode, string) Ok(JsonNode node) => (HttpStatusCode.OK, node.ToJsonString());

    private static JsonObject List(IEnumerable<JsonNode> items) => new() { ["value"] = new JsonArray([.. items]) };

    /// <summary>One item to a page, with a link to the next.</summary>
    private static (HttpStatusCode, string) Page(string path, JsonObject[] items)
    {
        var at = path.IndexOf("$skiptoken=", StringComparison.Ordinal) is var i and >= 0 ? int.Parse(path[(i + 11)..], CultureInfo.InvariantCulture) : 0;
        if (items.Length == 0)
        {
            return Ok(List([]));
        }

        var page = List([items[at]]);
        if (at + 1 < items.Length)
        {
            page["@odata.nextLink"] = $"{Graph}{path.Split('?')[0]}?$skiptoken={at + 1}";
        }

        return Ok(page);
    }

    private string HuntingRows(string query)
    {
        if (CleanPhishReport)
        {
            const string CleanId = "5f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f70";
            JsonObject[] clean = query.Contains("\"unlisted\"", StringComparison.Ordinal)
                ? [
                    new() { ["Kind"] = "domain", ["Value"] = "fresh-lookalike.example" },
                    new() { ["Kind"] = "url", ["Value"] = "https://fresh-lookalike.example/login" },
                    new() { ["Kind"] = "ip", ["Value"] = "203.0.113.99" },
                ]
                : query.Contains("EmailPostDeliveryEvents", StringComparison.Ordinal) ? [new()
                {
                    ["NetworkMessageId"] = CleanId, ["RecipientEmailAddress"] = "carol@contoso.com", ["SenderFromAddress"] = "newsletter@marketing.example",
                    ["Subject"] = "Your account", ["ThreatTypes"] = "", ["LatestDeliveryLocation"] = "Inbox/folder",
                    ["Spf"] = "pass", ["Dkim"] = "pass", ["Dmarc"] = "pass", ["CompAuth"] = "pass",
                    ["IsNearCopy"] = false, ["SameSenderAndSubject"] = true,
                }]
                : [];
            return new JsonObject { ["results"] = new JsonArray(clean) }.ToJsonString();
        }

        const string Id = "73ca4154-58d8-43d0-a890-08dc18c52e6d";
        static JsonObject Copy(string to, string folder = "Inbox/folder") => new()
        {
            ["NetworkMessageId"] = Id, ["RecipientEmailAddress"] = to, ["SenderFromAddress"] = "billing@evil-invoices.example", ["Subject"] = "Overdue invoice",
            ["ThreatTypes"] = "Phish", ["LatestDeliveryLocation"] = folder, ["IsNearCopy"] = false, ["SameSenderAndSubject"] = true,
        };
        JsonObject[] rows = query.Contains("\"unlisted\"", StringComparison.Ordinal) ? [new() { ["Kind"] = "domain", ["Value"] = "evil-invoices.example" }]
            : query.Contains("EmailPostDeliveryEvents", StringComparison.Ordinal) ? [Copy("hannah.jarvis@contoso.com", "Junk folder"), Copy("carol@contoso.com")]
            : query.Contains("UrlClickEvents", StringComparison.Ordinal) ? [new()
            {
                ["AccountUpn"] = "carol@contoso.com", ["Url"] = "https://evil-invoices.example/pay", ["ActionType"] = "ClickAllowed", ["ThreatTypes"] = "Phish",
                ["Timestamp"] = "2026-11-17T00:10:00Z", ["NetworkMessageId"] = Id,
            }]
            : [];
        return new JsonObject { ["results"] = new JsonArray(rows) }.ToJsonString();
    }

    // ----- Defender -----

    private (HttpStatusCode, string) AnswerDefender(HttpMethod method, string path, JsonNode? body)
    {
        var segments = path.Split('?')[0].Split('/');

        // Defender's names are case-sensitive (learn.microsoft.com/defender-endpoint/api/common-errors).
        if (method == HttpMethod.Post && segments[0] is "machines" or "machineactions" && body is not null && body["Comment"] is null)
        {
            return (HttpStatusCode.BadRequest, """{"error":{"code":"MissingRequiredParameter","message":"Parameter Comment is missing."}}""");
        }

        switch (segments)
        {
            case ["machines", var id]:
                var m = new JsonObject { ["id"] = id, ["computerDnsName"] = "ws-0042.corp.contoso.com", ["machineTags"] = new JsonArray(), ["rbacGroupName"] = "Workstations", ["riskScore"] = "High" };
                if (MachineIp is not null)
                {
                    m["lastIpAddress"] = MachineIp;
                    m["ipAddresses"] = new JsonArray(new JsonObject { ["ipAddress"] = MachineIp, ["operationalStatus"] = "Up" });
                }

                return Ok(m);
            // Defender takes one of a kind at a time.
            case ["machines", _, var again] when MachineActions.GetValueOrDefault(again) == "Pending":
                return (HttpStatusCode.BadRequest, """{"error":{"code":"BadRequest","message":"Action is already in progress"}}""");
            case ["machines", _, "unisolate"] when DeviceOff && MachineActions.GetValueOrDefault("isolate") == "Pending":
                return (HttpStatusCode.BadRequest, """{"error":{"code":"BadRequest","message":"Action is already in progress"}}""");
            case ["machines", var machine, var verb]:
                Change($"{verb} {machine[..4]}");
                MachineActions[verb] = "Pending";
                _comments[verb] = body!["Comment"]!.ToString();
                return (HttpStatusCode.Created, new JsonObject { ["id"] = verb, ["status"] = "Pending" }.ToJsonString());
            case ["machineactions"]:
                // The kit asks for one type at a time, by Defender's name for it.
                var type = path.Split("type eq '")[1].Split('\'')[0];
                return Ok(List(MachineActions.Where(a => (a.Value == "Pending" || !path.Contains("status eq", StringComparison.Ordinal)) && a.Key.Equals(type, StringComparison.OrdinalIgnoreCase))
                    .Select(a => (JsonNode)new JsonObject { ["id"] = a.Key, ["status"] = a.Value, ["requestorComment"] = _comments[a.Key] })));
            case ["machineactions", var action]:
                if (!DeviceOff && MachineActions[action] == "Pending")
                {
                    MachineActions[action] = "Succeeded";
                }

                return Ok(new JsonObject { ["id"] = action, ["status"] = MachineActions[action] });
            case ["machineactions", var pending, "cancel"] when MachineActions[pending] == "Pending":
                Change($"cancel {pending}");
                MachineActions[pending] = "Cancelled";
                return Ok(new JsonObject { ["id"] = pending, ["status"] = "Cancelled" });
            case ["indicators", var id] when method == HttpMethod.Delete:
                return Blocks.TryRemove(id, out var gone)
                    ? Done($"unblock {gone["indicatorValue"]}", HttpStatusCode.NoContent)
                    : (HttpStatusCode.NotFound, """{"error":{"code":"ResourceNotFound","message":"The indicator was not found"}}""");
            case ["indicators"] when method == HttpMethod.Get:
                return Ok(List(Blocks.Values.Where(b => path.Contains($"'{b["indicatorValue"]}'", StringComparison.Ordinal)).Select(b => b.DeepClone())));
            case ["indicators"]:
                // One entry for each value. Sending it again replaces it.
                var block = body!.DeepClone();
                block["id"] = Blocks.Values.FirstOrDefault(b => b["indicatorValue"]!.ToString() == block["indicatorValue"]!.ToString())?["id"]?.ToString() ?? $"{995 + Blocks.Count}";
                Blocks[block["id"]!.ToString()] = block;
                Change($"block {block["indicatorValue"]}");
                return Ok(block);
            default:
                return Lost(method, path);
        }
    }

    // ----- Sentinel -----

    private (HttpStatusCode, string) AnswerSentinel(HttpMethod method, string path, JsonNode? body, HttpRequestMessage request)
    {
        if (path.Contains("/comments/", StringComparison.Ordinal))
        {
            Comments.Enqueue(body!["properties"]!["message"]!.ToString());
            return (HttpStatusCode.Created, "{}");
        }

        if (path.Contains("/tasks/", StringComparison.Ordinal))
        {
            return Done($"task {body!["properties"]!["title"]}", HttpStatusCode.Created);
        }

        if (method == HttpMethod.Put)
        {
            var sent = body!["etag"]?.ToString() ?? string.Join("", request.Headers.IfMatch);
            if (!sent.Contains($"e{_etag}", StringComparison.Ordinal))
            {
                return (HttpStatusCode.PreconditionFailed, "{}");
            }

            _etag++;
            Labels.UnionWith(body["properties"]!["labels"]?.AsArray().Select(l => l!["labelName"]!.ToString()) ?? []);
            return (HttpStatusCode.OK, "{}");
        }

        var closed = ClosedAs is not null && !ApprovalCards.IsEmpty;
        return Ok(new JsonObject
        {
            ["etag"] = $"\"e{_etag}\"",
            ["properties"] = new JsonObject
            {
                ["title"] = "T", ["severity"] = "High", ["status"] = closed ? "Closed" : "New", ["classification"] = closed ? ClosedAs : null, ["additionalData"] = new JsonObject { ["alertsCount"] = 1 },
                ["labels"] = new JsonArray([.. Labels.Select(l => (JsonNode)new JsonObject { ["labelName"] = l, ["labelType"] = "User" })]),
            },
        });
    }

    private string LogRows(string query)
    {
        // Threat intelligence knows the file and the phishing link. Nothing else is asked for one column.
        var known = query.Contains("ObservableValue", StringComparison.Ordinal);
        string[] hits = ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "https://evil-invoices.example/pay", "198.51.100.23", "bad.example", .. ExtraTiHits];
        return new JsonObject
        {
            ["tables"] = new JsonArray(new JsonObject
            {
                ["name"] = "PrimaryResult",
                ["columns"] = new JsonArray(new JsonObject { ["name"] = known ? "ObservableValue" : "IncidentName", ["type"] = "string" }),
                ["rows"] = new JsonArray([.. (known ? hits : []).Select(h => (JsonNode)new JsonArray(h))]),
            }),
        }.ToJsonString();
    }
}

/// <summary>Hands out a token until it's nearly used up, then the next one, as Azure.Identity does near a token's expiry.</summary>
internal sealed class FakeCredential(int callsPerToken) : TokenCredential
{
    private int _asked;

    public bool Accepts(string? token) =>
        token?.Split('-') is ["token", var n] && int.Parse(n, CultureInfo.InvariantCulture) >= (Volatile.Read(ref _asked) / callsPerToken) - 15;

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        new($"token-{(Interlocked.Increment(ref _asked) - 1) / callsPerToken}", DateTimeOffset.UtcNow.AddHours(1));

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        ValueTask.FromResult(GetToken(requestContext, cancellationToken));
}
