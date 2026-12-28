using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Soar.Clients.Defender;
using Soar.Clients.Graph;
using Soar.Clients.Http;
using Soar.Core.Approvals;
using Soar.Core.Enrichment;
using Soar.Core.Guards;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Testing;

namespace Soar.Clients.Tests;

/// <summary>
/// The real API clients behind the real guards, with every field of every reply taken out, blanked or given the wrong type,
/// one at a time. Whatever comes back, someone protected must never look like anybody else.
/// </summary>
public class DamagedReplyTests
{
    private const string Admin = DefaultProtectedRoles.GlobalAdministrator;
    private const string AdminsGroup = "9d9d9d9d-1111-2222-3333-444444444444";
    private const string NoPim = """{"error":{"code":"AadPremiumLicenseRequired"}}""";
    private const string None = """{"value":[]}""";

    private static readonly string User = $$"""{"id":"{{Kit.AliceId}}","userPrincipalName":"{{Kit.AliceUpn}}","accountEnabled":true,"displayName":"Alice"}""";
    private static readonly string ActiveAdmin = $$"""{"value":[{"@odata.type":"#microsoft.graph.directoryRole","roleTemplateId":"{{Admin}}"}]}""";

    private static readonly SoarOptions Config = new()
    {
        ProtectedIdentities = new() { GroupId = Kit.ProtectedGroupId, UpnPatterns = ["breakglass*@*"] },
        Approvals = new() { ApproverGroupId = Kit.ApproverGroupId },
        ProtectedDevices = new() { Devices = ["dc01.corp.contoso.com"] },
    };

    /// <summary>Why they're protected, and the replies that say so: the part of the URL that asks, and the answer.</summary>
    public static TheoryData<string, string[]> ProtectedPeople() => new()
    {
        { "an administrator", ["checkMemberGroups", None, "directoryRole", ActiveAdmin, "roleEligibilitySchedules", None] },
        { "an administrator in a tenant without PIM", ["checkMemberGroups", None, "directoryRole", ActiveAdmin, "roleEligibilitySchedules", NoPim] },
        { "someone who can become an administrator", ["checkMemberGroups", None, "directoryRole", None, "getMemberGroups", None,
            "roleEligibilitySchedules", $$"""{"value":[{"principalId":"{{Kit.AliceId}}","roleDefinitionId":"{{Admin}}"}]}"""] },
        { "someone who can become one through a group", ["checkMemberGroups", None, "directoryRole", None, "getMemberGroups", $$"""{"value":["{{AdminsGroup}}"]}""",
            "roleEligibilitySchedules", $$"""{"value":[{"principalId":"{{AdminsGroup}}","roleDefinitionId":"{{Admin}}"}]}"""] },
        { "a member of the protected group", ["checkMemberGroups", $$"""{"value":["{{Kit.ProtectedGroupId}}"]}""", "directoryRole", None, "roleEligibilitySchedules", None] },
        { "a break-glass account", ["checkMemberGroups", None, "directoryRole", None, "roleEligibilitySchedules", None,
            "users/", User.Replace(Kit.AliceUpn, Kit.BreakGlassUpn, StringComparison.Ordinal)] },
    };

    [Theory]
    [MemberData(nameof(ProtectedPeople))]
    public async Task Nobody_protected_looks_ordinary_when_a_reply_is_damaged(string who, string[] answers)
    {
        var replies = Replies([.. answers, "users/", User]);
        Assert.False((await CheckUserAsync(replies)).Allowed, who);

        var tried = 0;
        foreach (var (damage, damaged) in Damage(replies))
        {
            // A schedule whose principal is null belongs to nobody any more (GraphUserDirectory).
            if (damage.EndsWith("principalId = null", StringComparison.Ordinal))
            {
                continue;
            }

            tried++;
            Assert.False((await CheckUserAsync(damaged)).Allowed, $"{who}: {damage}");
        }

        Assert.True(tried >= 12, $"Only {tried} kinds of damage were tried.");
    }

    [Fact]
    public async Task An_ordinary_user_is_still_allowed() =>
        Assert.True((await CheckUserAsync(Replies(["checkMemberGroups", None, "directoryRole", None, "roleEligibilitySchedules", NoPim, "users/", User]))).Allowed);

    [Fact]
    public async Task Nobody_becomes_an_approver_when_a_reply_is_damaged()
    {
        foreach (var (damage, damaged) in Damage(Replies(["checkMemberGroups", $$"""{"value":["{{AdminsGroup}}"]}""", "users/", User])))
        {
            var validator = new ApprovalValidator(Directory(damaged), Options, NullLogger<ApprovalValidator>.Instance);
            Assert.False((await validator.ValidateAsync(new ApprovalDecision(true, Kit.AliceUpn), [], default)).Valid, damage);
        }
    }

    [Fact]
    public async Task A_device_on_the_protected_list_never_looks_ordinary_when_a_reply_is_damaged()
    {
        var replies = Replies(["machines/", $$"""{"id":"{{Kit.Workstation}}","computerDnsName":"dc01.corp.contoso.com","machineTags":["x"],"rbacGroupName":"Servers"}"""]);
        foreach (var (damage, damaged) in Damage(replies).Prepend(("nothing", replies)))
        {
            var guard = new ProtectedDeviceGuard(new DefenderClient(Http(damaged)), Options, NullLogger<ProtectedDeviceGuard>.Instance);
            Assert.False((await guard.CheckAsync(Kit.Workstation, default)).Allowed, damage);
        }
    }

    private const string Reported = "5f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f70";

    /// <summary>What's wrong with a mail somebody reported, and the replies that say so.</summary>
    public static TheoryData<string, string[]> BadMail() => new()
    {
        { "nothing", [] },
        { "a link to a known bad host", ["\"unlisted\"", """{"results":[{"Kind":"domain","Value":"evil.example"},{"Kind":"ip","Value":"203.0.113.9"}]}"""] },
        { "a known bad page on an ordinary host", ["\"unlisted\"", """{"results":[{"Kind":"domain","Value":"files.example"},{"Kind":"url","Value":"https://files.example/evil"}]}"""] },
        { "an attachment Defender flagged", ["\"unlisted\"", """{"results":[{"Kind":"flagged","Value":"no hash"}]}"""] },
        { "links that aren't listed yet", ["\"unlisted\"", """{"results":[{"Kind":"unlisted","Value":"links"}]}"""] },
        { "somebody clicked a flagged link", ["UrlClickEvents", """{"results":[{"AccountUpn":"","Url":"https://x.example/","ActionType":"ClickAllowed","ThreatTypes":"Phish"}]}"""] },
        { "failed authentication", ["EmailPostDeliveryEvents", Copies("fail")] },
    };

    private static string Copies(string auth) => $$"""
        {"results":[{"NetworkMessageId":"{{Reported}}","RecipientEmailAddress":"carol@contoso.com","SenderFromAddress":"newsletter@marketing.example","Subject":"Your account","ThreatTypes":"","LatestDeliveryLocation":"Inbox","Spf":"{{auth}}","Dkim":"{{auth}}","Dmarc":"{{auth}}","CompAuth":"{{auth}}","IsNearCopy":false}]}
        """;

    /// <summary>A clean report is closed without anybody looking at it, so nothing that's missing may read as clean.</summary>
    [Theory]
    [MemberData(nameof(BadMail))]
    public async Task Bad_mail_is_never_called_clean_when_a_reply_is_damaged(string what, string[] answers)
    {
        var replies = Replies([.. answers, "\"unlisted\"", """{"results":[{"Kind":"domain","Value":"marketing.example"}]}""", "EmailPostDeliveryEvents", Copies("pass"), "UrlClickEvents", """{"results":[]}"""]);
        Assert.Equal(what == "nothing", await IsCleanAsync(replies));
        if (what == "nothing")
        {
            return;
        }

        foreach (var (damage, damaged) in Damage(replies))
        {
            // A number is read as its text, so this is another link rather than a damaged one.
            if (!damage.EndsWith("Value = 7", StringComparison.Ordinal))
            {
                Assert.False(await IsCleanAsync(damaged), $"{what}: {damage}");
            }
        }
    }

    private static async Task<bool> IsCleanAsync(List<(string Url, JsonNode Answer)> replies)
    {
        var kit = new Kit();
        kit.ThreatIntel.Known.UnionWith(["evil.example", "https://files.example/evil"]);
        var enrichment = new EnrichmentService([new ThreatIntelEnrichmentSource(kit.ThreatIntel), new EmailEnrichmentSource(new GraphHuntingClient(Http(replies)), kit.ThreatIntel, kit.Options)],
            kit.Options, kit.Time, NullLogger<EnrichmentService>.Instance);
        var incident = await enrichment.EnrichAsync(Fixtures.Incident("phish-user-reported"), PlaybookTypes.RespondEmail, default);
        return kit.Decisions.Plan(incident, PlaybookTypes.RespondEmail).Labels.Contains(IncidentLabels.Clean);
    }

    /// <summary>"No consents", "no rules" and "no rows" are answers. A reply without the list isn't one.</summary>
    [Theory]
    [InlineData("{}")]
    [InlineData("""{"value":null,"results":null}""")]
    [InlineData("""{"value":[null],"results":[null]}""")]
    [InlineData("""{"value":["x"],"results":["x"]}""")]
    public async Task A_reply_without_its_list_is_an_error_and_not_an_empty_list(string reply)
    {
        var http = Http([("/", JsonNode.Parse(reply)!)]);
        await Assert.ThrowsAsync<ApiException>(() => new GraphHuntingClient(http).QueryAsync("T", TimeSpan.FromDays(1), default));
        await Assert.ThrowsAsync<ApiException>(() => new GraphMailboxRuleClient(http).ListInboxRulesAsync("u1", default));
        await Assert.ThrowsAsync<ApiException>(() => new GraphOAuthGrantClient(http).ListGrantsForClientAsync("sp1", default));
    }

    private static readonly TestOptionsMonitor<SoarOptions> Options = new(Config);

    private static GraphUserDirectory Directory(List<(string Url, JsonNode Answer)> replies) => new(Http(replies));

    private static Task<GuardResult> CheckUserAsync(List<(string Url, JsonNode Answer)> replies) =>
        new ProtectedIdentityGuard(Directory(replies), Options, NullLogger<ProtectedIdentityGuard>.Instance).CheckAsync(Kit.AliceId, default);

    private static List<(string Url, JsonNode Answer)> Replies(string[] pairs) =>
        [.. pairs.Chunk(2).Select(p => (p[0], JsonNode.Parse(p[1])!)).DistinctBy(p => p.Item1)];

    /// <summary>The same replies with one thing wrong, for each thing that can be.</summary>
    private static IEnumerable<(string What, List<(string Url, JsonNode Answer)> Replies)> Damage(List<(string Url, JsonNode Answer)> replies)
    {
        for (var i = 0; i < replies.Count; i++)
        {
            foreach (var path in Places(replies[i].Answer, []))
            {
                foreach (var how in new[] { "gone", "null", "7", "{}", "\"\"" })
                {
                    var answer = replies[i].Answer.DeepClone();
                    var parent = path[..^1].Aggregate(answer, (node, key) => key is int n ? node![n]! : node![(string)key]!);
                    if (parent is JsonObject o)
                    {
                        if (how == "gone") { o.Remove((string)path[^1]); } else { o[(string)path[^1]] = JsonNode.Parse(how); }
                    }
                    else if (how == "gone")
                    {
                        continue; // One fewer in a list is a different answer, not a damaged one.
                    }
                    else
                    {
                        parent[(int)path[^1]] = JsonNode.Parse(how);
                    }

                    var copy = replies.ToList();
                    copy[i] = (replies[i].Url, answer);
                    yield return ($"{replies[i].Url}: {string.Join('.', path)} = {how}", copy);
                }
            }
        }
    }

    private static IEnumerable<object[]> Places(JsonNode? node, object[] at) => node switch
    {
        JsonObject o => o.SelectMany(p => Places(p.Value, [.. at, p.Key]).Prepend([.. at, p.Key])),
        JsonArray a => a.SelectMany((x, n) => Places(x, [.. at, n]).Prepend([.. at, n])),
        _ => [],
    };

    private static HttpClient Http(List<(string Url, JsonNode Answer)> replies) => new(new Canned(replies)) { BaseAddress = new Uri("https://graph.microsoft.com/v1.0/") };

    private sealed class Canned(List<(string Url, JsonNode Answer)> replies) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // Every hunting query has the same address, so what it asks counts too.
            var body = request.Content is null ? "" : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!["query"]?.ToString();
            // The user itself matches every address about them, so it comes last.
            var (_, answer) = replies.OrderBy(r => r.Url == "users/").First(r => (request.RequestUri + body).Contains(r.Url, StringComparison.Ordinal));
            return new HttpResponseMessage(answer is JsonObject o && o.ContainsKey("error") ? HttpStatusCode.BadRequest : HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(answer.ToJsonString(), Encoding.UTF8, "application/json"),
            };
        }
    }
}
