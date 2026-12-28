using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Soar.Clients.Defender;
using Soar.Clients.Graph;
using Soar.Core.Approvals;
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
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // The user itself matches every address about them, so it comes last.
            var (_, answer) = replies.OrderBy(r => r.Url == "users/").First(r => request.RequestUri!.ToString().Contains(r.Url, StringComparison.Ordinal));
            return Task.FromResult(new HttpResponseMessage(answer is JsonObject o && o.ContainsKey("error") ? HttpStatusCode.BadRequest : HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(answer.ToJsonString(), Encoding.UTF8, "application/json"),
            });
        }
    }
}
