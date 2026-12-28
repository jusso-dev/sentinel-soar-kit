using System.Collections.Concurrent;
using System.Net;
using Soar.Core.Actions;
using Soar.Core.Model;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>
/// One of Microsoft's services stops in the middle of a run and stays down: a sign-in that's refused from then on, or throttling
/// that outlasts every retry. End to end like <see cref="EndToEndTests"/>.
/// </summary>
public class OutageTests
{
    private const string Sentinel = "management.azure.com", Cards = "post.logic.example";

    public static TheoryData<string, string, HttpStatusCode> Outages()
    {
        var data = new TheoryData<string, string, HttpStatusCode>();
        foreach (var (fixture, playbook) in new[]
        {
            ("identity-high", PlaybookTypes.RespondUser), ("device-malware", PlaybookTypes.RespondDevice), ("phish-malicious", PlaybookTypes.RespondEmail),
            ("inbox-rule", PlaybookTypes.RespondInboxRule), ("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent), ("ioc-mixed", PlaybookTypes.RespondIoc),
        })
        {
            data.Add(fixture, playbook, HttpStatusCode.Unauthorized);
            data.Add(fixture, playbook, HttpStatusCode.TooManyRequests);
        }

        return data;
    }

    /// <summary>What the kit calls what <see cref="FakeMicrosoft"/> saw.</summary>
    private static readonly Dictionary<string, string> Actions = new()
    {
        ["disable"] = ActionNames.DisableUser, ["confirm"] = ActionNames.ConfirmCompromised, ["revoke"] = ActionNames.RevokeSessions,
        ["isolate"] = ActionNames.IsolateDevice, ["runAntiVirusScan"] = ActionNames.RunAvScan, ["collectInvestigationPackage"] = ActionNames.CollectPackage,
        ["block"] = ActionNames.BlockIndicator, ["softDelete"] = ActionNames.SoftDeleteEmail, ["ungrant"] = ActionNames.RevokeOAuthGrant,
        ["delete-rule"] = ActionNames.DeleteInboxRule,
    };

    /// <summary>The last run, or null when it failed: planning, or the comment, couldn't be done after every try.</summary>
    private static async Task<Run?> EndAsync(World world)
    {
        try
        {
            return (await world.FinishedAsync())[^1];
        }
        catch (Exception ex) when (ex is not (Xunit.Sdk.XunitException or TimeoutException))
        {
            return null;
        }
    }

    /// <summary>
    /// Nothing happens twice, whatever happened is reported and can be undone once the service is back, and if anything that
    /// should have been done wasn't, somebody hears of it wherever the kit can still reach them.
    /// </summary>
    [Theory]
    [MemberData(nameof(Outages))]
    public async Task A_service_can_go_down_at_any_moment(string fixture, string playbook, HttpStatusCode status)
    {
        Dictionary<string, int> calls;
        using (var world = new World(Trouble.None))
        {
            await world.RunAsync(fixture, playbook);
            calls = new(world.Microsoft.CallsTo);
        }

        var wrong = new ConcurrentQueue<string>();
        var cases = calls.SelectMany(c => Enumerable.Range(1, c.Value).Select(from => (host: c.Key, from))).ToList();
        Assert.InRange(cases.Count, 8, 200);
        await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (c, _) =>
        {
            using var world = new World(Trouble.None);
            var microsoft = world.Microsoft;
            microsoft.Down = (c.host, c.from, status);
            await world.PostAsync(fixture, playbook);
            var run = await EndAsync(world);
            var outcomes = run?.Outcomes ?? [];
            void Check(bool ok, string what)
            {
                if (!ok)
                {
                    wrong.Enqueue($"{what}: {c.host} down from call {c.from} ({microsoft.Failed}). Changes: {string.Join("; ", microsoft.Changes)}. Cards: {microsoft.Cards.Count}. "
                        + $"Outcomes: {(run is null ? "run failed" : string.Join("; ", outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status} {o.Result.ErrorCode} {o.Result.Message}")))}");
                }
            }

            Check(microsoft.Changes.Distinct().Count() == microsoft.Changes.Count, "Twice");
            Check(run is null || outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded) == microsoft.Changes.Count, "Not reported");
            Check(c.host == Sentinel || run is null || !microsoft.Comments.IsEmpty, "No comment");
            // A run fails when it can't work out what to do, or can't write a comment. If the first one is there, it says what was done.
            var missed = (run is null && microsoft.Comments.IsEmpty) || outcomes.Any(o => !ActionNames.NotAResponse.Contains(o.Step.ActionName) && (o.Result.Status == ActionStatus.Failed || o.Result.ErrorCode is GuardCodes.GuardError or GuardCodes.TimedOut));
            Check(c.host == Cards || !missed || !microsoft.Cards.IsEmpty, "Nobody told");

            // Without a comment, the card has to say everything that was done.
            var actions = microsoft.Changes.Select(ch => Actions[ch.Split(' ')[0]]).ToList();
            var cards = string.Concat(microsoft.Cards.Select(card => card.ToJsonString()));
            Check(c.host == Cards || !microsoft.Comments.IsEmpty || actions.All(a => cards.Contains(a, StringComparison.Ordinal)), "Done and not said");

            // Back up again. Undo finishes the job, for a run that failed too.
            microsoft.Down = null;
            var done = microsoft.Changes.ToList();
            await world.PostAsync(fixture, PlaybookTypes.RespondUndo);
            await EndAsync(world);
            var back = microsoft.Changes.Count - done.Count;
            Check(back == done.Count(d => World.IsUndoable(d) && !d.Contains("preston", StringComparison.Ordinal)),
                $"Undo did {string.Join("; ", microsoft.Changes.Skip(done.Count))}");
        });
        Assert.True(wrong.IsEmpty, $"{wrong.Count} wrong:\n{string.Join('\n', wrong.Take(12))}");
    }
}
