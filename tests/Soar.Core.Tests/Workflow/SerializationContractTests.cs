using System.Text.Json;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// Everything that crosses a Durable boundary (orchestration input, activity inputs and outputs, external
/// events) must round-trip through System.Text.Json with any reasonable options. Found the hard way: the
/// Durable data converter doesn't use the worker's serializer settings.
/// </summary>
public class SerializationContractTests
{
    public static TheoryData<string> OptionSets => ["default", "web"];

    private static JsonSerializerOptions Options(string name) => name == "web" ? new(JsonSerializerDefaults.Web) : new();

    private static T RoundTrip<T>(T value, string options)
    {
        var json = JsonSerializer.Serialize(value, Options(options));
        return JsonSerializer.Deserialize<T>(json, Options(options))!;
    }

    [Theory]
    [MemberData(nameof(OptionSets))]
    public void Workflow_input_round_trips(string options)
    {
        var input = new WorkflowInput(Fixtures.Incident("phish-malicious"), PlaybookTypes.RespondEmail, "c1");
        var back = RoundTrip(input, options);

        Assert.Equal(IncidentSeverity.Medium, back.Incident.Severity);
        Assert.Equal(input.Incident.MailMessages, back.Incident.MailMessages, (a, b) =>
            a.NetworkMessageId == b.NetworkMessageId && a.Recipient == b.Recipient && a.Threats.SequenceEqual(b.Threats));
        Assert.Equal(input.Incident.Indicators, back.Incident.Indicators);
        Assert.Equal(input.Incident.IncidentArmId, back.Incident.IncidentArmId);
    }

    [Theory]
    [MemberData(nameof(OptionSets))]
    public void Plan_and_step_types_round_trip(string options)
    {
        var step = new PlannedStep(ActionNames.BlockIndicator, TargetKind.Indicator, "1.2.3.4", ActionMode.RequiresApproval, "r",
            new Dictionary<string, string> { ["indicatorType"] = "IpAddress" });
        var plan = new PlanResult(new ResponsePlan("respond-ioc", [step], ["n"]), SoarMode.ApprovalOnly, TimeSpan.FromMinutes(30));

        var back = RoundTrip(plan, options);

        Assert.Equal(SoarMode.ApprovalOnly, back.Mode);
        Assert.Equal(TimeSpan.FromMinutes(30), back.ApprovalTimeout);
        var s = Assert.Single(back.Plan.Steps);
        Assert.Equal((step.ActionName, step.TargetKind, step.TargetId, step.Mode), (s.ActionName, s.TargetKind, s.TargetId, s.Mode));
        Assert.Equal("IpAddress", s.Parameters!["indicatorType"]);
        // A run planned by an older release has no such property, and nothing in it was refused.
        Assert.Null(s.Refused);
        Assert.Equal(GuardResult.Deny(GuardCodes.Protected, "why"), RoundTrip(step with { Refused = GuardResult.Deny(GuardCodes.Protected, "why") }, options).Refused);
    }

    [Theory]
    [MemberData(nameof(OptionSets))]
    public void Results_approvals_and_write_back_round_trip(string options)
    {
        var step = new PlannedStep(ActionNames.DisableUser, TargetKind.User, Kit.AliceId, ActionMode.RequiresApproval, "r");
        Assert.Equal(ActionResult.Skipped("x", GuardCodes.Protected), RoundTrip(ActionResult.Skipped("x", GuardCodes.Protected), options));
        Assert.Equal(new ApprovalDecision(true, Kit.ApproverUpn, "ok"), RoundTrip(new ApprovalDecision(true, Kit.ApproverUpn, "ok"), options));
        Assert.Equal("2.1", RoundTrip(new ApprovalDecision(true, Kit.ApproverUpn) { CardId = "2.1" }, options).CardId);
        Assert.Equal(ApprovalCheck.Reject(GuardCodes.Denied, "no"), RoundTrip(ApprovalCheck.Reject(GuardCodes.Denied, "no"), options));

        var request = RoundTrip(new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.High, [step], [], TimeSpan.FromHours(4), "c"), options);
        Assert.Equal(IncidentSeverity.High, request.Severity);

        var wb = RoundTrip(new WriteBackInput(
            new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser, "c"),
            new ResponsePlan("respond-user", [step], []), SoarMode.Enforce,
            [new StepOutcome(step, ActionResult.Succeeded("ok", "x"), Kit.ApproverUpn)]), options);
        Assert.Equal(ActionStatus.Succeeded, Assert.Single(wb.Outcomes).Result.Status);

        var confirm = RoundTrip(new ConfirmInput(wb.Workflow, wb.Outcomes), options);
        Assert.Equal(("x", Kit.ApproverUpn), (Assert.Single(confirm.Submitted).Result.ExternalId, confirm.Submitted[0].ApprovedBy));
        // "Not known yet" has to come back as that, and in its place.
        IReadOnlyList<ActionResult?> results = [null, ActionResult.Failed("no", "not-applied")];
        Assert.Equal(results, RoundTrip(results, options));
    }

    [Fact]
    public void Enums_are_written_as_names()
    {
        var json = JsonSerializer.Serialize(new PlanResult(new ResponsePlan("p", [], []), SoarMode.DryRun, TimeSpan.Zero));
        Assert.Contains("\"DryRun\"", json, StringComparison.Ordinal);
    }
}
