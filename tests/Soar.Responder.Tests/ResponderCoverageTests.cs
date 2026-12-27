using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.DurableTask.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Soar.Core.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.Reports;
using Soar.Core.Security;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Responder.Activities;
using Soar.Responder.Intake;
using Soar.Responder.Local;
using Soar.Responder.Orchestrations;
using Soar.Responder.Timers;
using Soar.Responder.Triggers;
using Soar.Testing;

namespace Soar.Responder.Tests;

/// <summary>Covers the responder's thin adapters: timer, activities, local dev helpers, and trigger paths.</summary>
public sealed class ResponderCoverageTests : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory("soar-resp-").FullName;

    [Fact]
    public async Task Folder_playbook_source_loads_valid_playbooks_ignores_catalog_and_records_invalid_files()
    {
        File.WriteAllText(Path.Combine(_tempDir, "catalog.json"), """{ "not": "a playbook" }""");
        File.WriteAllText(Path.Combine(_tempDir, "good.json"), """
            { "id": "good", "name": "Good", "description": "D", "owner": "O",
              "trigger": { "alertNameContains": ["travel"] },
              "steps": [ { "do": "revoke-sessions" } ] }
            """);
        File.WriteAllText(Path.Combine(_tempDir, "broken.json"), """{ "id": "broken", "steps": [] }""");

        var source = new FolderPlaybookSource(_tempDir, NullLogger<FolderPlaybookSource>.Instance);
        var set = await source.GetAsync(default);

        Assert.Equal("local", set.Commit);
        var loaded = Assert.Single(set.Playbooks);
        Assert.Equal(("good", SoarMode.Enforce), (loaded.Definition.Id, loaded.Mode));
        Assert.Contains("broken.json", Assert.Single(set.Rejected), StringComparison.Ordinal);

        var missing = new FolderPlaybookSource(Path.Combine(_tempDir, "does-not-exist"), NullLogger<FolderPlaybookSource>.Instance);
        await Assert.ThrowsAsync<PlaybooksUnavailableException>(() => missing.GetAsync(default));
    }

    [Fact]
    public async Task Offline_clients_register_and_handle_every_interface_locally()
    {
        var kit = new Kit();
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<OfflineClients>>(NullLogger<OfflineClients>.Instance);
        services.AddSingleton<IOptionsMonitor<SoarOptions>>(kit.Options);
        OfflineClients.Register(services);
        using var provider = services.BuildServiceProvider();

        var offline = provider.GetRequiredService<OfflineClients>();
        Assert.Same(offline, provider.GetRequiredService<IUserDirectory>());
        Assert.Same(offline, provider.GetRequiredService<IIdentityResponseClient>());
        Assert.Same(offline, provider.GetRequiredService<IDefenderClient>());
        Assert.Same(offline, provider.GetRequiredService<IEmailRemediationClient>());
        Assert.Same(offline, provider.GetRequiredService<IIncidentWriter>());
        Assert.Same(offline, provider.GetRequiredService<IThreatIntelLookup>());
        Assert.Same(offline, provider.GetRequiredService<IApprovalRequester>());
        Assert.Same(offline, provider.GetRequiredService<IUserProfileClient>());
        Assert.Same(offline, provider.GetRequiredService<IMailboxRuleClient>());
        Assert.Same(offline, provider.GetRequiredService<IOAuthGrantClient>());
        Assert.Same(offline, provider.GetRequiredService<IHuntingClient>());
        Assert.Same(offline, provider.GetRequiredService<ISentinelLogsClient>());
        Assert.Same(offline, provider.GetRequiredService<INotificationClient>());

        Assert.Equal("alice@offline.local", (await offline.GetUserAsync("alice", default))!.UserPrincipalName);
        Assert.Equal("alice@contoso.com", (await offline.GetUserAsync("alice@contoso.com", default))!.UserPrincipalName);
        Assert.True(await offline.IsMemberOfGroupAsync("approver-1", Kit.ApproverGroupId, default));
        Assert.True(await offline.IsMemberOfGroupAsync("protected-1", Kit.ProtectedGroupId, default));
        Assert.False(await offline.IsMemberOfGroupAsync("alice", Kit.ProtectedGroupId, default));
        Assert.False(await offline.IsMemberOfGroupAsync("approver-1", "other-group", default));
        Assert.Empty(await offline.GetDirectoryRoleTemplateIdsAsync("alice", default));

        await offline.RevokeSignInSessionsAsync("alice", default);
        await offline.SetAccountEnabledAsync("alice", false, default);
        await offline.ConfirmCompromisedAsync("alice", default);
        await offline.DismissRiskAsync("alice", default);
        await offline.SetForceChangePasswordAsync("alice", true, default);

        Assert.Equal("Finance", (await offline.GetProfileAsync("alice", default))!.Department);
        Assert.Equal("medium", await offline.GetRiskLevelAsync("alice", default));
        Assert.Equal(2, (await offline.ListInboxRulesAsync("alice", default)).Count);
        Assert.Equal("Newsletters", await offline.GetFolderNameAsync("alice", "f1", default));
        await offline.DeleteInboxRuleAsync("alice", "r1", default);

        var sp = await offline.GetServicePrincipalByAppIdAsync("app-1", default);
        Assert.NotNull(sp);
        var grants = await offline.ListGrantsForClientAsync(sp!.Id, default);
        Assert.Equal(2, grants.Count);
        await offline.DeleteGrantAsync(grants[0].Id, default);
        Assert.Equal("offline-recreated", await offline.CreateGrantAsync(grants[0], default));

        Assert.Empty(await offline.QueryAsync("a\nb\nc\nd\nSigninLogs | count", TimeSpan.FromHours(1), default));
        await offline.PostCardAsync(new JsonObject { ["body"] = new JsonArray(new JsonObject { ["text"] = "Hi" }) }, true, new CardEmail(["soc@contoso.com"], "s", "<p>x</p>"), default);
        Assert.Null(await offline.CloseAsync(Kit.IncidentArmId, IncidentClassification.BenignPositive, "c", new AssessedIncident(1, IncidentSeverity.Low), default));

        Assert.Equal("offline-device", (await offline.GetMachineAsync(Kit.Workstation, default))!.ComputerDnsName);
        Assert.False(await offline.HasPendingMachineActionAsync(Kit.Workstation, MachineActionTypes.Isolate, default));
        Assert.Equal("Pending", (await offline.IsolateAsync(Kit.Workstation, IsolationType.Full, "c", default)).Status);
        Assert.Equal("Pending", (await offline.UnisolateAsync(Kit.Workstation, "c", default)).Status);
        Assert.Equal("Pending", (await offline.RunAntiVirusScanAsync(Kit.Workstation, "c", default)).Status);
        Assert.Equal("Pending", (await offline.CollectInvestigationPackageAsync(Kit.Workstation, "c", default)).Status);
        Assert.Equal("Pending", (await offline.RestrictCodeExecutionAsync(Kit.Workstation, "c", default)).Status);
        Assert.Equal("Pending", (await offline.UnrestrictCodeExecutionAsync(Kit.Workstation, "c", default)).Status);
        Assert.Equal("Pending", (await offline.StopAndQuarantineFileAsync(Kit.Workstation, "a", "c", default)).Status);

        Assert.Null(await offline.FindIndicatorAsync(IndicatorType.IpAddress, "198.51.100.1", default));
        var indicatorId = await offline.SubmitIndicatorAsync(new IndicatorSubmission(IndicatorType.IpAddress, "198.51.100.1", "t", "d", DateTimeOffset.UtcNow.AddDays(1), false), default);
        Assert.StartsWith("offline-", indicatorId, StringComparison.Ordinal);
        await offline.DeleteIndicatorAsync(indicatorId, default);

        Assert.Null(await offline.RemediateAsync("m1", ["alice@contoso.com"], EmailRemediationAction.SoftDelete, "d", "desc", default));
        await offline.AddCommentAsync(Kit.IncidentArmId, "hi", default);
        await offline.AddLabelsAsync(Kit.IncidentArmId, ["soar-ok"], default);
        await offline.AddTaskAsync(Kit.IncidentArmId, Guid.NewGuid(), "t", "d", default);
        await offline.SetSeverityAsync(Kit.IncidentArmId, IncidentSeverity.High, default);
        Assert.True(await offline.AssignIfUnownedAsync(Kit.IncidentArmId, new DirectoryUser("id", "a@contoso.com", true), default));

        var matches = await offline.FindMatchesAsync(["evil.example", "198.51.100.9", "clean.example"], default);
        Assert.Contains("evil.example", matches);
        Assert.Contains("198.51.100.9", matches);
        Assert.DoesNotContain("clean.example", matches);

        await offline.RequestAsync(new ApprovalRequest("i", Kit.IncidentArmId, "t", IncidentSeverity.High, [], [], TimeSpan.FromMinutes(30), "c"), new JsonObject(), default);
    }

    [Fact]
    public async Task Weekly_report_timer_runs_report_service_with_context_cancellation()
    {
        var kit = new Kit();
        kit.Config.QuickWins[QuickWins.WeeklyReport] = true;
        var reportService = new WeeklyReportService(kit.SentinelLogs, kit.Notifications, kit.Options, kit.Time, NullLogger<WeeklyReportService>.Instance);
        var timer = new WeeklyReportTimer(reportService);

        using var cts = new CancellationTokenSource();
        var context = Substitute.For<FunctionContext>();
        context.CancellationToken.Returns(cts.Token);

        await timer.Run(new TimerInfo(), context);
        Assert.Single(kit.Notifications.Posted);

        // Null context falls back to CancellationToken.None without throwing.
        await timer.Run(new TimerInfo(), null!);
        Assert.Equal(2, kit.Notifications.Posted.Count);
    }

    [Fact]
    public async Task Soar_activities_delegate_to_workflow_services_and_approval_validator()
    {
        var kit = new Kit();
        var activities = new SoarActivities(kit.Workflow, kit.Approvals);
        var context = Substitute.For<FunctionContext>();
        context.CancellationToken.Returns(CancellationToken.None);

        var incident = Fixtures.Incident("identity-high");
        var workflowInput = new WorkflowInput(incident, PlaybookTypes.RespondUser, "c1");
        var plan = await activities.PlanActivity(workflowInput, context);
        Assert.NotEmpty(plan.Plan.Steps);

        var autoStep = plan.Plan.Steps.First(s => s.Mode == ActionMode.Auto);
        var stepResult = await activities.RunStepActivity(new RunStepInput(workflowInput, autoStep, null), context);
        Assert.Equal(ActionStatus.Succeeded, stepResult.Status);

        var approvalStep = plan.Plan.Steps.First(s => s.Mode == ActionMode.RequiresApproval);
        await activities.RequestApprovalActivity(new ApprovalRequest("inst", incident.IncidentArmId, incident.Title, incident.Severity, [approvalStep], [], TimeSpan.FromMinutes(30), "c1"), context);
        Assert.Single(kit.ApprovalRequester.Requests);

        var check = await activities.ValidateApprovalActivity(new ValidateApprovalInput(new ApprovalDecision(true, Kit.ApproverUpn), [approvalStep]), context);
        Assert.True(check.Valid);

        await activities.AuditNotRunActivity(new WriteBackInput(workflowInput, plan.Plan, SoarMode.Enforce, [new Soar.Core.Reporting.StepOutcome(approvalStep, Soar.Core.Model.ActionResult.Skipped("denied", GuardCodes.Denied))]), context);
        await activities.WriteBackActivity(new WriteBackInput(workflowInput, plan.Plan, SoarMode.Enforce, [new Soar.Core.Reporting.StepOutcome(autoStep, stepResult)]), context);
        Assert.NotEmpty(kit.Incidents.Comments);
    }

    [Fact]
    public async Task Triggers_handle_happy_paths_bad_json_and_oversized_incident_bodies()
    {
        var kit = new Kit();
        var services = new ServiceCollection()
            .AddSingleton<IOptionsMonitor<SoarOptions>>(kit.Options)
            .AddSingleton<CallerAuthorizer>()
            .AddSingleton(kit.JsonPlaybooks)
            .AddSingleton<IAlertLedger>(kit.Ledger)
            .AddSingleton<IHostEnvironment>(new Env(Environments.Production))
            .AddSingleton<ILogger<IncidentIntake>>(NullLogger<IncidentIntake>.Instance)
            .BuildServiceProvider();

        var validCaller = Convert.ToBase64String(Encoding.UTF8.GetBytes($$"""
            { "claims": [
              { "typ": "http://schemas.microsoft.com/identity/claims/tenantid", "val": "{{Kit.TenantId}}" },
              { "typ": "appid", "val": "{{Kit.LogicAppId}}" },
              { "typ": "roles", "val": "Responder.Invoke" }
            ] }
            """));

        var client = Substitute.For<DurableTaskClient>("test");
        client.GetInstanceAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((OrchestrationMetadata?)null);

        // Happy incident intake -> 202
        var okCtx = new DefaultHttpContext();
        okCtx.Request.Headers[CallerAuthorizer.PrincipalHeader] = validCaller;
        okCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(Fixtures.Json("identity-high")));
        var okResult = Assert.IsType<ObjectResult>(await new IncidentHttpTrigger(services).Run(okCtx.Request, PlaybookTypes.Notify, client));
        Assert.Equal(202, okResult.StatusCode);

        // Oversized chunked incident body -> 413
        var bigCtx = new DefaultHttpContext();
        bigCtx.Request.Headers[CallerAuthorizer.PrincipalHeader] = validCaller;
        bigCtx.Request.Body = new MemoryStream(new byte[IncidentIntake.MaxBodyBytes + 1]);
        var bigResult = Assert.IsType<StatusCodeResult>(await new IncidentHttpTrigger(services).Run(bigCtx.Request, PlaybookTypes.Notify, client));
        Assert.Equal(413, bigResult.StatusCode);

        // Malformed approval JSON -> 400
        var badApprovalCtx = new DefaultHttpContext();
        badApprovalCtx.Request.Headers[CallerAuthorizer.PrincipalHeader] = validCaller;
        badApprovalCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{not json"));
        var badApproval = Assert.IsType<ObjectResult>(await new ApprovalCallbackTrigger(services).Run(badApprovalCtx.Request, "inst", client));
        Assert.Equal(400, badApproval.StatusCode);

        // Running orchestration receives approval -> 202 and RaiseEventAsync called
        client.GetInstanceAsync("live-inst", Arg.Any<CancellationToken>())
            .Returns(new OrchestrationMetadata(nameof(IncidentOrchestrator), "live-inst") { RuntimeStatus = OrchestrationRuntimeStatus.Running });
        var goodApprovalCtx = new DefaultHttpContext();
        goodApprovalCtx.Request.Headers[CallerAuthorizer.PrincipalHeader] = validCaller;
        goodApprovalCtx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes($$"""{"approved":true,"responderUpn":"{{Kit.ApproverUpn}}","comment":"ok"}"""));
        var goodApproval = Assert.IsType<ObjectResult>(await new ApprovalCallbackTrigger(services).Run(goodApprovalCtx.Request, "live-inst", client));
        Assert.Equal(202, goodApproval.StatusCode);
        await client.Received(1).RaiseEventAsync("live-inst", IncidentOrchestrator.ApprovalEvent, Arg.Is<ApprovalDecision>(d => d.Approved && d.ResponderUpn == Kit.ApproverUpn), Arg.Any<CancellationToken>());
    }

    public void Dispose() => Directory.Delete(_tempDir, recursive: true);

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Soar.Responder";
        public string ContentRootPath { get; set; } = "";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
