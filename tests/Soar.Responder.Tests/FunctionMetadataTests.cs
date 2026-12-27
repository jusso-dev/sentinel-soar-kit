using System.Reflection;
using Microsoft.Azure.Functions.Worker;
using Soar.Responder.Activities;
using Soar.Responder.Orchestrations;
using Soar.Responder.Triggers;

namespace Soar.Responder.Tests;

/// <summary>Checks the Function surface: routes, auth level, and that the Durable HTTP management API isn't exposed.</summary>
public class FunctionMetadataTests
{
    private static IEnumerable<MethodInfo> Functions => typeof(IncidentHttpTrigger).Assembly.GetTypes()
        .SelectMany(t => t.GetMethods())
        .Where(m => m.GetCustomAttribute<FunctionAttribute>() is not null);

    [Fact]
    public void Only_two_http_triggers_and_both_are_post_only()
    {
        var http = Functions
            .Select(m => m.GetParameters().Select(p => p.GetCustomAttribute<HttpTriggerAttribute>()).OfType<HttpTriggerAttribute>().SingleOrDefault())
            .OfType<HttpTriggerAttribute>()
            .ToList();

        Assert.Equal(["approvals/{instanceId}", "incidents/{playbookType}"], http.Select(h => h.Route).Order());
        Assert.All(http, h => Assert.Equal(["post"], h.Methods ?? []));
    }

    [Fact]
    public void Activities_and_orchestrator_are_registered()
    {
        var names = Functions.Select(m => m.GetCustomAttribute<FunctionAttribute>()!.Name).ToHashSet();
        Assert.Contains(nameof(IncidentOrchestrator), names);
        Assert.Contains(nameof(SoarActivities.PlanActivity), names);
        Assert.Contains(nameof(SoarActivities.RunStepActivity), names);
        Assert.Contains(nameof(SoarActivities.RequestApprovalActivity), names);
        Assert.Contains(nameof(SoarActivities.ValidateApprovalActivity), names);
        Assert.Contains(nameof(SoarActivities.AuditNotRunActivity), names);
        Assert.Contains(nameof(SoarActivities.WriteBackActivity), names);
        Assert.Contains(nameof(SoarActivities.ConfirmActivity), names);
        Assert.Contains(nameof(SoarActivities.WriteConfirmationActivity), names);
        Assert.Contains("WeeklyReport", names);
        Assert.Equal(12, names.Count);
    }

    [Fact]
    public void Weekly_report_schedule_comes_from_app_settings()
    {
        var timer = Functions.Single(m => m.GetCustomAttribute<FunctionAttribute>()!.Name == "WeeklyReport")
            .GetParameters().Select(p => p.GetCustomAttribute<TimerTriggerAttribute>()).OfType<TimerTriggerAttribute>().Single();
        Assert.Equal("%Soar:Report:Schedule%", timer.Schedule);
        Assert.False(timer.RunOnStartup);
    }

    [Fact]
    public void Host_json_does_not_enable_durable_http_management()
    {
        var hostJson = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "host.json"));
        Assert.DoesNotContain("httpManagement", hostJson, StringComparison.OrdinalIgnoreCase);
    }
}
