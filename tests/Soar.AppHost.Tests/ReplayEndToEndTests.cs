using System.Diagnostics;
using Aspire.Hosting;
using Aspire.Hosting.ApplicationModel;
using Aspire.Hosting.Testing;
using Azure.Data.Tables;
using Soar.AppHost;

namespace Soar.AppHost.Tests;

/// <summary>
/// Boots the whole local harness exactly as a developer runs it, and follows one fixture incident from the replay tool,
/// through the Functions host and the Durable orchestration, to a completed run. Completion is read from Durable's own
/// instance table in Azurite, not from log text.
/// </summary>
public class ReplayEndToEndTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);

    /// <summary>host.json <c>extensions.durableTask.hubName</c>; the Azure Storage provider names its tables after it.</summary>
    private const string InstancesTable = "SoarResponderInstances";

    [Fact]
    public async Task Replayed_incident_runs_to_completion()
    {
        SkipUnlessCoreToolsReady();
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;

        var builder = await DistributedApplicationTestingBuilder.CreateAsync(
            typeof(ResourceNames),
            ["--SoarHarness:Fixture=identity-high.json", "--SoarHarness:Playbook=respond-user", "--SoarHarness:Mode=DryRun"],
            ct);
        await using var app = await builder.BuildAsync(ct);
        await app.StartAsync(ct);

        // The replay tool exits 0 only when the responder accepted the incident (202).
        var replay = await app.ResourceNotifications.WaitForResourceAsync(
            ResourceNames.Replay, e => KnownResourceStates.TerminalStates.Contains(e.Snapshot.State?.Text), ct);
        Assert.Equal(0, replay.Snapshot.ExitCode);

        var connection = await app.GetConnectionStringAsync(ResourceNames.HostTables, ct);
        var instances = new TableClient(connection, InstancesTable);

        var status = await WaitForTerminalStatusAsync(instances, "respond-user-", ct);
        Assert.Equal("Completed", status);
    }

    /// <summary>Polls the Durable instances table until the replayed orchestration reaches a terminal state.</summary>
    private static async Task<string> WaitForTerminalStatusAsync(TableClient instances, string instancePrefix, CancellationToken ct)
    {
        string[] terminal = ["Completed", "Failed", "Terminated", "Canceled"];
        while (true)
        {
            try
            {
                await foreach (var row in instances.QueryAsync<TableEntity>(cancellationToken: ct))
                {
                    var status = row.GetString("RuntimeStatus");
                    if (row.PartitionKey.StartsWith(instancePrefix, StringComparison.Ordinal) && terminal.Contains(status))
                    {
                        return status!;
                    }
                }
            }
            catch (Azure.RequestFailedException e) when (e.Status == 404)
            {
                // The host hasn't created the task hub tables yet.
            }

            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }
    }

    /// <summary>
    /// Core Tools before 4.16 fail Durable orchestrations with a TypeLoadException in the host (docs/development.md).
    /// Skip rather than fail when the machine can't run the harness.
    /// </summary>
    private static void SkipUnlessCoreToolsReady()
    {
        string? version = null;
        try
        {
            using var func = Process.Start(new ProcessStartInfo("func", "--version") { RedirectStandardOutput = true, UseShellExecute = false });
            version = func?.StandardOutput.ReadToEnd().Trim();
            func?.WaitForExit();
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }

        Assert.SkipWhen(string.IsNullOrEmpty(version), "Azure Functions Core Tools (func) isn't on PATH.");
        var parsed = Version.TryParse(version!.Split('+', ' ')[0], out var v) ? v : new Version(0, 0);
        Assert.SkipWhen(parsed < new Version(4, 16), $"Azure Functions Core Tools {version} is older than 4.16; Durable runs fail on it.");
    }
}
