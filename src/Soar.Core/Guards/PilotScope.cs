using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Actions.Apps;
using Soar.Core.Actions.Email;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Guards;

/// <summary>
/// While a client has a pilot group, actions only happen to the people and devices in it (DESIGN.md 13.1). Everything
/// else stays in DryRun, whatever the client's mode: it's planned, written up and audited, and changes nothing.
///
/// Blocking an indicator and closing an incident aren't about one person or device, so they stay in DryRun too. When
/// membership can't be checked, the answer is "not in the pilot".
/// </summary>
public sealed class PilotScope(IUserDirectory directory, IDefenderClient defender, IOptionsMonitor<SoarOptions> options, ILogger<PilotScope> logger)
{
    private const int MaxNames = 10;

    public async Task<ResponsePlan> ApplyAsync(ResponsePlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var pilot = options.CurrentValue.Pilot;
        if (!pilot.IsOn)
        {
            return plan;
        }

        var known = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var (steps, outside) = (new List<PlannedStep>(), new List<string>());
        foreach (var step in plan.Steps)
        {
            // Undoing something is always allowed, and telling people about an incident isn't acting on anyone.
            if (step.Undo is not null || ActionNames.NotAResponse.Contains(step.ActionName) || await CoversAsync(step, pilot, known, ct).ConfigureAwait(false))
            {
                steps.Add(step);
                continue;
            }

            steps.Add(step with { ModeCap = ModePolicy.Cap(SoarMode.DryRun, step.ModeCap) });
            outside.Add(step.TargetKind == TargetKind.Incident ? step.ActionName : $"{step.ActionName} on {step.TargetId}");
        }

        return outside.Count == 0 ? plan : plan with
        {
            Steps = steps,
            Notes = [.. plan.Notes, "Outside the pilot group, so only what it would have done: " + string.Join(", ", outside.Take(MaxNames))
                + (outside.Count > MaxNames ? $" and {outside.Count - MaxNames} more" : "") + "."],
        };
    }

    private async Task<bool> CoversAsync(PlannedStep step, PilotOptions pilot, Dictionary<string, bool> known, CancellationToken ct)
    {
        string[] people = step.TargetKind switch
        {
            TargetKind.User => [step.TargetId],
            TargetKind.Grant => [step.Parameters?.GetValueOrDefault(RevokeOAuthGrantAction.PrincipalIdParameter) ?? ""],
            // The message goes from every mailbox in the step, so every one has to be in the pilot.
            TargetKind.Email => [.. SoftDeleteEmailAction.ParseRecipients(step.Parameters?.GetValueOrDefault(SoftDeleteEmailAction.RecipientsParameter))],
            _ => [],
        };
        if (people.Length > 0)
        {
            foreach (var person in people)
            {
                if (!await InAsync("user:" + person, person, known, () => IsPilotUserAsync(person, pilot, ct)).ConfigureAwait(false))
                {
                    return false;
                }
            }

            return true;
        }

        return step.TargetKind == TargetKind.Device
            && await InAsync("device:" + step.TargetId, step.TargetId, known, () => IsPilotDeviceAsync(step.TargetId, pilot, ct)).ConfigureAwait(false);
    }

    private async Task<bool> InAsync(string cacheKey, string target, Dictionary<string, bool> known, Func<Task<bool>> check)
    {
        if (known.TryGetValue(cacheKey, out var answer))
        {
            return answer;
        }

        try
        {
            answer = await check().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Couldn't check whether {Target} is in the pilot, so it's treated as outside", target);
            answer = false;
        }

        return known[cacheKey] = answer;
    }

    private async Task<bool> IsPilotUserAsync(string person, PilotOptions pilot, CancellationToken ct)
    {
        var groupId = pilot.UserGroupId?.Trim();
        return EntityValidator.IsGuid(groupId)
            && EntityValidator.IsUserTarget(person)
            && await directory.GetUserAsync(person, ct).ConfigureAwait(false) is { } user
            && await directory.IsMemberOfGroupAsync(user.Id, groupId!, ct).ConfigureAwait(false);
    }

    private async Task<bool> IsPilotDeviceAsync(string machineId, PilotOptions pilot, CancellationToken ct)
    {
        var tag = pilot.DeviceTag?.Trim();
        return !string.IsNullOrEmpty(tag)
            && EntityValidator.IsMachineId(machineId)
            && await defender.GetMachineAsync(machineId, ct).ConfigureAwait(false) is { } machine
            && (machine.MachineTags ?? []).Any(t => !string.IsNullOrWhiteSpace(t) && string.Equals(t.Trim(), tag, StringComparison.OrdinalIgnoreCase));
    }
}
