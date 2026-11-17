using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Guards;

/// <summary>
/// Refuses device actions on a device with a protected MDE tag, in a protected device group, or on the
/// named list. Fails closed.
/// </summary>
public sealed class ProtectedDeviceGuard(
    IDefenderClient defender,
    IOptionsMonitor<SoarOptions> options,
    ILogger<ProtectedDeviceGuard> logger) : ITargetGuard
{
    public async Task<GuardResult> CheckAsync(string targetId, CancellationToken ct)
    {
        if (!EntityValidator.IsMachineId(targetId))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Target is not a valid Defender machine ID.");
        }

        var config = options.CurrentValue.ProtectedDevices;
        if (config.Devices.Contains(targetId, StringComparer.OrdinalIgnoreCase))
        {
            return GuardResult.Deny(GuardCodes.Protected, "Device is on the protected device list.");
        }

        try
        {
            var machine = await defender.GetMachineAsync(targetId, ct).ConfigureAwait(false);
            if (machine is null)
            {
                return GuardResult.Deny(GuardCodes.NotFound, "Device not found in Defender for Endpoint.");
            }

            if (machine.ComputerDnsName is { } name
                && config.Devices.Any(d => string.Equals(d, name, StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith(d + ".", StringComparison.OrdinalIgnoreCase)))
            {
                return GuardResult.Deny(GuardCodes.Protected, "Device is on the protected device list.");
            }

            if (machine.MachineTags.Intersect(config.Tags, StringComparer.OrdinalIgnoreCase).Any())
            {
                return GuardResult.Deny(GuardCodes.Protected, "Device has a protected tag.");
            }

            if (machine.RbacGroupName is { } group && config.DeviceGroups.Contains(group, StringComparer.OrdinalIgnoreCase))
            {
                return GuardResult.Deny(GuardCodes.Protected, "Device is in a protected device group.");
            }

            return GuardResult.Allow();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Protected device check failed for {Target}", targetId);
            return GuardResult.Deny(GuardCodes.GuardError, "Protected device check failed, so the action is refused.");
        }
    }
}
