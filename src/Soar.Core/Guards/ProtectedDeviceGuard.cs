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
        var configuredDevices = (config.Devices ?? []).Where(d => !string.IsNullOrWhiteSpace(d)).ToList();
        if (configuredDevices.Any(d => string.Equals(d.Trim(), targetId, StringComparison.OrdinalIgnoreCase)))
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

            var names = configuredDevices.Select(NormalizeName).Where(d => d.Length > 0 && !EntityValidator.IsMachineId(d)).ToList();
            if (names.Count > 0 && string.IsNullOrWhiteSpace(machine.ComputerDnsName))
            {
                return GuardResult.Deny(GuardCodes.GuardError, "Defender has no name for this device, so it can't be checked against the protected device list.");
            }

            if (names.Any(d => SameDevice(d, machine.ComputerDnsName!)))
            {
                return GuardResult.Deny(GuardCodes.Protected, "Device is on the protected device list.");
            }

            var protectedTags = (config.Tags ?? []).Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if ((machine.MachineTags ?? []).Any(t => !string.IsNullOrWhiteSpace(t) && protectedTags.Contains(t.Trim())))
            {
                return GuardResult.Deny(GuardCodes.Protected, "Device has a protected tag.");
            }

            if (!string.IsNullOrWhiteSpace(machine.RbacGroupName)
                && (config.DeviceGroups ?? []).Any(g => !string.IsNullOrWhiteSpace(g) && string.Equals(g.Trim(), machine.RbacGroupName.Trim(), StringComparison.OrdinalIgnoreCase)))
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

    private static string NormalizeName(string value) => value.Trim().TrimEnd('.');

    /// <summary>Either side can be the short name: Defender reports one for a device that isn't joined to a domain.</summary>
    private static bool SameDevice(string a, string b)
    {
        var left = NormalizeName(a);
        var right = NormalizeName(b);
        return left.Length > 0 && right.Length > 0
            && (string.Equals(left, right, StringComparison.OrdinalIgnoreCase)
                || left.StartsWith(right + ".", StringComparison.OrdinalIgnoreCase)
                || right.StartsWith(left + ".", StringComparison.OrdinalIgnoreCase));
    }
}
