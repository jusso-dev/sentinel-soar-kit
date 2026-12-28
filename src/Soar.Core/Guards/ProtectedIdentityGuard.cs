using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Guards;

/// <summary>
/// Refuses any user action against a protected identity: a member of <c>SOAR-Protected-Identities</c>,
/// a holder of a protected directory role, or a UPN matching a protected pattern.
/// Fails closed: if the check can't be completed, the action doesn't run.
/// </summary>
public sealed class ProtectedIdentityGuard(
    IUserDirectory directory,
    IOptionsMonitor<SoarOptions> options,
    ILogger<ProtectedIdentityGuard> logger) : ITargetGuard
{
    public async Task<GuardResult> CheckAsync(string targetId, CancellationToken ct)
    {
        if (!EntityValidator.IsUserTarget(targetId))
        {
            return GuardResult.Deny(GuardCodes.InvalidTarget, "Target is not a valid object ID or UPN.");
        }

        var config = options.CurrentValue.ProtectedIdentities;
        if (!EntityValidator.IsGuid(config.GroupId))
        {
            return GuardResult.Deny(GuardCodes.Misconfigured, "ProtectedIdentities:GroupId is not set, so user actions are refused.");
        }

        // A protected UPN pattern on the raw target is checked before any lookup.
        if (MatchesPattern(targetId, config.UpnPatterns))
        {
            return GuardResult.Deny(GuardCodes.Protected, "UPN matches a protected pattern.");
        }

        try
        {
            var user = await directory.GetUserAsync(targetId, ct).ConfigureAwait(false);
            if (user is null)
            {
                return GuardResult.Deny(GuardCodes.NotFound, "User not found in the directory.");
            }

            var patterns = (config.UpnPatterns ?? []).Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).ToList();
            if (patterns.Count > 0 && string.IsNullOrWhiteSpace(user.UserPrincipalName))
            {
                return GuardResult.Deny(GuardCodes.GuardError, "Directory returned no UPN for this user, so protected UPN patterns can't be checked.");
            }

            if (MatchesPattern(user.UserPrincipalName, patterns))
            {
                return GuardResult.Deny(GuardCodes.Protected, "UPN matches a protected pattern.");
            }

            if (await directory.IsMemberOfGroupAsync(user.Id, config.GroupId, ct).ConfigureAwait(false))
            {
                return GuardResult.Deny(GuardCodes.Protected, "User is in the protected identities group.");
            }

            var roles = await directory.GetDirectoryRoleTemplateIdsAsync(user.Id, ct).ConfigureAwait(false);
            string[] sync = [DefaultProtectedRoles.DirectorySynchronizationAccounts, DefaultProtectedRoles.OnPremisesDirectorySyncAccount];
            if (roles.Any(r => sync.Contains(r?.Trim(), StringComparer.OrdinalIgnoreCase)))
            {
                return GuardResult.Deny(GuardCodes.Protected, "This account syncs the directory (Entra Connect). Containing it stops sync for everybody.");
            }

            // Configured IDs are added to the built-in protected roles, never replace them.
            var protectedRoles = new HashSet<string>(DefaultProtectedRoles.All, StringComparer.OrdinalIgnoreCase);
            if (config.RoleTemplateIds is not null)
            {
                foreach (var roleId in config.RoleTemplateIds)
                {
                    if (!string.IsNullOrWhiteSpace(roleId))
                    {
                        protectedRoles.Add(roleId.Trim());
                    }
                }
            }

            if (roles.Any(r => !string.IsNullOrWhiteSpace(r) && protectedRoles.Contains(r.Trim())))
            {
                return GuardResult.Deny(GuardCodes.Protected, "User holds a protected directory role.");
            }

            return GuardResult.Allow();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Protected identity check failed for {Target}", targetId);
            return GuardResult.Deny(GuardCodes.GuardError, "Protected identity check failed, so the action is refused.");
        }
    }

    internal static bool MatchesPattern(string? upn, IEnumerable<string>? patterns) =>
        !string.IsNullOrWhiteSpace(upn)
        && patterns is not null
        && patterns.Any(p => !string.IsNullOrWhiteSpace(p) && Glob.IsMatch(upn, p.Trim()));
}
