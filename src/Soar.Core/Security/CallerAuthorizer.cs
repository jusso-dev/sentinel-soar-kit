using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Soar.Core.Options;
using Soar.Core.Validation;

namespace Soar.Core.Security;

public sealed record CallerCheck(bool Allowed, string? Reason = null, string? CallerAppId = null);

/// <summary>
/// Second check behind Easy Auth (DESIGN.md 10.4). Reads the <c>X-MS-CLIENT-PRINCIPAL</c> header that
/// App Service Authentication adds after validating the token, and requires the client tenant, an allowed
/// calling app and the <c>Responder.Invoke</c> role. Easy Auth strips any client-supplied copy of this
/// header, so it can only come from the platform.
/// </summary>
public sealed class CallerAuthorizer(IOptionsMonitor<SoarOptions> options)
{
    public const string PrincipalHeader = "X-MS-CLIENT-PRINCIPAL";

    private const string TenantClaim = "http://schemas.microsoft.com/identity/claims/tenantid";
    private const string RoleClaim = "roles";

    public CallerCheck Check(string? encodedPrincipal)
    {
        var config = options.CurrentValue;
        if (!EntityValidator.IsGuid(config.TenantId))
        {
            return new(false, "Soar:TenantId is not configured.");
        }

        if (config.Callers.AllowedAppIds.Count == 0)
        {
            return new(false, "Soar:Callers:AllowedAppIds is empty.");
        }

        if (string.IsNullOrWhiteSpace(config.Callers.RequiredRole))
        {
            return new(false, "Soar:Callers:RequiredRole is not configured.");
        }

        if (string.IsNullOrEmpty(encodedPrincipal) || encodedPrincipal.Length > 32_768)
        {
            return new(false, "No authenticated principal.");
        }

        List<(string Type, string Value)> claims;
        try
        {
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(encodedPrincipal));
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("claims", out var arr)
                || arr.ValueKind != JsonValueKind.Array)
            {
                return new(false, "Principal has no claims.");
            }

            claims = [.. arr.EnumerateArray()
                .Where(c => c.ValueKind == JsonValueKind.Object)
                .Select(c => (Type: Str(c, "typ"), Value: Str(c, "val")))
                .Where(c => c.Type is not null && c.Value is not null)
                .Select(c => (c.Type!, c.Value!))];
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return new(false, "Principal header is malformed.");
        }

        string? Claim(params string[] types) =>
            claims.FirstOrDefault(c => types.Contains(c.Type, StringComparer.OrdinalIgnoreCase)).Value;

        var tenant = Claim("tid", TenantClaim);
        if (!string.Equals(tenant, config.TenantId, StringComparison.OrdinalIgnoreCase))
        {
            return new(false, "Caller is from another tenant.");
        }

        var appId = Claim("azp", "appid");
        if (appId is null || !config.Callers.AllowedAppIds.Contains(appId, StringComparer.OrdinalIgnoreCase))
        {
            return new(false, "Calling application is not allowed.", appId);
        }

        var hasRole = claims.Any(c =>
            (c.Type.Equals(RoleClaim, StringComparison.OrdinalIgnoreCase)
                || c.Type.Equals("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", StringComparison.OrdinalIgnoreCase))
            && c.Value.Equals(config.Callers.RequiredRole, StringComparison.Ordinal));
        return hasRole ? new(true, null, appId) : new(false, $"Caller lacks the {config.Callers.RequiredRole} role.", appId);
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
