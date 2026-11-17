using System.Text;
using System.Text.Json;

namespace Soar.Testing;

/// <summary>Builds <c>X-MS-CLIENT-PRINCIPAL</c> header values as Easy Auth would.</summary>
public static class Principals
{
    public static string Encode(params (string Type, string Value)[] claims) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            auth_typ = "aad",
            claims = claims.Select(c => new { typ = c.Type, val = c.Value }),
        })));

    /// <summary>The Logic App's managed identity, in the client tenant, with <c>Responder.Invoke</c>.</summary>
    public static string LogicApp() => Encode(
        ("http://schemas.microsoft.com/identity/claims/tenantid", Kit.TenantId),
        ("azp", Kit.LogicAppId),
        ("roles", "Responder.Invoke"));
}
