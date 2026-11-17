namespace Soar.Core.Model;

/// <summary>A user from the incident. At least one of <see cref="Upn"/> or <see cref="ObjectId"/> is set.</summary>
public sealed record AccountEntity(string? Upn, string? ObjectId)
{
    /// <summary>The identifier actions use: the Entra object ID when known, otherwise the UPN.</summary>
    public string TargetId => ObjectId ?? Upn ?? throw new InvalidOperationException("Account has no identifier.");
}

/// <summary>A device from the incident. Only devices with a Defender machine ID can be acted on.</summary>
public sealed record HostEntity(string? MachineId, string? HostName);

/// <summary>An IP, domain, URL or file hash from the incident.</summary>
public sealed record IndicatorEntity(IndicatorType Type, string Value, bool ThreatIntelMatch = false);

/// <summary>An email from the incident, identified by Defender's network message ID and the recipient.</summary>
public sealed record MailMessageEntity(
    string NetworkMessageId,
    string Recipient,
    string? Sender,
    string? Subject,
    IReadOnlyList<string> Threats,
    string? DeliveryAction);

/// <summary>An Entra application (OAuth client) from the incident, identified by its application (client) ID.</summary>
public sealed record ApplicationEntity(string AppId, string? Name);
