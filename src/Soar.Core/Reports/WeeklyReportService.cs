using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Soar.Core.Abstractions;
using Soar.Core.Cards;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Queries;
using Soar.Core.Validation;

namespace Soar.Core.Reports;

/// <summary>
/// Quick win 7.11: summarises the last 7 days from SoarAudit_CL, SecurityIncident and SentinelHealth, posts the report card
/// and, when <c>Report:EmailTo</c> is set, has the post-card workflow email it too. A query that fails is
/// reported as a note rather than skipping the report: silence would hide breakage.
/// </summary>
public sealed class WeeklyReportService(
    ISentinelLogsClient logs,
    INotificationClient notifications,
    IOptionsMonitor<SoarOptions> options,
    TimeProvider time,
    ILogger<WeeklyReportService> logger)
{
    public static readonly TimeSpan Window = TimeSpan.FromDays(7);

    /// <summary>How long before a known-benign rule's review date the report mentions it: two reports' notice.</summary>
    private static readonly TimeSpan ReviewNotice = TimeSpan.FromDays(14);

    public async Task<WeeklyReport?> RunAsync(CancellationToken ct)
    {
        var config = options.CurrentValue;
        if (config.Mode == SoarMode.Off || !config.IsQuickWinEnabled(QuickWins.WeeklyReport))
        {
            logger.LogInformation("Weekly report skipped (mode {Mode}, quick win on: {On})", config.Mode, config.IsQuickWinEnabled(QuickWins.WeeklyReport));
            return null;
        }

        var report = await BuildAsync(ct).ConfigureAwait(false);
        var to = (config.Report.EmailTo ?? []).Where(EntityValidator.IsEmailAddress).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var email = to.Count == 0 ? null : new CardEmail(to, $"SOAR weekly report {report.To.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}", SoarCards.ReportHtml(report));
        await notifications.PostCardAsync(SoarCards.Report(report), priority: false, email, ct).ConfigureAwait(false);
        return report;
    }

    public async Task<WeeklyReport> BuildAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var notes = new List<string>();
        var audit = await QueryOneAsync(SentinelQueries.AuditSummary(Window), "audit", notes, ct).ConfigureAwait(false);
        var incidents = await QueryOneAsync(SentinelQueries.IncidentSummary(Window), "incidents", notes, ct).ConfigureAwait(false);
        var health = await QueryAsync(SentinelQueries.Health(Window), "health", "a broken data connector wouldn't show here", notes, ct).ConfigureAwait(false);
        if (health is { Count: 0 })
        {
            notes.Add("Sentinel has no health data, so a broken data connector wouldn't show here. Turn on auditing and health monitoring in Sentinel's settings.");
        }

        var expiry = options.CurrentValue.Indicators.ExpiryDays;
        var ending = await QueryAsync(SentinelQueries.BlocksEnding(expiry), "blocks", "blocks about to end aren't listed", notes, ct, TimeSpan.FromDays(expiry + 1)).ConfigureAwait(false);

        double? mttc = incidents?["MeanMinutesToContain"] is JsonValue v
            && double.TryParse(v.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
            && double.IsFinite(d)
            && d >= 0
                ? d
                : null;
        return new WeeklyReport(
            now - Window, now,
            Int(incidents, "Incidents"), Int(incidents, "High"), Int(incidents, "Medium"), Int(incidents, "Low"), Int(incidents, "Informational"),
            Int(audit, "Actions"), Int(audit, "Approved"), Int(audit, "TimedOut"), Int(audit, "Denied"), Int(audit, "Failures"),
            Int(audit, "SkippedProtected"), Int(audit, "DryRun"), mttc,
            audit is null ? [] : Strings(audit, "DryRunActions"),
            options.CurrentValue.Mode.ToString(),
            notes)
        {
            CardsFailed = Int(audit, "CardsFailed"),
            BlocksEnding = [.. (ending ?? []).Select(r => r.Str("Target")).OfType<string>()],
            RulesToReview = [.. (options.CurrentValue.NoiseReduction.KnownBenign ?? []).Where(r => r.IsExpired(now + ReviewNotice))
                .OrderBy(r => r.ReviewBy ?? DateTimeOffset.MinValue).Select(r => $"\"{r.Name}\" (owner {r.Owner}): " + (r.ReviewBy is not { } due
                    ? "no review date, so it closes nothing"
                    : string.Create(CultureInfo.InvariantCulture, $"{(r.IsExpired(now) ? "stopped closing incidents on" : "stops closing incidents on")} {due:yyyy-MM-dd}")))],
            HealthReporting = health?.Count,
            Failing = [.. (health ?? []).Where(r => Int(r, "Failing") > 0 || Int(r, "Silent") > 0).Select(r =>
                $"{r.Str("Type") ?? "Resource"} \"{r.Str("Name") ?? "unnamed"}\" (" + (Int(r, "Silent") > 0
                    ? string.Create(CultureInfo.InvariantCulture, $"no health report since {r.Date("LastReport"):yyyy-MM-dd HH:mm} UTC: removed, switched off or broken)")
                    : string.Create(CultureInfo.InvariantCulture, $"{Int(r, "Failures")} failed reports this week)")))],
        };
    }

    private async Task<JsonObject?> QueryOneAsync(string query, string what, List<string> notes, CancellationToken ct) =>
        await QueryAsync(query, what, "those figures show as zero", notes, ct).ConfigureAwait(false) is [var first, ..] ? first : null;

    /// <summary>Null when the query failed, with a note that says what that leaves out.</summary>
    private async Task<IReadOnlyList<JsonObject>?> QueryAsync(string query, string what, string consequence, List<string> notes, CancellationToken ct, TimeSpan? timespan = null)
    {
        try
        {
            return await logs.QueryAsync(query, timespan ?? Window, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Weekly report {What} query failed", what);
            notes.Add($"The {what} query failed ({ex.GetType().Name}); {consequence}.");
            return null;
        }
    }

    private static int Int(JsonObject? row, string name) =>
        row?[name] is JsonValue v
        && double.TryParse(v.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
        && double.IsFinite(d)
        && d is >= 0 and <= int.MaxValue
            ? (int)d
            : 0;

    private static List<string> Strings(JsonObject row, string name)
    {
        var node = row[name];
        if (node is JsonValue v && v.TryGetValue<string>(out var text))
        {
            try
            {
                node = JsonNode.Parse(text, documentOptions: new System.Text.Json.JsonDocumentOptions { MaxDepth = 16 });
            }
            catch (System.Text.Json.JsonException)
            {
                return [];
            }
        }

        return node is JsonArray a ? [.. a.Select(x => x?.ToString()).OfType<string>().Order(StringComparer.Ordinal)] : [];
    }
}
