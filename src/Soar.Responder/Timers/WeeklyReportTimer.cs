using Microsoft.Azure.Functions.Worker;
using Soar.Core.Reports;

namespace Soar.Responder.Timers;

/// <summary>
/// Quick win 7.11. Schedule from app setting <c>Soar__Report__Schedule</c> (NCRONTAB, for example
/// <c>0 0 22 * * 0</c> for Monday 08:00 AEST). The Functions host resolves it, so the setting must exist: the
/// infrastructure always sets it. The schedule is UTC: Flex Consumption has no <c>WEBSITE_TIME_ZONE</c>.
/// </summary>
public sealed class WeeklyReportTimer(WeeklyReportService reports)
{
    [Function("WeeklyReport")]
    public Task Run([TimerTrigger("%Soar:Report:Schedule%")] TimerInfo timer, FunctionContext context) =>
        reports.RunAsync(context?.CancellationToken ?? CancellationToken.None);
}
