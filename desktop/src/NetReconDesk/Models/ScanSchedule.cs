using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Serialization;

namespace NetReconDesk.Models;

/// <summary>One scheduled scan of a site (saved in settings.json).</summary>
public sealed class ScanSchedule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string Site { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string Profile { get; set; } = "standard";      // quick / standard / deep
    public bool Audit { get; set; } = true;

    /// <summary>"interval" (every EveryHours), "daily" or "weekly" (on Days), the last two at MinuteOfDay.</summary>
    public string Repeat { get; set; } = "daily";
    public int EveryHours { get; set; } = 1;
    public int MinuteOfDay { get; set; } = 7 * 60;
    public List<DayOfWeek> Days { get; set; } = new() { DayOfWeek.Monday };

    /// <summary>A run missed while NetRecon was closed or the PC slept starts as soon as possible instead of being dropped.</summary>
    public bool CatchUp { get; set; } = true;
    /// <summary>Skip the run when this PC is not on the site's network, so another network is never saved as this site.</summary>
    public bool CheckNetwork { get; set; } = true;

    public string ReportKind { get; set; } = "summary";    // summary / full
    public List<string> Formats { get; set; } = new() { "pdf" };
    public string EmailWhen { get; set; } = "never";       // never / always / changes
    /// <summary>Recipients of this schedule only ("" = the default ones from Settings).</summary>
    public string Recipients { get; set; } = "";

    public DateTime? NextRun { get; set; }

    /// <summary>First moment strictly after <paramref name="after"/> this schedule is due (null = never).</summary>
    public DateTime? Next(DateTime after)
    {
        if (Repeat == "interval") return after.AddHours(Math.Max(1, EveryHours));
        for (int d = 0; d <= 7; d++)
        {
            var day = after.Date.AddDays(d);
            if (Repeat == "weekly" && !Days.Contains(day.DayOfWeek)) continue;
            var t = day.AddMinutes(MinuteOfDay);
            if (t > after) return t;
        }
        return null;
    }

    [JsonIgnore]
    public string TimeText => $"{MinuteOfDay / 60:00}:{MinuteOfDay % 60:00}";

    [JsonIgnore]
    public string WhenText => Repeat switch
    {
        "interval" => EveryHours <= 1 ? "Every hour" : $"Every {EveryHours} hours",
        "weekly" => string.Join(", ", Days.OrderBy(d => ((int)d + 6) % 7).Select(ShortDay)) + $" at {TimeText}",
        _ => $"Every day at {TimeText}",
    };

    public static string ShortDay(DayOfWeek d) => CultureInfo.InvariantCulture.DateTimeFormat.GetAbbreviatedDayName(d);
}

/// <summary>One line of the scheduled scan log (%APPDATA%\NetRecon\schedule_runs.json).</summary>
public sealed class ScheduleRun
{
    public string ScheduleId { get; set; } = "";
    public string Site { get; set; } = "";
    public string Plan { get; set; } = "";
    public bool Manual { get; set; }
    public DateTime Started { get; set; }
    public DateTime? Finished { get; set; }
    /// <summary>running / ok / warning (scan done, report or email failed) / failed / skipped / missed / stopped / interrupted</summary>
    public string Status { get; set; } = "running";
    public string Message { get; set; } = "";
    /// <summary>What happened to the email ("" = none asked for).</summary>
    public string Email { get; set; } = "";
    public bool EmailFailed { get; set; }
    public string ScanFolder { get; set; } = "";
    public List<string> Reports { get; set; } = new();
    /// <summary>Same skip several times in a row is one line with a counter.</summary>
    public int Repeats { get; set; } = 1;
    /// <summary>Kept so that "Send again" sends exactly the same mail.</summary>
    public string MailSubject { get; set; } = "";
    public string MailBody { get; set; } = "";
    public string MailTo { get; set; } = "";
}

/// <summary>Outgoing mail server for reports. The password is encrypted for the Windows user, like the vendor logins.</summary>
public sealed class MailSettings
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    public string Security { get; set; } = "starttls";     // starttls / ssl / none
    public string User { get; set; } = "";
    public string Secret { get; set; } = "";
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    public bool AcceptSelfSigned { get; set; }
    /// <summary>The server refused the login: nothing is sent on schedule until the settings are saved again.</summary>
    public bool LoginRefused { get; set; }

    [JsonIgnore] public bool IsSet => Host.Length > 0 && From.Length > 0;
}
