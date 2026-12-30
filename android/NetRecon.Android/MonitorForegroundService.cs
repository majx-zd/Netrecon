using System;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using AndroidX.Core.App;

namespace NetRecon.Android;

/// <summary>
/// Keeps the app process alive while change-detection monitoring is on, with a silent ongoing notification.
/// The schedule itself runs in the shared MonitorService; this service only stops Android from freezing the app.
/// </summary>
[Service(Exported = false, ForegroundServiceType = ForegroundService.TypeSpecialUse)]
public sealed class MonitorForegroundService : Service
{
    private const string Channel = "monitoring";
    private const string ChangesChannel = "changes";
    private const int Id = 4711;
    private static int _changeId = 5000;

    public override IBinder? OnBind(Intent? intent) => null;

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        try
        {
            EnsureChannels(this);
            var text = intent?.GetStringExtra("text") ?? "Monitoring is on.";
            var n = Build(this, "NetRecon monitoring", text, Channel, ongoing: true);
            if (global::Android.OS.Build.VERSION.SdkInt >= BuildVersionCodes.UpsideDownCake)
                StartForeground(Id, n, ForegroundService.TypeSpecialUse);
            else StartForeground(Id, n);
        }
        catch (Exception)
        {
            try { StopSelf(); } catch { }
            return StartCommandResult.NotSticky;
        }
        return StartCommandResult.Sticky;
    }

    public override void OnDestroy()
    {
        try
        {
            if (global::Android.OS.Build.VERSION.SdkInt >= BuildVersionCodes.N) StopForeground(StopForegroundFlags.Remove);
        }
        catch { }
        base.OnDestroy();
    }

    private static void EnsureChannels(Context c)
    {
        if (global::Android.OS.Build.VERSION.SdkInt < BuildVersionCodes.O) return;
        var nm = (NotificationManager?)c.GetSystemService(NotificationService);
        if (nm is null) return;
        nm.CreateNotificationChannel(new NotificationChannel(Channel, "Monitoring (running)", NotificationImportance.Low)
        { Description = "Shown while NetRecon re-scans a site on a schedule." });
        nm.CreateNotificationChannel(new NotificationChannel(ChangesChannel, "Network changes", NotificationImportance.Default)
        { Description = "New devices, new open ports or new findings found by monitoring." });
    }

    private static Notification Build(Context c, string title, string text, string channel, bool ongoing)
    {
        var open = c.PackageManager?.GetLaunchIntentForPackage(c.PackageName ?? "");
        PendingIntent? pi = open is null ? null
            : PendingIntent.GetActivity(c, 0, open, PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);
        var b = new NotificationCompat.Builder(c, channel)
            .SetContentTitle(title)
            .SetContentText(text)
            .SetStyle(new NotificationCompat.BigTextStyle().BigText(text))
            .SetSmallIcon(Resource.Drawable.ic_stat_netrecon)
            .SetOngoing(ongoing)
            .SetOnlyAlertOnce(true)
            .SetAutoCancel(!ongoing);
        if (pi is not null) b.SetContentIntent(pi);
        return b.Build()!;
    }

    /// <summary>A separate, dismissable notification when monitoring finds changes.</summary>
    public static void PostChange(Context c, string title, string text)
    {
        try
        {
            EnsureChannels(c);
            NotificationManagerCompat.From(c).Notify(++_changeId, Build(c, title, text, ChangesChannel, ongoing: false));
        }
        catch { }
    }
}
