using SAMP.Client;
using SAMP.Core;

namespace SAMP.App.Core;

/// <summary>
/// What the app was started with. <c>--tray</c>: start quietly in the notification area without opening the window (autostart and the
/// service use this). <c>--alert &lt;payload&gt;</c>: the service started the app because a device was just blocked and nobody had the app
/// running; show those devices at once.
/// </summary>
public sealed record StartupOptions(bool Tray, IReadOnlyList<BlockAlertInfo> Alerts)
{
    public static readonly StartupOptions Default = new(false, Array.Empty<BlockAlertInfo>());

    public static StartupOptions Parse(IEnumerable<string>? args)
    {
        var tray = false;
        IReadOnlyList<BlockAlertInfo> alerts = Array.Empty<BlockAlertInfo>();
        var list = (args ?? []).ToList();
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i].Equals("--tray", StringComparison.OrdinalIgnoreCase)) tray = true;
            else if (list[i].Equals("--alert", StringComparison.OrdinalIgnoreCase) && i + 1 < list.Count &&
                     BlockAlertPayload.TryDecode(list[++i], out var decoded))
                alerts = decoded.Select(a => new BlockAlertInfo(a.Id, a.TimestampUtc, a.Name, a.ClassName, a.VendorId, a.ProductId, a.Reason)).ToList();
            // anything else is ignored: a damaged or unknown argument must never stop the app from starting
        }
        return new StartupOptions(tray, alerts);
    }
}
