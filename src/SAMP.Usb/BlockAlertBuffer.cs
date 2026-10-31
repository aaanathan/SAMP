using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// The last few blocked devices, in memory. The app polls this to show its "device blocked" popup, so a poll is a cheap lookup
/// and never reads the encrypted logs. Nothing here is persisted: after a service restart alerts simply start again from 1,
/// which the app notices (the latest id went down) and does not replay.
/// </summary>
public sealed class BlockAlertBuffer(IClock clock, int capacity = 50) : IDeviceBlockNotifier
{
    private readonly object _lock = new();
    private readonly List<DeviceBlockAlert> _items = new();
    private long _last;

    /// <summary>Raised (outside the lock) for every new alert.</summary>
    public event Action<DeviceBlockAlert>? AlertAdded;

    public long LatestId { get { lock (_lock) return _last; } }

    public void DeviceBlocked(DeviceInfo device, string reason)
    {
        DeviceBlockAlert alert;
        lock (_lock)
        {
            alert = new DeviceBlockAlert(
                ++_last, clock.UtcNow,
                string.IsNullOrWhiteSpace(device.Name) ? "USB device" : device.Name.Trim(),
                UsbClassNames.Describe(device.ClassCode, device.IsMassStorage),
                device.VendorId, device.ProductId, reason);
            _items.Add(alert);
            if (_items.Count > capacity) _items.RemoveRange(0, _items.Count - capacity);
        }
        AlertAdded?.Invoke(alert);
    }

    /// <summary>Alerts with an id greater than <paramref name="afterId"/>, oldest first.</summary>
    public IReadOnlyList<DeviceBlockAlert> Since(long afterId)
    {
        lock (_lock) return _items.Where(a => a.Id > afterId).ToList();
    }
}
