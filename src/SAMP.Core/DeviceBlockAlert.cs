namespace SAMP.Core;

/// <summary>A device that SAMP has just blocked. <see cref="Id"/> grows with every alert so a client can ask for "everything after N".</summary>
public sealed record DeviceBlockAlert(long Id, DateTime TimestampUtc, string Name, string ClassName, string? VendorId, string? ProductId, string Reason);

/// <summary>Told whenever SAMP disables a device. The service has no screen of its own; the app in the user's session shows the alert.</summary>
public interface IDeviceBlockNotifier
{
    void DeviceBlocked(DeviceInfo device, string reason);
}
