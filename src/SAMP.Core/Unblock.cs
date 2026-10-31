namespace SAMP.Core;

public sealed class UnblockSession
{
    public long Id { get; set; }
    public long UserId { get; set; }
    public DateTime UnblockedAtUtc { get; set; }
    public DateTime ExpiresAtUtc { get; set; }
    /// <summary>Watermark updated each watchdog tick; used to detect the clock being set backwards.</summary>
    public DateTime LastSeenUtc { get; set; }
    public DateTime? EndedAtUtc { get; set; }
    public string? EndReason { get; set; }

    /// <summary>Stored as the expiry of an "until reboot" session, so no schema change is needed; the session ends when the PC restarts.</summary>
    public static readonly DateTime UntilRebootExpiry = new(9999, 12, 31, 0, 0, 0, DateTimeKind.Utc);
    public bool UntilReboot => ExpiresAtUtc >= UntilRebootExpiry;
}

public sealed record UnblockStatus(bool IsBlocked, long? SessionId, DateTime? ExpiresAtUtc, TimeSpan? Remaining, long? UserId = null, bool UntilReboot = false);

public interface IUnblockSessionStore
{
    long Add(UnblockSession s);
    UnblockSession? GetActive();
    void End(long id, DateTime atUtc, string reason);
    void Touch(long id, DateTime lastSeenUtc);
    void SetExpiry(long id, DateTime expiresAtUtc);
}

public interface IBlockRuleStore
{
    IReadOnlyList<BlockRule> List();
    long Add(BlockRule r);
    void Update(BlockRule r);
    void Delete(long id);
}

/// <summary>Applies the effective policy to the OS (registry/device-install restrictions).</summary>
public interface IUsbBlocker
{
    void Apply(bool globalBlocked, IReadOnlyList<BlockRule> rules);
    /// <summary>True when the OS currently carries the global mass-storage block.</summary>
    bool IsGloballyBlocked();
}

/// <summary>Enumerates and enables/disables already-attached devices.</summary>
public interface IDeviceController
{
    IReadOnlyList<DeviceInfo> Enumerate();
    void SetEnabled(string instanceId, bool enabled);
    /// <summary>
    /// Makes a device that is present but has no working driver (because a device-install restriction refused it) install its driver now
    /// that the restriction is gone, without unplugging it.
    /// </summary>
    void Revive(string instanceId);
}
