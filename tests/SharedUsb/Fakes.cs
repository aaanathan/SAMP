using SAMP.Core;
using SAMP.Usb;

namespace SAMP.Tests;

public sealed class FakeRegistry : IRegistryAccess
{
    public Dictionary<string, Dictionary<string, object>> Keys { get; } = new(StringComparer.OrdinalIgnoreCase);

    public void SetDword(string key, string name, int value) => Put(key, name, value);
    public void SetString(string key, string name, string value) => Put(key, name, value);
    public int? GetDword(string key, string name) =>
        Keys.TryGetValue(key, out var k) && k.TryGetValue(name, out var v) && v is int i ? i : null;
    public IReadOnlyList<string> GetStringValues(string key) =>
        Keys.TryGetValue(key, out var k) ? k.Values.OfType<string>().ToList() : new List<string>();
    public void DeleteSubKeyTree(string key)
    {
        foreach (var k in Keys.Keys.Where(k => k.Equals(key, StringComparison.OrdinalIgnoreCase) || k.StartsWith(key + "\\", StringComparison.OrdinalIgnoreCase)).ToList())
            Keys.Remove(k);
    }
    private void Put(string key, string name, object v)
    {
        if (!Keys.TryGetValue(key, out var k)) Keys[key] = k = new(StringComparer.OrdinalIgnoreCase);
        k[name] = v;
    }
}

public sealed class FakeBlocker : IUsbBlocker
{
    public bool Blocked { get; set; } = true;
    public int ApplyCount { get; private set; }
    public bool FailNext { get; set; }
    public bool FailAlways { get; set; }
    public bool FailRead { get; set; }
    public void Apply(bool globalBlocked, IReadOnlyList<BlockRule> rules)
    {
        if (FailAlways) throw new InvalidOperationException("registry unavailable");
        if (FailNext) { FailNext = false; throw new InvalidOperationException("boom"); }
        Blocked = globalBlocked; ApplyCount++;
    }
    public bool IsGloballyBlocked() => FailRead ? throw new UnauthorizedAccessException("denied") : Blocked;
}

public sealed class FakeDevices : IDeviceController
{
    public List<DeviceInfo> Devices { get; } = new();
    public List<(string Id, bool Enabled)> Calls { get; } = new();
    public List<string> Revived { get; } = new();
    /// <summary>Switching these devices off (or on) fails, like pnputil refusing.</summary>
    public HashSet<string> FailSetEnabledFor { get; } = new();
    public bool FailRevive { get; set; }
    public IReadOnlyList<DeviceInfo> Enumerate() => Devices.ToList();
    public void SetEnabled(string instanceId, bool enabled)
    {
        Calls.Add((instanceId, enabled));
        if (FailSetEnabledFor.Contains(instanceId)) throw new InvalidOperationException($"pnputil exited with 1 for {instanceId}");
        var i = Devices.FindIndex(d => d.InstanceId == instanceId);
        if (i >= 0) Devices[i] = Devices[i] with { Enabled = enabled, ProblemCode = enabled ? 0 : DeviceProblem.Disabled };
    }
    public void Revive(string instanceId)
    {
        Revived.Add(instanceId);
        if (FailRevive) throw new InvalidOperationException("pnputil could not restart the device");
        var i = Devices.FindIndex(d => d.InstanceId == instanceId);
        if (i >= 0) Devices[i] = Devices[i] with { Enabled = true, ProblemCode = 0 };
    }
}

public sealed class FakeNetBlocker : INetworkBlocker
{
    public bool Blocked { get; private set; }
    public string Addresses { get; private set; } = "";
    public int ApplyCount { get; private set; }
    public bool FailNext { get; set; }

    public void Apply(bool blocked, string blockedAddresses)
    {
        if (FailNext) { FailNext = false; throw new InvalidOperationException("firewall unavailable"); }
        Blocked = blocked; Addresses = blocked ? blockedAddresses : ""; ApplyCount++;
    }

    public bool IsInSync(bool blocked, string blockedAddresses) =>
        blocked ? Blocked && NetworkRanges.SameAddresses(Addresses, blockedAddresses) : !Blocked;

    /// <summary>Someone deletes the rule by hand.</summary>
    public void Tamper() { Blocked = false; Addresses = ""; }
}
