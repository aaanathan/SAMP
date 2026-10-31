using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SAMP.Core;

namespace SAMP.Usb;

/// <summary>
/// Blocks outbound traffic to the given (public) addresses with one Windows Firewall rule. Traffic to every other address -
/// the local subnets, an internal proxy, anything the Admin allowed - is not touched. Uses the firewall COM API
/// (HNetCfg.FwPolicy2), so it does not depend on the language of command-line output.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallBlocker : INetworkBlocker
{
    public const string RuleName = "SAMP - Block internet";
    private const int DirectionOut = 2;      // NET_FW_RULE_DIR_OUT
    private const int ActionBlock = 0;       // NET_FW_ACTION_BLOCK
    private const int ProfilesAll = 0x7FFFFFFF;   // NET_FW_PROFILE2_ALL

    public void Apply(bool blocked, string blockedAddresses)
    {
        dynamic policy = NewPolicy();
        dynamic rules = policy.Rules;

        if (blocked && Matches(FindRule(rules), blockedAddresses)) return;   // already exactly right: do not churn the firewall

        RemoveAll(rules);
        if (!blocked) return;

        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!)!;
        rule.Name = RuleName;
        rule.Description = "Managed by SAMP - StandAlone Machine Protector. Blocks public internet destinations; local and allowed networks are not affected.";
        rule.Grouping = "SAMP";
        rule.Direction = DirectionOut;
        rule.Action = ActionBlock;
        rule.Profiles = ProfilesAll;
        rule.RemoteAddresses = blockedAddresses;
        rule.Enabled = true;
        rules.Add(rule);
    }

    public bool IsInSync(bool blocked, string blockedAddresses)
    {
        dynamic policy = NewPolicy();
        dynamic? rule = FindRule(policy.Rules);
        return blocked ? Matches(rule, blockedAddresses) : rule == null;
    }

    private static dynamic NewPolicy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    private static dynamic? FindRule(dynamic rules)
    {
        foreach (dynamic r in rules)
        {
            string name = r.Name;
            if (string.Equals(name, RuleName, StringComparison.OrdinalIgnoreCase)) return r;
        }
        return null;
    }

    private static bool Matches(dynamic? rule, string blockedAddresses)
    {
        if (rule == null) return false;
        try
        {
            return (bool)rule.Enabled
                   && (int)rule.Direction == DirectionOut
                   && (int)rule.Action == ActionBlock
                   && NetworkRanges.SameAddresses((string?)rule.RemoteAddresses, blockedAddresses);
        }
        catch (COMException) { return false; }
    }

    private static void RemoveAll(dynamic rules)
    {
        // Remove() takes out one rule per call; a few passes also clear accidental duplicates.
        for (var i = 0; i < 10 && FindRule(rules) != null; i++) rules.Remove(RuleName);
    }
}
