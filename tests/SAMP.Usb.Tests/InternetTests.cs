using System.Net;
using SAMP.Core;
using SAMP.Usb;

namespace SAMP.Tests;

public class NetworkRangesTests
{
    private static bool IsBlocked(string blocked, string ip)
    {
        var addr = IPAddress.Parse(ip);
        var bytes = addr.GetAddressBytes();
        UInt128 v = 0;
        foreach (var b in bytes) v = (v << 8) | b;
        var v6 = bytes.Length == 16;
        return NetworkRanges.ParseFirewallString(blocked).Any(r => r.V6 == v6 && v >= r.Start && v <= r.End);
    }

    private static string Blocked(string? adminAllowed) =>
        NetworkRanges.BlockedFirewallString(NetworkRanges.Parse(adminAllowed).Ranges);

    [Fact]
    public void Default_private_ranges_produce_exactly_the_public_space()
    {
        var blocked = Blocked(NetworkRanges.DefaultText());
        Assert.Equal(
            "1.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255,128.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255," +
            "172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            blocked);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("1.1.1.1", true)]
    [InlineData("142.250.77.14", true)]
    [InlineData("172.15.255.255", true)]     // just below 172.16/12
    [InlineData("172.32.0.0", true)]         // just above it
    [InlineData("100.64.0.1", true)]         // carrier-grade NAT is not "local" unless the Admin says so
    [InlineData("10.1.2.3", false)]
    [InlineData("172.31.18.136", false)]     // the internal proxy from the field
    [InlineData("192.168.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.10.10", false)]
    [InlineData("224.0.0.251", false)]       // mDNS multicast
    [InlineData("255.255.255.255", false)]   // DHCP broadcast
    [InlineData("0.0.0.0", false)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("::1", false)]
    [InlineData("ff02::1", false)]
    public void Local_traffic_is_never_blocked_and_public_traffic_always_is(string ip, bool shouldBeBlocked) =>
        Assert.Equal(shouldBeBlocked, IsBlocked(Blocked(NetworkRanges.DefaultText()), ip));

    [Fact]
    public void An_extra_allowed_subnet_punches_a_hole_in_the_block()
    {
        var blocked = Blocked(NetworkRanges.DefaultText() + "\n203.0.113.0/24   # SentinelOne gateway");
        Assert.False(IsBlocked(blocked, "203.0.113.7"));
        Assert.False(IsBlocked(blocked, "203.0.113.0"));
        Assert.False(IsBlocked(blocked, "203.0.113.255"));
        Assert.True(IsBlocked(blocked, "203.0.112.255"));
        Assert.True(IsBlocked(blocked, "203.0.114.0"));
        Assert.True(IsBlocked(blocked, "8.8.8.8"));
    }

    [Fact]
    public void Single_hosts_ranges_and_dotted_masks_are_understood()
    {
        var blocked = Blocked("52.1.2.3\n52.9.0.1-52.9.0.9\n44.0.0.0/255.0.0.0");
        Assert.False(IsBlocked(blocked, "52.1.2.3"));
        Assert.True(IsBlocked(blocked, "52.1.2.4"));
        Assert.False(IsBlocked(blocked, "52.9.0.5"));
        Assert.True(IsBlocked(blocked, "52.9.0.10"));
        Assert.False(IsBlocked(blocked, "44.200.1.1"));
        Assert.True(IsBlocked(blocked, "10.1.1.1"));   // the private ranges are only allowed if listed (the Admin replaced the default list)
    }

    [Fact]
    public void An_extra_ipv6_range_is_honoured()
    {
        var blocked = Blocked("2001:db8::/32");
        Assert.False(IsBlocked(blocked, "2001:db8::1"));
        Assert.True(IsBlocked(blocked, "2001:4860:4860::8888"));
    }

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("not-an-address")]
    [InlineData("10.0.0.5-10.0.0.1")]      // backwards
    [InlineData("10.0.0.1-2001:db8::1")]   // mixed families
    [InlineData("300.1.1.1")]
    public void Garbage_is_reported_not_swallowed(string entry)
    {
        var r = NetworkRanges.Parse("10.0.0.0/8\n" + entry);
        Assert.Equal([entry], r.Errors);
        Assert.Single(r.Ranges);
    }

    [Fact]
    public void Comments_commas_and_blank_lines_are_ignored_and_entries_are_normalised()
    {
        var r = NetworkRanges.Parse("# local\n10.1.2.3/8, 192.168.5.9/16 ;172.31.18.136\n\n");
        Assert.Empty(r.Errors);
        Assert.Equal(["10.0.0.0/8", "192.168.0.0/16", "172.31.18.136"], r.Canonical);
    }

    [Fact]
    public void Allowing_everything_leaves_nothing_to_block() =>
        Assert.Equal("", Blocked("0.0.0.0/0\n::/0"));

    [Fact]
    public void Firewall_output_is_compared_by_meaning_not_by_spelling()
    {
        // Windows may report single hosts as "/255.255.255.255", reorder entries, or merge ranges.
        Assert.True(NetworkRanges.SameAddresses("1.2.3.4/255.255.255.255,5.0.0.0-5.0.0.9", "5.0.0.0-5.0.0.9,1.2.3.4"));
        Assert.True(NetworkRanges.SameAddresses("5.0.0.0-5.0.0.4,5.0.0.5-5.0.0.9", "5.0.0.0-5.0.0.9"));
        Assert.False(NetworkRanges.SameAddresses("5.0.0.0-5.0.0.9", "5.0.0.0-5.0.0.10"));
    }
}

public class InternetAccessManagerTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly FakeNetBlocker _blocker = new();
    private readonly InternetAccessManager _m;
    private readonly User _admin;

    public InternetAccessManagerTests()
    {
        _admin = _e.Admin();
        _m = Create();
    }

    private InternetAccessManager Create(Func<DateTime>? boot = null) =>
        new(new SAMP.Data.SqliteUnblockSessionStore(_e.Db, SAMP.Data.SqliteUnblockSessionStore.InternetTable),
            _blocker, _e.Settings, _e.Audit, _e.Clock, boot);

    private void Enable() => _m.SetEnabled(_admin.Id, Role.Admin, true);
    public void Dispose() => _e.Dispose();

    private InternetAccessManager CreateNotifying(List<string> notices) =>
        new(new SAMP.Data.SqliteUnblockSessionStore(_e.Db, SAMP.Data.SqliteUnblockSessionStore.InternetTable),
            _blocker, _e.Settings, _e.Audit, _e.Clock, onBlocked: notices.Add);

    [Fact]
    public void The_apipa_range_is_in_the_default_allowed_list_and_stays_reachable()
    {
        Assert.Contains("169.254.0.0/16", NetworkRanges.DefaultAllowed);
        Assert.Contains("169.254.0.0/16", NetworkRanges.DefaultText());
        // even a saved list without it cannot cut it off (built-in)
        Assert.DoesNotContain("169.254.", NetworkRanges.BlockedFirewallString(NetworkRanges.Parse("10.0.0.0/8").Ranges).Replace("169.254.0.0-", "X"));
    }

    [Fact]
    public void A_manual_block_and_an_expiry_each_raise_one_notice_but_enabling_does_not()
    {
        var notices = new List<string>();
        var m = CreateNotifying(notices);
        m.SetEnabled(_admin.Id, Role.Admin, true);
        Assert.Empty(notices);                                     // turning the feature on is not "a block happening"

        m.Unblock(_admin.Id, Role.Admin, 30);
        Assert.Empty(notices);                                     // opening a window is not a block

        m.BlockNow(_admin.Id);
        Assert.Single(notices);
        Assert.Contains("blocked", notices[0]);

        m.Unblock(_admin.Id, Role.Admin, 30);
        _e.Clock.Advance(TimeSpan.FromMinutes(31));
        m.Tick();
        Assert.Equal(2, notices.Count);
        Assert.Contains("time is over", notices[1]);               // the automatic re-block says why
    }

    [Fact]
    public void A_failing_notice_handler_never_breaks_the_block()
    {
        var m = new InternetAccessManager(new SAMP.Data.SqliteUnblockSessionStore(_e.Db, SAMP.Data.SqliteUnblockSessionStore.InternetTable),
            _blocker, _e.Settings, _e.Audit, _e.Clock, onBlocked: _ => throw new InvalidOperationException("boom"));
        m.SetEnabled(_admin.Id, Role.Admin, true);
        m.Unblock(_admin.Id, Role.Admin, 30);
        m.BlockNow(_admin.Id);
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Off_by_default_so_installing_never_cuts_a_machine_off()
    {
        Assert.False(_m.GetStatus().Enabled);
        _m.Reconcile();
        _m.Tick();
        Assert.False(_blocker.Blocked);
        Assert.Throws<InvalidOperationException>(() => _m.Unblock(_admin.Id, Role.Admin));
    }

    [Fact]
    public void Enabling_blocks_at_once_with_the_default_local_ranges_left_alone()
    {
        Enable();
        Assert.True(_blocker.Blocked);
        Assert.True(_m.GetStatus().IsBlocked);
        Assert.StartsWith("1.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255", _blocker.Addresses);
    }

    [Theory]
    [InlineData(Role.Operator)]
    [InlineData(Role.Viewer)]
    public void Only_an_admin_can_change_anything(Role role)
    {
        Enable();
        Assert.Throws<UnauthorizedAccessException>(() => _m.Unblock(_admin.Id, role));
        Assert.Throws<UnauthorizedAccessException>(() => _m.Unblock(_admin.Id, role, untilReboot: true));
        Assert.Throws<UnauthorizedAccessException>(() => _m.SetEnabled(_admin.Id, role, false));
        Assert.Throws<UnauthorizedAccessException>(() => _m.SetAllowedNetworks(_admin.Id, role, "10.0.0.0/8"));
        Assert.Throws<UnauthorizedAccessException>(() => _m.SetDuration(_admin.Id, role, 30));
        Assert.Throws<UnauthorizedAccessException>(() => _m.SetMaxMinutes(_admin.Id, role, 600));
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void A_timed_window_opens_the_internet_and_closes_exactly_at_expiry()
    {
        Enable();
        var s = _m.Unblock(_admin.Id, Role.Admin);
        Assert.False(_blocker.Blocked);
        Assert.Equal(TimeSpan.FromHours(2), s.ExpiresAtUtc - s.UnblockedAtUtc);

        _e.Clock.Advance(TimeSpan.FromMinutes(119) + TimeSpan.FromSeconds(30));
        _m.Tick();
        Assert.False(_blocker.Blocked);

        _e.Clock.Advance(TimeSpan.FromSeconds(30));
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.Contains(_e.Audit.Query(30), a => a.Action == "net.autoblock");
    }

    [Fact]
    public void Duration_is_limited_by_the_configured_minimum_and_maximum()
    {
        Enable();
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.Unblock(_admin.Id, Role.Admin, 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.Unblock(_admin.Id, Role.Admin, 1441));
        _m.SetMaxMinutes(_admin.Id, Role.Admin, 60);
        Assert.Equal(60, _m.GetDurationMinutes());       // the default 120 is pulled down to the new maximum
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.Unblock(_admin.Id, Role.Admin, 61));
        _m.Unblock(_admin.Id, Role.Admin, 60);
        Assert.False(_blocker.Blocked);
    }

    [Fact]
    public void A_second_unblock_is_refused_until_blocked_again()
    {
        Enable();
        _m.Unblock(_admin.Id, Role.Admin, 30);
        Assert.Throws<InvalidOperationException>(() => _m.Unblock(_admin.Id, Role.Admin, 30));
        _m.BlockNow(_admin.Id);
        Assert.True(_blocker.Blocked);
        _m.Unblock(_admin.Id, Role.Admin, 30);
        Assert.False(_blocker.Blocked);
    }

    [Fact]
    public void Until_reboot_survives_a_service_restart_but_ends_after_a_real_reboot()
    {
        Enable();
        var s = _m.Unblock(_admin.Id, Role.Admin, untilReboot: true);
        Assert.True(_m.GetStatus().UntilReboot);
        for (var i = 0; i < 6 * 60; i++) { _e.Clock.Advance(TimeSpan.FromSeconds(30)); _m.Tick(); }
        Assert.False(_blocker.Blocked);

        Create(boot: () => s.UnblockedAtUtc.AddHours(-1)).Reconcile();   // same boot: still open
        Assert.False(_blocker.Blocked);

        Create(boot: () => s.UnblockedAtUtc.AddMinutes(10)).Reconcile(); // booted after the unblock
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Until_reboot_ends_after_a_long_service_outage_even_if_uptime_did_not_reset()
    {
        Enable();
        var s = _m.Unblock(_admin.Id, Role.Admin, untilReboot: true);
        _e.Clock.Advance(TimeSpan.FromMinutes(20));
        Create(boot: () => s.UnblockedAtUtc.AddDays(-3)).Reconcile();   // Fast Startup: uptime kept, service was down
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Deleting_the_rule_by_hand_is_noticed_undone_and_logged()
    {
        Enable();
        _blocker.Tamper();
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.Contains(_e.Audit.Query(30), a => a.Action == "tamper.net_drift");
    }

    [Fact]
    public void An_open_window_is_not_treated_as_tampering()
    {
        Enable();
        _m.Unblock(_admin.Id, Role.Admin, 30);
        _m.Tick();
        Assert.False(_blocker.Blocked);
        Assert.DoesNotContain(_e.Audit.Query(30), a => a.Action == "tamper.net_drift");
    }

    [Fact]
    public void Clock_rollback_during_a_window_blocks()
    {
        Enable();
        _m.Unblock(_admin.Id, Role.Admin, 60);
        _e.Clock.Advance(TimeSpan.FromMinutes(10));
        _m.Tick();
        _e.Clock.Advance(TimeSpan.FromMinutes(-30));
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.Contains(_e.Audit.Query(30), a => a.Action == "tamper.net_clock");
    }

    [Fact]
    public void Reconcile_after_downtime_past_expiry_blocks_immediately()
    {
        Enable();
        _m.Unblock(_admin.Id, Role.Admin, 30);
        _e.Clock.Advance(TimeSpan.FromHours(5));
        Create().Reconcile();
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Custom_networks_are_validated_saved_and_applied()
    {
        Enable();
        var ex = Assert.Throws<ArgumentException>(() => _m.SetAllowedNetworks(_admin.Id, Role.Admin, "10.0.0.0/8\nbanana"));
        Assert.Contains("banana", ex.Message);
        Assert.Equal(NetworkRanges.DefaultText(), _m.GetAllowedNetworksText());   // a rejected list changes nothing

        _m.SetAllowedNetworks(_admin.Id, Role.Admin, "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n203.0.113.0/24");
        Assert.False(IsBlockedByRule("203.0.113.9"));
        Assert.True(IsBlockedByRule("8.8.8.8"));
        Assert.Contains(_e.Audit.Query(30), a => a.Action == "settings.net_networks");
    }

    [Fact]
    public void Disabling_removes_the_rule_and_ends_any_open_window()
    {
        Enable();
        _m.Unblock(_admin.Id, Role.Admin, 30);
        _m.SetEnabled(_admin.Id, Role.Admin, false);
        Assert.False(_blocker.Blocked);
        Assert.False(_m.GetStatus().Enabled);
        _m.Tick();
        Assert.False(_blocker.Blocked);   // not managed any more: the watchdog must not bring it back
    }

    [Fact]
    public void A_failed_firewall_call_does_not_leave_a_window_open()
    {
        Enable();
        _blocker.FailNext = true;
        Assert.Throws<InvalidOperationException>(() => _m.Unblock(_admin.Id, Role.Admin, 30));
        Assert.True(_blocker.Blocked);
        Assert.True(_m.GetStatus().IsBlocked);
    }

    private bool IsBlockedByRule(string ip)
    {
        var v = IPAddress.Parse(ip).GetAddressBytes().Aggregate((UInt128)0, (acc, b) => (acc << 8) | b);
        return _blocker.Blocked && NetworkRanges.ParseFirewallString(_blocker.Addresses).Any(r => !r.V6 && v >= r.Start && v <= r.End);
    }
}
