using SAMP.Core;
using SAMP.Usb;

namespace SAMP.Tests;

public class RuleEvaluatorTests
{
    private static DeviceInfo Stick(string vid = "0951", string pid = "1666", string? serial = "SER1") =>
        new(@"USB\VID_" + vid + "&PID_" + pid + "\\" + serial, vid, pid, serial, "08", null, "Stick", true);

    private static BlockRule R(BlockMatchType t, string v, RuleAction a, RuleScope s = RuleScope.Always, long id = 1) =>
        new() { Id = id, Name = "r" + id, MatchType = t, Value = v, Action = a, Scope = s };

    [Fact]
    public void Mass_storage_follows_global_state_without_rules()
    {
        Assert.Equal(DeviceDecision.Block, RuleEvaluator.Evaluate(Stick(), [], globalBlocked: true).Decision);
        Assert.Equal(DeviceDecision.Allow, RuleEvaluator.Evaluate(Stick(), [], globalBlocked: false).Decision);
    }

    [Fact]
    public void Non_mass_storage_is_untouched()
    {
        var kbd = new DeviceInfo(null, "046D", "C31C", null, "03", null, "Keyboard", false);
        Assert.Equal(DeviceDecision.Allow, RuleEvaluator.Evaluate(kbd, [], true).Decision);
    }

    [Fact]
    public void Serial_allow_beats_class_block_and_most_specific_wins()
    {
        var rules = new[]
        {
            R(BlockMatchType.DeviceClass, "08", RuleAction.Block, id: 1),
            R(BlockMatchType.VendorId, "0951", RuleAction.Block, id: 2),
            R(BlockMatchType.Serial, "0951:1666:ser1", RuleAction.Allow, id: 3),
        };
        var e = RuleEvaluator.Evaluate(Stick(), rules, true);
        Assert.Equal(DeviceDecision.Allow, e.Decision);
        Assert.Equal(3, e.RuleId);
        // another serial of the same model is still blocked
        Assert.Equal(DeviceDecision.Block, RuleEvaluator.Evaluate(Stick(serial: "OTHER"), rules, true).Decision);
    }

    [Fact]
    public void Block_beats_allow_at_equal_specificity()
    {
        var rules = new[]
        {
            R(BlockMatchType.VendorProduct, "0951:1666", RuleAction.Allow, id: 1),
            R(BlockMatchType.VendorProduct, "0951:1666", RuleAction.Block, id: 2),
        };
        Assert.Equal(DeviceDecision.Block, RuleEvaluator.Evaluate(Stick(), rules, false).Decision);
    }

    [Fact]
    public void Explicit_block_rule_stays_in_force_while_unblocked_unless_only_when_locked()
    {
        var always = new[] { R(BlockMatchType.VendorId, "0951", RuleAction.Block) };
        var locked = new[] { R(BlockMatchType.VendorId, "0951", RuleAction.Block, RuleScope.OnlyWhenLocked) };
        Assert.Equal(DeviceDecision.Block, RuleEvaluator.Evaluate(Stick(), always, globalBlocked: false).Decision);
        Assert.Equal(DeviceDecision.Allow, RuleEvaluator.Evaluate(Stick(), locked, globalBlocked: false).Decision);
    }

    [Fact]
    public void Disabled_rules_and_serial_rules_on_serialless_devices_do_not_match()
    {
        var disabled = R(BlockMatchType.VendorId, "0951", RuleAction.Block); disabled.Enabled = false;
        Assert.Equal(DeviceDecision.Allow, RuleEvaluator.Evaluate(Stick(), [disabled], false).Decision);
        var serialRule = R(BlockMatchType.Serial, "0951:1666:SER1", RuleAction.Block);
        Assert.False(RuleEvaluator.Matches(serialRule, Stick(serial: null)));
    }

    [Theory]
    [InlineData(BlockMatchType.VendorId, "0951", true)]
    [InlineData(BlockMatchType.VendorId, "951", true)]
    [InlineData(BlockMatchType.VendorId, "ZZZZ", false)]
    [InlineData(BlockMatchType.VendorProduct, "0951:1666", true)]
    [InlineData(BlockMatchType.VendorProduct, "0951", false)]
    [InlineData(BlockMatchType.Serial, "0951:1666", false)]
    [InlineData(BlockMatchType.Serial, "0951:1666:ABC", true)]
    [InlineData(BlockMatchType.DeviceClass, "08", true)]
    [InlineData(BlockMatchType.DeviceClass, "{4d36e967-e325-11ce-bfc1-08002be10318}", true)]
    [InlineData(BlockMatchType.DeviceClass, "xyz", false)]
    public void Validator(BlockMatchType t, string v, bool ok)
    {
        var err = RuleValidator.Validate(new BlockRule { Name = "n", MatchType = t, Value = v });
        Assert.Equal(ok, err == null);
    }
}

public class PolicyCompilerAndBlockerTests
{
    [Fact]
    public void Global_block_denies_mass_storage_and_sets_class_wide_switches()
    {
        var reg = new FakeRegistry();
        var b = new RegistryUsbBlocker(reg);
        b.Apply(true, []);
        Assert.True(b.IsGloballyBlocked());
        Assert.Equal(4, reg.GetDword(RegistryUsbBlocker.UsbStorKey, "Start"));
        Assert.Equal(1, reg.GetDword(RegistryUsbBlocker.RemovableStorageKey, "Deny_Read"));

        b.Apply(false, []);
        Assert.False(b.IsGloballyBlocked());
        Assert.Equal(3, reg.GetDword(RegistryUsbBlocker.UsbStorKey, "Start"));
        Assert.Null(reg.GetDword(RegistryUsbBlocker.RemovableStorageKey, "Deny_Read"));
    }

    [Fact]
    public void Allow_rules_use_layered_policy_and_avoid_class_wide_switches()
    {
        var reg = new FakeRegistry();
        var b = new RegistryUsbBlocker(reg);
        b.Apply(true, [new BlockRule { Name = "ok", MatchType = BlockMatchType.Serial, Value = "0951:1666:S1", Action = RuleAction.Allow }]);
        Assert.Equal(1, reg.GetDword(RegistryUsbBlocker.RestrictionsKey, "AllowDenyLayered"));
        Assert.Contains(@"USB\VID_0951&PID_1666\S1", reg.GetStringValues(RegistryUsbBlocker.RestrictionsKey + @"\AllowInstanceIDs"));
        Assert.Equal(3, reg.GetDword(RegistryUsbBlocker.UsbStorKey, "Start"));
        Assert.True(b.IsGloballyBlocked());
    }

    [Fact]
    public void Rules_compile_to_expected_lists_and_only_when_locked_rules_drop_out_when_unblocked()
    {
        var rules = new[]
        {
            new BlockRule { Name = "a", MatchType = BlockMatchType.VendorId, Value = "0951", Action = RuleAction.Block },
            new BlockRule { Name = "b", MatchType = BlockMatchType.VendorProduct, Value = "1234:abcd", Action = RuleAction.Block, Scope = RuleScope.OnlyWhenLocked },
            new BlockRule { Name = "c", MatchType = BlockMatchType.DeviceClass, Value = "{4d36e967-e325-11ce-bfc1-08002be10318}", Action = RuleAction.Block },
        };
        var locked = DeviceInstallPolicy.Compile(rules, true);
        Assert.Contains(@"USB\VID_0951", locked.DenyDeviceIds);
        Assert.Contains(@"USB\VID_1234&PID_ABCD", locked.DenyDeviceIds);
        Assert.Contains("{4D36E967-E325-11CE-BFC1-08002BE10318}", locked.DenyClasses);
        Assert.Contains(DeviceInstallPolicy.MassStorageCompatibleId, locked.DenyDeviceIds);

        var open = DeviceInstallPolicy.Compile(rules, false);
        Assert.DoesNotContain(DeviceInstallPolicy.MassStorageCompatibleId, open.DenyDeviceIds);
        Assert.DoesNotContain(@"USB\VID_1234&PID_ABCD", open.DenyDeviceIds);
        Assert.Contains(@"USB\VID_0951", open.DenyDeviceIds);
    }

    [Fact]
    public void Apply_is_idempotent_and_removes_stale_entries()
    {
        var reg = new FakeRegistry();
        var b = new RegistryUsbBlocker(reg);
        var rule = new BlockRule { Name = "a", MatchType = BlockMatchType.VendorId, Value = "0951", Action = RuleAction.Block };
        b.Apply(true, [rule]); b.Apply(true, [rule]);
        Assert.Equal(2, reg.GetStringValues(RegistryUsbBlocker.RestrictionsKey + @"\DenyDeviceIDs").Count);
        b.Apply(true, []);
        Assert.Single(reg.GetStringValues(RegistryUsbBlocker.RestrictionsKey + @"\DenyDeviceIDs"));
    }
}

public class UnblockManagerTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _blocker = new();
    private readonly FakeDevices _devices = new();
    private readonly UnblockManager _m;
    private readonly User _admin;

    public UnblockManagerTests()
    {
        _m = Create();
        _admin = _e.Admin();
    }

    private UnblockManager Create() => new(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock);
    public void Dispose() => _e.Dispose();

    [Fact]
    public void Default_window_is_two_hours_and_auto_blocks_exactly_at_expiry()
    {
        var s = _m.Unblock(_admin.Id, Role.Admin);
        Assert.False(_blocker.Blocked);
        Assert.Equal(TimeSpan.FromHours(2), s.ExpiresAtUtc - s.UnblockedAtUtc);

        _e.Clock.Advance(TimeSpan.FromMinutes(119) + TimeSpan.FromSeconds(30));
        _m.Tick();
        Assert.False(_blocker.Blocked);
        Assert.False(_m.GetStatus().IsBlocked);

        _e.Clock.Advance(TimeSpan.FromSeconds(30)); // 120:00
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.True(_m.GetStatus().IsBlocked);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "usb.autoblock");
    }

    [Fact]
    public void Until_reboot_never_times_out_but_survives_a_service_restart()
    {
        var s = _m.Unblock(_admin.Id, Role.Admin, untilReboot: true);
        Assert.True(s.UntilReboot);
        Assert.True(_m.GetStatus().UntilReboot);
        Assert.Null(_m.GetStatus().ExpiresAtUtc);

        for (var i = 0; i < 6 * 60; i++) { _e.Clock.Advance(TimeSpan.FromSeconds(30)); _m.Tick(); }   // 6 h of 30 s ticks
        Assert.False(_blocker.Blocked);

        var restarted = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock,
            bootTimeUtc: () => s.UnblockedAtUtc.AddHours(-1));   // same boot
        restarted.Reconcile();
        Assert.False(_blocker.Blocked);
        Assert.True(restarted.GetStatus().UntilReboot);
    }

    [Fact]
    public void Until_reboot_ends_when_the_pc_has_restarted()
    {
        var s = _m.Unblock(_admin.Id, Role.Admin, untilReboot: true);
        _e.Clock.Advance(TimeSpan.FromMinutes(10));
        var afterReboot = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock,
            bootTimeUtc: () => s.UnblockedAtUtc.AddMinutes(8));   // booted after the unblock
        afterReboot.Reconcile();
        Assert.True(_blocker.Blocked);
        Assert.True(afterReboot.GetStatus().IsBlocked);
    }

    [Fact]
    public void Until_reboot_ends_after_a_long_service_outage_even_if_uptime_did_not_reset()
    {
        // Windows Fast Startup: "shut down" does not reset uptime, but the service is down for a while.
        var s = _m.Unblock(_admin.Id, Role.Admin, untilReboot: true);
        _e.Clock.Advance(TimeSpan.FromMinutes(20));
        var restarted = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock,
            bootTimeUtc: () => s.UnblockedAtUtc.AddDays(-3));
        restarted.Reconcile();
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Until_reboot_is_admin_only()
    {
        Assert.Throws<UnauthorizedAccessException>(() => _m.Unblock(_admin.Id, Role.Operator, untilReboot: true));
    }

    [Fact]
    public void Closing_the_ui_or_logging_out_does_not_matter_only_the_manager_state()
    {
        // The manager has no dependency on sessions/login; a restart of the host re-derives state from the DB.
        _m.Unblock(_admin.Id, Role.Admin);
        _e.Clock.Advance(TimeSpan.FromMinutes(60));
        var restarted = Create();
        restarted.Reconcile();
        Assert.False(_blocker.Blocked);
        Assert.Equal(TimeSpan.FromMinutes(60), restarted.GetStatus().Remaining);
        _e.Clock.Advance(TimeSpan.FromMinutes(61));
        restarted.Tick();
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Reconcile_after_downtime_past_expiry_blocks_immediately()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        _e.Clock.Advance(TimeSpan.FromHours(5)); // machine was off / asleep
        Create().Reconcile();
        Assert.True(_blocker.Blocked);
        Assert.Null(_e.Sessions.GetActive());
    }

    [Fact]
    public void Reconcile_without_session_asserts_blocked()
    {
        _blocker.Blocked = false;
        Create().Reconcile();
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Clock_rollback_during_session_blocks_and_audits()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        _e.Clock.Advance(TimeSpan.FromMinutes(30));
        _m.Tick();
        _e.Clock.Advance(TimeSpan.FromHours(-1)); // user sets clock back to extend the window
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "tamper.clock_rollback");
    }

    [Fact]
    public void Clock_rollback_across_restart_is_detected_via_watermark()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        _e.Clock.Advance(TimeSpan.FromMinutes(30));
        _m.Tick();
        _e.Clock.Advance(TimeSpan.FromHours(-1));
        Create().Reconcile();
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Drift_without_session_is_reblocked()
    {
        _m.Reconcile();
        _blocker.Blocked = false; // someone flipped the registry by hand
        _m.Tick();
        Assert.True(_blocker.Blocked);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "tamper.drift");
    }

    [Fact]
    public void Cannot_start_second_window_while_active_and_manual_block_ends_it()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        Assert.Throws<InvalidOperationException>(() => _m.Unblock(_admin.Id, Role.Admin));
        _m.BlockNow(_admin.Id);
        Assert.True(_blocker.Blocked);
        _m.Unblock(_admin.Id, Role.Admin); // allowed again
    }

    [Fact]
    public void Duration_is_admin_configurable_with_bounds_and_applies_to_new_sessions_only()
    {
        var op = _e.UserService.CreateUser(_admin.Id, "oper", "Op", TestEnv.StrongPassword, Role.Operator);
        Assert.Throws<UnauthorizedAccessException>(() => _m.SetDuration(op.Id, Role.Operator, 30));
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.SetDuration(_admin.Id, Role.Admin, 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.SetDuration(_admin.Id, Role.Admin, 1441));

        var first = _m.Unblock(_admin.Id, Role.Admin);
        _m.SetDuration(_admin.Id, Role.Admin, 30);
        Assert.Equal(first.ExpiresAtUtc, _e.Sessions.GetActive()!.ExpiresAtUtc); // running window untouched

        _m.BlockNow(_admin.Id);
        var next = _m.Unblock(_admin.Id, Role.Admin);
        Assert.Equal(TimeSpan.FromMinutes(30), next.ExpiresAtUtc - next.UnblockedAtUtc);
    }

    [Fact]
    public void Apply_to_current_only_shortens_never_extends()
    {
        var s = _m.Unblock(_admin.Id, Role.Admin);
        _m.SetDuration(_admin.Id, Role.Admin, 600, applyToCurrentSession: true);
        Assert.Equal(s.ExpiresAtUtc, _e.Sessions.GetActive()!.ExpiresAtUtc);
        _m.SetDuration(_admin.Id, Role.Admin, 10, applyToCurrentSession: true);
        Assert.Equal(s.UnblockedAtUtc.AddMinutes(10), _e.Sessions.GetActive()!.ExpiresAtUtc);
    }

    [Fact]
    public void Operator_always_gets_the_configured_duration_and_cannot_choose_another()
    {
        var op = _e.UserService.CreateUser(_admin.Id, "oper", "Op", TestEnv.StrongPassword, Role.Operator);
        var s = _m.Unblock(op.Id, Role.Operator, 15);   // the request is ignored: the duration is read-only for non-Admins
        Assert.Equal(TimeSpan.FromMinutes(_m.GetDurationMinutes()), s.ExpiresAtUtc - s.UnblockedAtUtc);
        Assert.Throws<UnauthorizedAccessException>(() => _m.Unblock(op.Id, Role.Viewer));
    }

    [Fact]
    public void Max_duration_caps_the_configured_value()
    {
        _m.SetMaxMinutes(_admin.Id, Role.Admin, 60);
        Assert.Equal(60, _m.GetDurationMinutes());
        Assert.Throws<ArgumentOutOfRangeException>(() => _m.SetDuration(_admin.Id, Role.Admin, 90));
    }

    [Fact]
    public void Failed_apply_rolls_back_the_session_and_stays_blocked()
    {
        _blocker.FailNext = true;
        Assert.Throws<InvalidOperationException>(() => _m.Unblock(_admin.Id, Role.Admin));
        Assert.Null(_e.Sessions.GetActive());
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Attached_devices_are_enabled_or_disabled_according_to_rules()
    {
        var stick = new DeviceInfo("USB\\A", "0951", "1666", "S1", "08", null, "Stick", true);
        var banned = new DeviceInfo("USB\\B", "dead", "beef", "S2", "08", null, "Banned", true);
        _devices.Devices.AddRange([stick, banned]);
        _e.Rules.Add(new BlockRule { Name = "ban", MatchType = BlockMatchType.VendorId, Value = "DEAD", Action = RuleAction.Block, CreatedAtUtc = _e.Clock.UtcNow });

        _m.Reconcile(); // blocked: both disabled
        Assert.All(_devices.Devices, d => Assert.False(d.Enabled));

        _m.Unblock(_admin.Id, Role.Admin); // stick enabled, banned stays disabled
        Assert.True(_devices.Devices.Single(d => d.InstanceId == "USB\\A").Enabled);
        Assert.False(_devices.Devices.Single(d => d.InstanceId == "USB\\B").Enabled);

        _e.Clock.Advance(TimeSpan.FromHours(2));
        _m.Tick(); // auto-block disables the stick again
        Assert.False(_devices.Devices.Single(d => d.InstanceId == "USB\\A").Enabled);
    }

    [Fact]
    public void Hotplug_evaluation_uses_current_state()
    {
        var stick = new DeviceInfo("USB\\A", "0951", "1666", "S1", "08", null, "Stick", true);
        _m.Reconcile();
        Assert.Equal(DeviceDecision.Block, _m.EvaluateDevice(stick).Decision);
        _m.Unblock(_admin.Id, Role.Admin);
        Assert.Equal(DeviceDecision.Allow, _m.EvaluateDevice(stick).Decision);
    }
}

public class BlockRuleServiceTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _blocker = new();
    private readonly BlockRuleService _svc;
    private readonly User _admin;

    public BlockRuleServiceTests()
    {
        var m = new UnblockManager(_e.Sessions, _e.Rules, _blocker, new FakeDevices(), _e.Settings, _e.Audit, _e.Clock);
        _svc = new BlockRuleService(_e.Rules, m, _e.Audit, _e.Clock);
        _admin = _e.Admin();
    }
    public void Dispose() => _e.Dispose();

    private static BlockRule Rule() => new() { Name = "n", MatchType = BlockMatchType.VendorId, Value = "0951", Action = RuleAction.Block };

    [Fact]
    public void Only_admin_can_manage_rules()
    {
        Assert.Throws<UnauthorizedAccessException>(() => _svc.Add(2, Role.Operator, Rule()));
        Assert.Throws<UnauthorizedAccessException>(() => _svc.List(Role.Operator));
    }

    [Fact]
    public void Add_validates_rejects_duplicates_audits_and_reapplies()
    {
        Assert.Throws<ArgumentException>(() => _svc.Add(_admin.Id, Role.Admin, new BlockRule { Name = "x", MatchType = BlockMatchType.VendorId, Value = "nope" }));
        var before = _blocker.ApplyCount;
        _svc.Add(_admin.Id, Role.Admin, Rule());
        Assert.True(_blocker.ApplyCount > before);
        Assert.Throws<InvalidOperationException>(() => _svc.Add(_admin.Id, Role.Admin, Rule()));
        Assert.Contains(_e.Audit.Query(10), a => a.Action == "rule.add");
        Assert.Single(_svc.List(Role.Admin));
    }
}

public class FaultInjectionTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _blocker = new();
    private readonly FakeDevices _devices = new();
    private readonly UnblockManager _m;
    private readonly User _admin;

    public FaultInjectionTests()
    {
        _m = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock);
        _admin = _e.Admin();
    }
    public void Dispose() => _e.Dispose();

    [Fact]
    public void Registry_failure_at_expiry_is_retried_on_the_next_tick_and_ends_blocked()
    {
        _m.Unblock(_admin.Id, Role.Admin, 10);
        _e.Clock.Advance(TimeSpan.FromMinutes(10));
        _blocker.FailAlways = true;
        Assert.Throws<InvalidOperationException>(() => _m.Tick()); // OS policy could not be written

        Assert.Null(_e.Sessions.GetActive());   // the window is over regardless
        Assert.True(_m.GetStatus().IsBlocked);  // and the service reports it as blocked

        _blocker.Blocked = false;               // OS still carries the unblocked state
        _blocker.FailAlways = false;
        _m.Tick();                              // drift path re-applies the block
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Unreadable_policy_state_is_treated_as_not_blocked_and_reapplied()
    {
        _m.Reconcile();
        _blocker.Blocked = false;
        _blocker.FailRead = true;
        var before = _blocker.ApplyCount;
        _m.Tick();
        Assert.True(_blocker.ApplyCount > before);
        Assert.True(_blocker.Blocked);
    }

    [Fact]
    public void Reconcile_failure_leaves_no_active_session_after_expiry()
    {
        _m.Unblock(_admin.Id, Role.Admin, 5);
        _e.Clock.Advance(TimeSpan.FromHours(1));
        _blocker.FailAlways = true;
        var restarted = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock);
        Assert.Throws<InvalidOperationException>(() => restarted.Reconcile());
        Assert.Null(_e.Sessions.GetActive());
    }

    [Fact]
    public void Device_controller_failure_during_apply_does_not_leave_a_dangling_session()
    {
        _devices.Devices.Add(new DeviceInfo("USB\\X", "0951", "1666", "S", "08", null, "Stick", true, Enabled: false));
        var m = new UnblockManager(_e.Sessions, _e.Rules, new FakeBlocker { Blocked = true }, new ThrowingDevices(), _e.Settings, _e.Audit, _e.Clock);
        Assert.ThrowsAny<Exception>(() => m.Unblock(_admin.Id, Role.Admin));
        Assert.Null(_e.Sessions.GetActive());
    }

    private sealed class ThrowingDevices : IDeviceController
    {
        public IReadOnlyList<DeviceInfo> Enumerate() => new[] { new DeviceInfo("USB\\X", "0951", "1666", "S", "08", null, "Stick", true, Enabled: false) };
        public void SetEnabled(string instanceId, bool enabled) => throw new InvalidOperationException("pnputil failed");
        public void Revive(string instanceId) => throw new InvalidOperationException("pnputil failed");
    }
}


public class UsbClassNameTests
{
    [Theory]
    [InlineData("08", false, "Mass Storage")]
    [InlineData("0x03", false, "Human Interface (keyboard/mouse)")]
    [InlineData("e0", false, "Wireless Controller")]
    [InlineData(null, true, "Mass Storage")]
    [InlineData(null, false, "Unknown")]
    [InlineData("77", false, "Class 77")]
    public void Describe_gives_a_readable_class_name(string? code, bool mass, string expected) =>
        Assert.Equal(expected, UsbClassNames.Describe(code, mass));
}

public class BlockAlertBufferTests
{
    private readonly FakeClock _clock = new();
    private static DeviceInfo Dev(string? name, string? cls = "08", bool mass = true) => new("id", "0781", "5567", "S1", cls, null, name, mass, true);

    [Fact]
    public void Alerts_get_growing_ids_and_are_returned_only_when_newer_than_the_one_asked_about()
    {
        var b = new BlockAlertBuffer(_clock);
        Assert.Equal(0, b.LatestId);
        b.DeviceBlocked(Dev("A"), "r1"); b.DeviceBlocked(Dev("B"), "r2"); b.DeviceBlocked(Dev("C"), "r3");
        Assert.Equal(3, b.LatestId);
        Assert.Equal(["A", "B", "C"], b.Since(0).Select(a => a.Name));
        Assert.Equal(["C"], b.Since(2).Select(a => a.Name));
        Assert.Empty(b.Since(3));
    }

    [Fact]
    public void The_alert_carries_a_readable_class_a_trimmed_name_and_a_fallback_name()
    {
        var b = new BlockAlertBuffer(_clock);
        b.DeviceBlocked(Dev("  Flash drive  "), "mass storage blocked globally");
        b.DeviceBlocked(Dev(null, cls: null), "x");
        b.DeviceBlocked(Dev("Mouse", cls: "03", mass: false), "x");
        var all = b.Since(0);
        Assert.Equal("Flash drive", all[0].Name);
        Assert.Equal("Mass Storage", all[0].ClassName);
        Assert.Equal("USB device", all[1].Name);
        Assert.Equal("Mass Storage", all[1].ClassName);               // no class code, but the mass-storage flag says enough
        Assert.Equal("Human Interface (keyboard/mouse)", all[2].ClassName);
        Assert.Equal(_clock.UtcNow, all[0].TimestampUtc);
    }

    [Fact]
    public void Only_the_most_recent_alerts_are_kept_but_ids_keep_counting()
    {
        var b = new BlockAlertBuffer(_clock, capacity: 3);
        for (var i = 1; i <= 5; i++) b.DeviceBlocked(Dev("D" + i), "r");
        Assert.Equal(5, b.LatestId);
        Assert.Equal(["D3", "D4", "D5"], b.Since(0).Select(a => a.Name));
    }
}

public class DeviceEnforcementTests : IDisposable
{
    private const string StickId = @"USB\VID_0781&PID_5581\0401B466";
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _blocker = new();
    private readonly FakeDevices _devices = new();
    private readonly BlockAlertBuffer _alerts;
    private readonly UnblockManager _m;
    private readonly User _admin;

    public DeviceEnforcementTests()
    {
        _alerts = new BlockAlertBuffer(_e.Clock);
        _m = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock, notifier: _alerts);
        _admin = _e.Admin();
    }

    public void Dispose() => _e.Dispose();

    /// <summary>The state found on a real PC: a SanDisk stick plugged in while USB was blocked, left without a driver (code 28).</summary>
    private static DeviceInfo StuckStick(string id = StickId) => new(id, "0781", "5581", "0401B466", "08", null, "SanDisk 3.2Gen1", true, true, DeviceProblem.DriverNotInstalled);
    private static DeviceInfo WorkingStick(string id, string name = "Stick") => new(id, "0781", "5581", id[^3..], "08", null, name, true, true, 0);

    [Fact]
    public void Unblocking_brings_back_a_stick_that_the_install_restriction_left_without_a_driver()
    {
        _devices.Devices.Add(StuckStick());
        _m.Unblock(_admin.Id, Role.Admin);
        Assert.Equal([StickId], _devices.Revived);
        Assert.Equal(0, _devices.Devices[0].ProblemCode);
        Assert.Contains(_e.Audit.Query(20), a => a.Action == "device.revived");
    }

    [Fact]
    public void A_device_with_no_driver_is_already_blocked_so_it_is_left_alone_and_not_announced_while_usb_is_blocked()
    {
        _devices.Devices.Add(StuckStick());
        _m.Reconcile();                                         // blocked state is applied
        _m.Tick();
        Assert.Empty(_devices.Calls);                           // no pointless pnputil call on a device that cannot be switched off
        Assert.Empty(_devices.Revived);
        Assert.Equal(0, _alerts.LatestId);
    }

    [Fact]
    public void Only_devices_that_samp_is_responsible_for_are_revived()
    {
        var unrelated = new DeviceInfo(@"USB\VID_1234&PID_0001\X", "1234", "0001", "X", null, null, "Odd gadget", false, true, DeviceProblem.DriverNotInstalled);
        _devices.Devices.Add(unrelated);
        _m.Unblock(_admin.Id, Role.Admin);
        Assert.Empty(_devices.Revived);                         // broken hardware that has nothing to do with the policy stays as it is
    }

    [Fact]
    public void A_stick_that_gets_stuck_during_an_open_window_is_revived_by_the_watchdog()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        _devices.Devices.Add(StuckStick());                     // plugged in after the window opened, refused for some reason
        _e.Clock.Advance(TimeSpan.FromSeconds(30));
        _m.Tick();
        Assert.Equal([StickId], _devices.Revived);
    }

    [Fact]
    public void A_device_that_will_not_come_back_is_retried_a_few_times_not_forever()
    {
        _devices.FailRevive = true;
        _devices.Devices.Add(StuckStick());
        _m.Unblock(_admin.Id, Role.Admin);
        for (var i = 0; i < 6; i++) { _e.Clock.Advance(TimeSpan.FromSeconds(30)); _m.Tick(); }
        Assert.Equal(3, _devices.Revived.Count);
        Assert.Equal(3, _e.Audit.Query(50).Count(a => a.Action == "device.revive_failed"));
        Assert.False(_m.GetStatus().IsBlocked);                 // a failed revival never cancels the unblock
    }

    [Fact]
    public void An_allow_rule_brings_back_a_stick_that_was_refused_while_blocked()
    {
        _devices.Devices.Add(StuckStick());
        _m.Reconcile();
        Assert.Empty(_devices.Revived);
        _e.Rules.Add(new BlockRule { Name = "Finance stick", Enabled = true, Action = RuleAction.Allow, MatchType = BlockMatchType.VendorProduct, Value = "0781:5581", Scope = RuleScope.Always });
        _m.ReapplyRules();
        Assert.Equal([StickId], _devices.Revived);
    }

    [Fact]
    public void One_device_that_cannot_be_switched_off_does_not_stop_the_others_and_is_retried()
    {
        _devices.Devices.Add(WorkingStick(@"USB\VID_0781&PID_5581\AAA", "Stuck pnputil"));
        _devices.Devices.Add(WorkingStick(@"USB\VID_0781&PID_5581\BBB", "Other stick"));
        _devices.FailSetEnabledFor.Add(@"USB\VID_0781&PID_5581\AAA");
        _m.Unblock(_admin.Id, Role.Admin);

        var ex = Assert.Throws<InvalidOperationException>(() => _m.BlockNow(_admin.Id));
        Assert.Contains("Stuck pnputil", ex.Message);
        Assert.False(_devices.Devices[1].Enabled);              // the second stick was still switched off
        Assert.True(_devices.Devices[0].Enabled);
        Assert.Equal(1, _e.Audit.Query(50).Count(a => a.Action == "enforcement.error"));

        _m.Tick();                                              // the watchdog tries again; still failing is logged only once
        Assert.Equal(1, _e.Audit.Query(50).Count(a => a.Action == "enforcement.error"));

        _devices.FailSetEnabledFor.Clear();
        _m.Tick();                                              // now it works
        Assert.False(_devices.Devices[0].Enabled);
        _m.Tick();
        Assert.Equal(3, _devices.Calls.Count(c => c.Id.EndsWith("AAA") && !c.Enabled));   // no more attempts once it is done
    }

    [Fact]
    public void The_auto_block_is_recorded_even_when_one_device_could_not_be_switched_off()
    {
        _devices.Devices.Add(WorkingStick(@"USB\VID_0781&PID_5581\AAA"));
        _m.Unblock(_admin.Id, Role.Admin);
        _devices.FailSetEnabledFor.Add(@"USB\VID_0781&PID_5581\AAA");
        _e.Clock.Advance(TimeSpan.FromMinutes(121));
        Assert.Throws<InvalidOperationException>(() => _m.Tick());
        Assert.Contains(_e.Audit.Query(50), a => a.Action == "usb.autoblock");
        Assert.True(_m.GetStatus().IsBlocked);
    }

    [Fact]
    public void A_stick_left_plugged_in_is_announced_once_when_the_block_returns()
    {
        _devices.Devices.Add(WorkingStick(@"USB\VID_0781&PID_5581\AAA", "Left in"));
        _m.Unblock(_admin.Id, Role.Admin);
        _m.BlockNow(_admin.Id);
        var a = Assert.Single(_alerts.Since(0));
        Assert.Equal("Left in", a.Name);
        _m.Tick(); _m.Tick();
        Assert.Equal(1, _alerts.LatestId);
    }

    // ---- hot-plug ----

    [Fact]
    public void A_stick_plugged_in_while_blocked_is_switched_off_and_counts_as_blocked()
    {
        var o = _m.HandleArrival(WorkingStick(@"USB\VID_0781&PID_5581\AAA"));
        Assert.True(o.Blocked);
        Assert.Null(o.Error);
        Assert.Equal([(@"USB\VID_0781&PID_5581\AAA", false)], _devices.Calls);
    }

    [Fact]
    public void A_stick_that_windows_already_refused_a_driver_counts_as_blocked_without_a_pointless_switch_off()
    {
        var o = _m.HandleArrival(StuckStick());
        Assert.True(o.Blocked);
        Assert.Null(o.Error);
        Assert.Empty(_devices.Calls);
    }

    [Fact]
    public void If_the_switch_off_fails_the_device_is_not_reported_as_blocked()
    {
        _devices.FailSetEnabledFor.Add(@"USB\VID_0781&PID_5581\AAA");
        var o = _m.HandleArrival(WorkingStick(@"USB\VID_0781&PID_5581\AAA"));
        Assert.False(o.Blocked);                                // it is still working: claiming it is blocked would be false comfort
        Assert.Contains("pnputil", o.Error);
    }

    [Fact]
    public void A_device_plugged_in_during_an_open_window_is_left_working_and_a_stuck_one_is_revived()
    {
        _m.Unblock(_admin.Id, Role.Admin);
        var working = _m.HandleArrival(WorkingStick(@"USB\VID_0781&PID_5581\AAA"));
        Assert.False(working.Blocked);
        Assert.Empty(_devices.Calls);

        var stuck = _m.HandleArrival(StuckStick());
        Assert.False(stuck.Blocked);
        Assert.Equal([StickId], _devices.Revived);

        var off = new DeviceInfo(@"USB\VID_0781&PID_5581\ZZZ", "0781", "5581", "ZZZ", "08", null, "Was switched off", true, false, DeviceProblem.Disabled);
        Assert.False(_m.HandleArrival(off).Blocked);
        Assert.Contains((@"USB\VID_0781&PID_5581\ZZZ", true), _devices.Calls);
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class WindowsDeviceStateTests
{
    // The SanDisk stick as Windows reports it on a real PC (Win32_PnPEntity), stuck without a driver.
    private const string RealId = @"USB\VID_0781&PID_5581\0401B4663FEE7C46C5FBF87BDA9869FF01467BE91A16F1B0DDCB1574F2B0D6B064FA00000000000000000000F54F056A008C0D188155810795B31253";
    private static readonly string[] RealCompat = [@"USB\COMPAT_VID_0781&Class_08&SubClass_06&Prot_50", @"USB\COMPAT_VID_0781&Class_08&SubClass_06", @"USB\COMPAT_VID_0781&Class_08", @"USB\Class_08&SubClass_06&Prot_50", @"USB\Class_08&SubClass_06", @"USB\Class_08"];

    [Fact]
    public void Interface_entries_of_a_composite_device_take_the_serial_of_the_device_so_a_serial_rule_covers_them()
    {
        var parent = new DeviceInfo(@"USB\VID_046D&PID_C52B\SER123", "046D", "C52B", "SER123", null, null, "Receiver", false);
        var kbd    = new DeviceInfo(@"USB\VID_046D&PID_C52B&MI_00&1&0&0000", "046D", "C52B", null, "03", null, "Keyboard", false);
        var other  = new DeviceInfo(@"USB\VID_1111&PID_2222&MI_00&2&0&0000", "1111", "2222", null, null, null, "Other", false);

        var list = WindowsDeviceController.InheritSerials([parent, kbd, other]);

        Assert.Equal("SER123", list[1].Serial);   // same vendor/product, one known serial
        Assert.Null(list[2].Serial);              // nothing known for this one: left alone
        var rule = new BlockRule { Name = "quiet", Enabled = true, Action = RuleAction.Allow, MatchType = BlockMatchType.Serial, Value = "046D:C52B:SER123", DontLog = true };
        Assert.True(RuleEvaluator.ShouldSkipLog(list[0], [rule], globalBlocked: true));
        Assert.True(RuleEvaluator.ShouldSkipLog(list[1], [rule], globalBlocked: true));   // the interface entry is no longer logged either
    }

    [Fact]
    public void Two_different_serials_for_the_same_model_are_ambiguous_so_interfaces_are_not_guessed()
    {
        var a = new DeviceInfo(@"USB\VID_046D&PID_C52B\A", "046D", "C52B", "A", null, null, "R1", false);
        var b = new DeviceInfo(@"USB\VID_046D&PID_C52B\B", "046D", "C52B", "B", null, null, "R2", false);
        var mi = new DeviceInfo(@"USB\VID_046D&PID_C52B&MI_00&1&0&0000", "046D", "C52B", null, "03", null, "Keyboard", false);
        Assert.Null(WindowsDeviceController.InheritSerials([a, b, mi])[2].Serial);
    }

    [Theory]
    [InlineData(@"USB\VID_046D&PID_C52B&MI_00\7&1&0&0000", new[] { @"USB\Class_03&SubClass_01&Prot_01", @"USB\Class_03&SubClass_01", @"USB\Class_03" }, null, "03")]   // keyboard interface
    [InlineData(@"USB\VID_05E3&PID_0610\5&2&0&1", new[] { @"USB\DevClass_09&SubClass_00&Prot_01", @"USB\DevClass_09" }, null, "09")]                                    // hub
    [InlineData(@"USB\VID_1234&PID_0001\ABC", new[] { @"USB\DevClass_00&SubClass_00&Prot_00", @"USB\DevClass_00", @"USB\COMPOSITE" }, "{36FC9E60-C465-11CF-8056-444553540000}", "09")]   // composite parent: falls back to the setup class
    [InlineData(@"USB\VID_1234&PID_0002\ABC", null, "{4D36E97B-E325-11CE-BFC1-08002BE10318}", null)]                                                                     // genuinely unknown
    public void The_usb_class_is_read_from_the_compatible_ids_then_the_setup_class(string id, string[]? compat, string? guid, string? expected)
        => Assert.Equal(expected, WindowsDeviceController.Parse(id, "Dev", guid, compat, "", 0)!.ClassCode);

    [Fact]
    public void A_stick_with_no_driver_is_recognised_as_mass_storage_and_as_needing_a_driver_not_as_disabled()
    {
        var d = WindowsDeviceController.Parse(RealId, " SanDisk 3.2Gen1", null, RealCompat, service: "", problemCode: 28)!;
        Assert.True(d.IsMassStorage);                          // even though its driver (service) is empty, the compatible id says "storage"
        Assert.Equal(28, d.ProblemCode);
        Assert.True(d.Enabled);                                // nobody disabled it ...
        Assert.False(d.IsRunning);                             // ... but it does not work
        Assert.True(d.NeedsDriver);
        Assert.Equal("0781", d.VendorId);
        Assert.Equal("5581", d.ProductId);
    }

    [Fact]
    public void Problem_code_22_means_switched_off_and_0_means_working()
    {
        var off = WindowsDeviceController.Parse(RealId, "Stick", null, RealCompat, "USBSTOR", problemCode: 22)!;
        Assert.False(off.Enabled);
        Assert.False(off.IsRunning);
        Assert.False(off.NeedsDriver);
        var ok = WindowsDeviceController.Parse(RealId, "Stick", null, RealCompat, "USBSTOR", problemCode: 0)!;
        Assert.True(ok.Enabled);
        Assert.True(ok.IsRunning);
    }

    [Theory]
    [InlineData(28, true)]
    [InlineData(48, true)]
    [InlineData(22, false)]
    [InlineData(10, false)]
    [InlineData(0, false)]
    public void Only_the_no_driver_codes_call_for_a_revival(int code, bool expected) => Assert.Equal(expected, DeviceProblem.NeedsDriver(code));
}

public class BlockAlertPayloadTests
{
    private static DeviceBlockAlert A(long id, string name, string cls = "Mass Storage", string reason = "mass storage blocked globally") =>
        new(id, new DateTime(2026, 10, 31, 8, 0, 0, DateTimeKind.Utc), name, cls, "0781", "5581", reason);

    [Fact]
    public void Alerts_survive_the_trip_through_a_command_line_argument()
    {
        var text = BlockAlertPayload.Encode([A(7, "SanDisk 3.2Gen1"), A(8, "Kingston DataTraveler", "Mass Storage", "rule 'No sticks'")]);
        Assert.True(BlockAlertPayload.TryDecode(text, out var back));
        Assert.Equal([7L, 8L], back.Select(a => a.Id));
        Assert.Equal("SanDisk 3.2Gen1", back[0].Name);
        Assert.Equal("rule 'No sticks'", back[1].Reason);
        Assert.Equal("Mass Storage", back[1].ClassName);
        Assert.Equal(new DateTime(2026, 10, 31, 8, 0, 0, DateTimeKind.Utc), back[0].TimestampUtc);
    }

    [Fact]
    public void The_text_has_nothing_a_command_line_could_misread()
    {
        var text = BlockAlertPayload.Encode([A(1, "Evil \" & calc.exe | \"; \" name\r\n")]);
        Assert.DoesNotContain(" ", text);
        Assert.DoesNotContain("\"", text);
        Assert.Matches("^[A-Za-z0-9_-]+$", text);                    // base64url: letters, digits, '-' and '_' only
        Assert.True(BlockAlertPayload.TryDecode(text, out var back));
        Assert.Equal("Evil \" & calc.exe | \"; \" name", back[0].Name);   // control characters are dropped, the rest is just text
    }

    [Fact]
    public void Long_names_and_many_alerts_are_cut_down()
    {
        var many = Enumerable.Range(1, 25).Select(i => A(i, new string('x', 500))).ToList();
        var text = BlockAlertPayload.Encode(many);
        Assert.True(text.Length < BlockAlertPayload.MaxEncodedLength);
        Assert.True(BlockAlertPayload.TryDecode(text, out var back));
        Assert.Equal(BlockAlertPayload.MaxAlerts, back.Count);
        Assert.Equal(16L, back[0].Id);                               // the most recent ten
        Assert.All(back, a => Assert.Equal(BlockAlertPayload.MaxTextLength, a.Name.Length));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not base64 at all!")]
    [InlineData("e30")]                      // valid base64, but "{}" rather than a list
    [InlineData("W10")]                      // an empty list
    [InlineData("bnVsbA")]                   // "null"
    public void Damaged_input_is_refused_quietly(string? text)
    {
        Assert.False(BlockAlertPayload.TryDecode(text, out var back));
        Assert.Empty(back);
    }

    [Fact]
    public void An_oversized_argument_is_refused_before_any_work_is_done() =>
        Assert.False(BlockAlertPayload.TryDecode(new string('A', BlockAlertPayload.MaxEncodedLength + 1), out _));
}

public class AlertRelayTests
{
    private readonly FakeClock _clock = new();
    private readonly List<string> _started = new();
    private bool _uiRunning;
    private bool _startWorks = true;

    private AlertRelay Relay() => new(() => _uiRunning, payload => { _started.Add(payload); return _startWorks; }, Timeout.InfiniteTimeSpan);
    private static DeviceInfo Stick(string name) => new("id-" + name, "0781", "5581", "S", "08", null, name, true, true, 0);

    private (BlockAlertBuffer Buffer, AlertRelay Relay) Wired()
    {
        var buffer = new BlockAlertBuffer(_clock);
        var relay = Relay();
        buffer.AlertAdded += relay.OnAlert;
        return (buffer, relay);
    }

    [Fact]
    public void When_the_app_is_not_running_it_is_started_with_the_blocked_devices()
    {
        var (buffer, relay) = Wired();
        buffer.DeviceBlocked(Stick("SanDisk 3.2Gen1"), "mass storage blocked globally");
        Assert.True(relay.Flush());
        Assert.True(BlockAlertPayload.TryDecode(Assert.Single(_started), out var sent));
        Assert.Equal("SanDisk 3.2Gen1", Assert.Single(sent).Name);
        Assert.Equal(1, sent[0].Id);                                // the id the service gave it, so the app can carry on from there
    }

    [Fact]
    public void When_the_app_is_running_nothing_is_started_because_it_polls_by_itself()
    {
        _uiRunning = true;
        var (buffer, relay) = Wired();
        buffer.DeviceBlocked(Stick("A"), "r");
        Assert.False(relay.Flush());
        Assert.Empty(_started);
    }

    [Fact]
    public void Alerts_that_arrive_together_start_the_app_once()
    {
        var (buffer, relay) = Wired();
        buffer.DeviceBlocked(Stick("A"), "r"); buffer.DeviceBlocked(Stick("B"), "r"); buffer.DeviceBlocked(Stick("C"), "r");
        Assert.True(relay.Flush());
        Assert.Single(_started);
        BlockAlertPayload.TryDecode(_started[0], out var sent);
        Assert.Equal(["A", "B", "C"], sent.Select(a => a.Name));
        Assert.False(relay.Flush());                                // nothing left to send
        Assert.Single(_started);
    }

    [Fact]
    public void A_failure_to_start_the_app_is_not_fatal_and_does_not_resend_old_alerts_later()
    {
        _startWorks = false;
        var (buffer, relay) = Wired();
        buffer.DeviceBlocked(Stick("A"), "r");
        Assert.False(relay.Flush());
        _startWorks = true;
        buffer.DeviceBlocked(Stick("B"), "r");
        Assert.True(relay.Flush());
        BlockAlertPayload.TryDecode(_started.Last(), out var sent);
        Assert.Equal(["B"], sent.Select(a => a.Name));              // the earlier, failed batch is not replayed
    }

    [Fact]
    public void An_exception_from_the_launcher_is_contained()
    {
        var buffer = new BlockAlertBuffer(_clock);
        var relay = new AlertRelay(() => false, _ => throw new InvalidOperationException("no session"), Timeout.InfiniteTimeSpan);
        buffer.AlertAdded += relay.OnAlert;
        buffer.DeviceBlocked(Stick("A"), "r");
        Assert.False(relay.Flush());                                // would have crashed the service's alert path otherwise
        Assert.Equal(1, buffer.LatestId);                           // and the alert is still available for any app that starts later
    }

    [Fact]
    public async Task With_a_delay_it_sends_by_itself_after_the_burst()
    {
        var sent = new TaskCompletionSource<string>();
        using var relay = new AlertRelay(() => false, p => { sent.TrySetResult(p); return true; }, TimeSpan.FromMilliseconds(80));
        var buffer = new BlockAlertBuffer(_clock);
        buffer.AlertAdded += relay.OnAlert;
        buffer.DeviceBlocked(Stick("A"), "r");
        buffer.DeviceBlocked(Stick("B"), "r");
        var payload = await sent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        BlockAlertPayload.TryDecode(payload, out var back);
        Assert.Equal(["A", "B"], back.Select(a => a.Name));
    }
}

public class AuditNamesTheUserTests : IDisposable
{
    private const long OperatorId = 99;
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _usbBlocker = new();
    private readonly FakeNetBlocker _netBlocker = new();
    private readonly UnblockManager _usb;
    private readonly InternetAccessManager _net;
    private readonly User _admin;

    public AuditNamesTheUserTests()
    {
        _admin = _e.Admin();
        string? Describe(long id) => id == _admin.Id ? "admin (Admin)" : id == OperatorId ? "oper (Operator)" : null;
        _usb = new UnblockManager(_e.Sessions, _e.Rules, _usbBlocker, new FakeDevices(), _e.Settings, _e.Audit, _e.Clock, describeUser: Describe);
        _net = new InternetAccessManager(new SAMP.Data.SqliteUnblockSessionStore(_e.Db, SAMP.Data.SqliteUnblockSessionStore.InternetTable),
            _netBlocker, _e.Settings, _e.Audit, _e.Clock, describeUser: Describe);
    }

    public void Dispose() => _e.Dispose();

    private AuditEntry Last(string action) => _e.Audit.Query(100).First(a => a.Action == action);

    [Fact]
    public void An_unblock_records_the_account_and_names_the_user_and_role_in_the_details()
    {
        _usb.SetDuration(_admin.Id, Role.Admin, 30);
        _usb.Unblock(OperatorId, Role.Operator, 30);
        var e = Last("usb.unblock");
        Assert.Equal(OperatorId, e.UserId);
        Assert.Contains("by oper (Operator)", e.Details);
        Assert.Contains("30 min", e.Details);
    }

    [Fact]
    public void Blocking_again_names_who_blocked_and_whose_unblock_they_ended()
    {
        _usb.Unblock(OperatorId, Role.Operator, 30);
        _usb.BlockNow(_admin.Id);
        var e = Last("usb.block");
        Assert.Equal(_admin.Id, e.UserId);
        Assert.Contains("by admin (Admin)", e.Details);
        Assert.Contains("ended the unblock opened by oper (Operator)", e.Details);
    }

    [Fact]
    public void A_block_with_nothing_open_does_not_claim_to_have_ended_anything()
    {
        _usb.BlockNow(OperatorId);
        var e = Last("usb.block");
        Assert.Contains("by oper (Operator)", e.Details);
        Assert.DoesNotContain("ended the unblock", e.Details);
    }

    [Fact]
    public void The_automatic_block_has_no_user_but_says_who_had_opened_the_window()
    {
        _usb.SetDuration(_admin.Id, Role.Admin, 30);
        _usb.Unblock(OperatorId, Role.Operator, 30);
        _e.Clock.Advance(TimeSpan.FromMinutes(31));
        _usb.Tick();
        var e = Last("usb.autoblock");
        Assert.Null(e.UserId);
        Assert.Contains("the unblock was by oper (Operator)", e.Details);
    }

    [Fact]
    public void An_account_that_no_longer_exists_is_still_identifiable_by_its_number()
    {
        _usb.Unblock(77, Role.Operator, 30);
        Assert.Contains("by user #77", Last("usb.unblock").Details);
    }

    [Fact]
    public void Without_a_lookup_the_number_is_used()
    {
        var plain = new UnblockManager(_e.Sessions, _e.Rules, _usbBlocker, new FakeDevices(), _e.Settings, _e.Audit, _e.Clock);
        plain.Unblock(_admin.Id, Role.Admin, 30);
        Assert.Contains($"by user #{_admin.Id}", Last("usb.unblock").Details);
    }

    [Fact]
    public void The_internet_is_recorded_the_same_way_unblock_block_automatic_block_and_switching_the_feature_on()
    {
        _net.SetEnabled(_admin.Id, Role.Admin, true);
        var on = Last("net.enabled");
        Assert.Equal(_admin.Id, on.UserId);
        Assert.Contains("by admin (Admin)", on.Details);

        _net.Unblock(OperatorId, Role.Operator, 30, operatorApproved: true);
        var un = Last("net.unblock");
        Assert.Equal(OperatorId, un.UserId);
        Assert.Contains("by oper (Operator)", un.Details);

        _net.BlockNow(_admin.Id);
        var bl = Last("net.block");
        Assert.Contains("by admin (Admin)", bl.Details);
        Assert.Contains("ended the unblock opened by oper (Operator)", bl.Details);

        _net.Unblock(_admin.Id, Role.Admin, 10);
        _e.Clock.Advance(TimeSpan.FromMinutes(11));
        _net.Tick();
        var auto = Last("net.autoblock");
        Assert.Null(auto.UserId);
        Assert.Contains("the unblock was by admin (Admin)", auto.Details);
    }
}


public class DontLogRuleTests : IDisposable
{
    private readonly TestEnv _e = new();
    private readonly FakeBlocker _blocker = new();
    private readonly FakeDevices _devices = new();
    private readonly UnblockManager _m;
    private readonly User _admin;

    public DontLogRuleTests()
    {
        _m = new UnblockManager(_e.Sessions, _e.Rules, _blocker, _devices, _e.Settings, _e.Audit, _e.Clock);
        _admin = _e.Admin();
    }

    public void Dispose() => _e.Dispose();

    private static DeviceInfo Keyboard(string serial = "KB1") => new(@"USB\VID_046D&PID_C31C\" + serial, "046D", "C31C", serial, "03", null, "Keyboard", false, true, 0);
    private static DeviceInfo Stick() => new(@"USB\VID_0781&PID_5581\S1", "0781", "5581", "S1", "08", null, "Stick", true, true, 0);
    private static BlockRule Rule(string value, BlockMatchType type = BlockMatchType.VendorId, RuleAction action = RuleAction.Allow, bool dontLog = true,
        RuleScope scope = RuleScope.Always, bool enabled = true) =>
        new() { Name = "r", Enabled = enabled, Action = action, MatchType = type, Value = value, Scope = scope, DontLog = dontLog };

    [Fact]
    public void A_matching_rule_with_dont_log_leaves_the_device_out_and_other_devices_in()
    {
        var rules = new[] { Rule("046D") };
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard(), rules, globalBlocked: true));
        Assert.False(RuleEvaluator.ShouldSkipLog(Stick(), rules, globalBlocked: true));
    }

    [Fact]
    public void It_applies_to_any_match_type_and_whatever_the_rules_action_is()
    {
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard(), [Rule("03", BlockMatchType.DeviceClass, RuleAction.Block)], true));
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard(), [Rule("046D:C31C", BlockMatchType.VendorProduct)], true));
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard("KB1"), [Rule("046D:C31C:KB1", BlockMatchType.Serial)], true));
        Assert.False(RuleEvaluator.ShouldSkipLog(Keyboard("KB2"), [Rule("046D:C31C:KB1", BlockMatchType.Serial)], true));   // another unit of the same model
    }

    [Fact]
    public void A_rule_that_does_not_say_dont_log_or_is_switched_off_never_hides_anything()
    {
        Assert.False(RuleEvaluator.ShouldSkipLog(Keyboard(), [Rule("046D", dontLog: false)], true));
        Assert.False(RuleEvaluator.ShouldSkipLog(Keyboard(), [Rule("046D", enabled: false)], true));
        Assert.False(RuleEvaluator.ShouldSkipLog(Keyboard(), [], true));
    }

    [Fact]
    public void A_rule_that_only_applies_while_usb_is_blocked_stops_hiding_devices_during_an_unblock_window()
    {
        var rules = new[] { Rule("046D", scope: RuleScope.OnlyWhenLocked) };
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard(), rules, globalBlocked: true));
        Assert.False(RuleEvaluator.ShouldSkipLog(Keyboard(), rules, globalBlocked: false));
    }

    [Fact]
    public void Any_matching_rule_counts_so_a_more_specific_rule_cannot_switch_logging_back_on_by_accident()
    {
        var rules = new[] { Rule("046D"), Rule("046D:C31C:KB1", BlockMatchType.Serial, RuleAction.Block, dontLog: false) };
        Assert.True(RuleEvaluator.ShouldSkipLog(Keyboard("KB1"), rules, true));
    }

    [Fact]
    public void The_manager_gives_the_same_answer_for_arrivals_removals_and_the_start_up_snapshot()
    {
        _e.Rules.Add(new BlockRule { Name = "Keyboards", Enabled = true, Action = RuleAction.Allow, MatchType = BlockMatchType.DeviceClass, Value = "03", Scope = RuleScope.Always, DontLog = true, CreatedAtUtc = _e.Clock.UtcNow });
        Assert.False(_m.ShouldLog(Keyboard()));
        Assert.True(_m.ShouldLog(Stick()));
        Assert.True(_m.HandleArrival(Keyboard()).SkipLog);
        Assert.False(_m.HandleArrival(Stick()).SkipLog);
    }

    [Fact]
    public void Dont_log_never_changes_what_happens_to_the_device()
    {
        _e.Rules.Add(new BlockRule { Name = "Hidden sticks", Enabled = true, Action = RuleAction.Block, MatchType = BlockMatchType.VendorId, Value = "0781", Scope = RuleScope.Always, DontLog = true, CreatedAtUtc = _e.Clock.UtcNow });
        var o = _m.HandleArrival(Stick());
        Assert.True(o.SkipLog);
        Assert.True(o.Blocked);                                    // still blocked, and so still announced by the popup
        Assert.Equal([(@"USB\VID_0781&PID_5581\S1", false)], _devices.Calls);
    }
}
