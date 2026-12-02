using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SAMP.Core;
using SAMP.Data;
using SAMP.Logging;
using SAMP.Security;
using SAMP.Service;
using SAMP.Usb;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "SAMPService");

if (!OperatingSystem.IsWindows())
    throw new PlatformNotSupportedException("SAMP.Service protects its keys with DPAPI and must run on Windows.");

var paths = new DataPaths();
paths.Prepare();
IKeyProtector protector = new DpapiKeyProtector();
var dbKey = DatabaseKeyStore.LoadOrCreate(paths.DatabaseKey, protector);
var logKey = DatabaseKeyStore.LoadOrCreate(paths.LogKey, protector);

var clock = new SystemClock();
var db = new SqlCipherDatabase(paths.Database, dbKey);
var deviceLog = new DeviceLog(paths.LogDir, logKey, clock,
    [new FileAnchorSink(paths.AnchorFile), new FileAnchorSink(paths.AnchorMirrorFile), new EventLogAnchorSink()]);
var settings = new SqliteSettingsStore(db);
IAuditLog audit = new MirroringAuditLog(new SqliteAuditLog(db, clock), deviceLog);
deviceLog.RetentionDays = LogRetention.FromSetting(settings.Get(SettingKeys.LogRetentionDays));   // the Admin's choice, kept across restarts
var hasher = new PasswordHasher();
var policy = new PasswordPolicy();
var userStore = new SqliteUserStore(db);
IDeviceController devices = new WindowsDeviceController();

var sessions = new SessionManager(clock);
var users = new UserService(userStore, audit, hasher, policy, clock);
var uninstall = new UninstallPasswordService(settings, audit, hasher, policy, clock);
// "oper (Operator)" for the audit log: who blocked or unblocked.
string? DescribeUser(long id) => userStore.GetById(id) is { } u ? $"{u.Username} ({u.Role})" : null;
var alerts = new BlockAlertBuffer(clock);
// The alert popup is drawn by the SAMP app; if it is not running, the relay starts it in the signed-in user's session.
var alertRelay = new AlertRelay(WindowsSessionLauncher.UiIsRunningInActiveSession, WindowsSessionLauncher.StartUiInActiveSession);
alerts.AlertAdded += a => { if (settings.Get(SettingKeys.StealthMode) != "1") alertRelay.OnAlert(a); };   // stealth mode: never start the app for an alert
var unblock = new UnblockManager(new SqliteUnblockSessionStore(db), new SqliteBlockRuleStore(db),
    new RegistryUsbBlocker(new WindowsRegistryAccess()), devices, settings, audit, clock, notifier: alerts, describeUser: DescribeUser);
var captureStatus = new CaptureStatus();   // what the packet capture is doing, shown on the Network Log page
var netNotices = new NetNoticeBuffer(clock);   // "the internet was blocked" notices the app shows as a Windows notification
var internet = new InternetAccessManager(new SqliteUnblockSessionStore(db, SqliteUnblockSessionStore.InternetTable),
    new WindowsFirewallBlocker(), settings, audit, clock, describeUser: DescribeUser, onBlocked: netNotices.Add);
var totp = new TotpService(settings, audit, clock, protector.Protect, protector.Unprotect);
TotpProvisioning.ImportPending(totp, audit);   // the installer's shared IT-unlock secret, if it left one
AdminProvisioning.ImportPending(users, userStore, uninstall, audit);   // the installer's default Admin + uninstall password, if it left them
var ruleService = new BlockRuleService(new SqliteBlockRuleStore(db), unblock, audit, clock);
var maintenance = new LogMaintenance(deviceLog, settings);
var recovery = new RecoveryKeyService(settings, users, audit, hasher, clock);
var throttle = new LoginThrottle(clock);
var integrity = new IntegrityMonitor(deviceLog, audit, settings);

// Restrict who can stop/reconfigure the services (SYSTEM full control, Administrators read-only). The restriction is
// lifted only inside a password-gated maintenance window (see MaintenanceWindow) and re-applied at every start.
void ApplyServiceSecurity(bool restricted)
{
    foreach (var svcName in new[] { "SAMPService", "SAMPMonitor" })
    {
        try { ServiceSecurity.Apply(svcName, restricted); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            deviceLog.Append("service.hardening_failed", new { service = svcName, restricted, error = e.Message });
        }
    }
}
ApplyServiceSecurity(true);
var maintenanceWindow = new MaintenanceWindow(clock, ApplyServiceSecurity);
builder.Services.AddSingleton(maintenanceWindow);

builder.Services.AddSingleton(deviceLog);
builder.Services.AddSingleton(unblock);
builder.Services.AddSingleton(alertRelay);
builder.Services.AddSingleton(internet);
builder.Services.AddSingleton(maintenance);
builder.Services.AddSingleton(new ServiceApi(users, userStore, sessions, unblock, ruleService, uninstall, audit, deviceLog, settings, maintenance, recovery, throttle, integrity, maintenanceWindow, internet, totp, alerts,
    new LogExportService(audit, deviceLog, clock, settings, id => userStore.GetById(id)?.Username, Environment.MachineName), netNotices, captureStatus));
builder.Services.AddSingleton(integrity);
builder.Services.AddSingleton(new MonitorApi(unblock, deviceLog, alerts));
builder.Services.AddHostedService<WatchdogWorker>();
builder.Services.AddHostedService<PipeWorker>();
NetworkLogRegistration.Add(builder.Services, deviceLog, settings, clock, internet, captureStatus);   // network log: blocked connections + packet capture

await builder.Build().RunAsync();
