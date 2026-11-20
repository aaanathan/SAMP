# SAMP - StandAlone Machine Protector: Architecture and Technical Implementation

Audience: engineers who build, maintain, test or security-review SAMP. For day-to-day operation see [ADMIN_GUIDE.md](ADMIN_GUIDE.md).

## 1. Purpose and scope

SAMP protects a single, stand-alone Windows PC (no domain, no central server, no proxy assumed) from unmanaged USB storage and, optionally, from the public internet. It is a **local-only** product:

| Capability | Summary |
|---|---|
| USB block | Removable storage is blocked by default. A signed-in user unblocks it for a limited time (or "until reboot" for Admins); it re-blocks automatically. |
| Device rules | Allow/Block/"Don't log" rules by device class, vendor, vendor+product or serial. |
| Internet block | Blocks **public** destinations only (one Windows Firewall rule); local subnets and Admin-configured networks stay reachable. Same timed-unblock model as USB. |
| Roles | Admin, Operator, Viewer. Operators need their password and, for internet/USB unlock where configured, an IT-issued TOTP code. |
| Tamper evidence | Append-only hash-chained audit table, HMAC-chained encrypted device log with out-of-band anchors, integrity monitor. |
| Tamper resistance | SYSTEM services with a restricted service DACL, a mutual watchdog, and a password-gated uninstall/upgrade. |
| Operations | Block alerts (toast popup), device activity dashboard, log retention, decrypted text export (Admin), time-zone aware display. |

Non-goals: central management, remote administration, protection against a determined attacker who owns the machine **and** knows the Admin/uninstall passwords (see section 12).

## 2. Technology stack

* .NET 8, C# 12, nullable enabled, warnings as errors (`Directory.Build.props`).
* Services: `Microsoft.Extensions.Hosting` + `Hosting.WindowsServices`.
* UI: WPF (assembly `SAMP`), MVVM with CommunityToolkit.Mvvm; view models live in a UI-free assembly so they are unit-testable.
* Storage: SQLite with **SQLCipher** (`SQLitePCLRaw.bundle_e_sqlcipher`) via `Microsoft.Data.Sqlite.Core`.
* Crypto: Argon2id (`Konscious.Security.Cryptography.Argon2`), HMAC-SHA256 + HKDF, HMAC-SHA1 TOTP (RFC 6238), Windows DPAPI (LocalMachine).
* Windows integration: registry policy, `pnputil`, WMI (`System.Management`), Windows Firewall COM API (`HNetCfg.FwPolicy2`), WTS + `CreateProcessAsUser`, Windows Event Log.
* Installer: Inno Setup 7 (`installer/SAMP.iss`, `installer/build.ps1`), self-contained win-x64 publish.
* Tests: xUnit, 7 test projects plus shared fakes.

## 3. Solution layout

```
src/
  SAMP.Core          Domain models, abstractions (IAuditLog, ISettingsStore, IClock...), rule evaluator, setting keys, unblock/network helpers
  SAMP.Data          SQLCipher database, migrations, SQLite stores, DPAPI key protection
  SAMP.Security      Argon2id hasher, password policy, users, sessions, uninstall password, recovery key, TOTP
  SAMP.Logging       Encrypted, hash-chained device log + anchor sinks (file, Windows Event Log)
  SAMP.Usb           USB/network enforcement: registry blocker, device controller, firewall blocker, UnblockManager, InternetAccessManager, rules, alerts
  SAMP.Ipc           Named-pipe server/client, request/response envelope, monitor DTO
  SAMP.Client        Typed client (ISampService / PipeSampService) used by the UI
  SAMP.Service       SYSTEM Windows service "SAMPService": API, workers, provisioning, log export, hardening
  SAMP.Monitor       SYSTEM Windows service "SAMPMonitor": USB arrival/removal sensor
  SAMP.UninstallGuard  Console helper used by the installer to verify the uninstall password and restore policy
  SAMP.App.Core      View models (no WPF types)
  SAMP.App           WPF shell: views, tray icon, alert popup
tests/               App, Data, Installer, Logging, Security, Service, Usb tests; Shared, SharedUsb (fakes)
tools/TotpQr         Generates the shared IT-unlock secret and QR code
installer/           Inno Setup script and build script
```

Dependency direction (no cycles): `Core` <- `Data`, `Security`, `Logging`, `Usb`, `Ipc` <- `Service`/`Monitor`; `Core` <- `Client` <- `App.Core` <- `App`.

## 4. Runtime architecture

```mermaid
flowchart TB
  subgraph US["User session"]
    APP["SAMP.exe<br/>WPF app + tray"]
  end
  GUARD["SAMP.UninstallGuard.exe<br/>installer helper"]
  subgraph SYS["SYSTEM"]
    SVC["SAMPService<br/>API, policy, logs, watchdog"]
    MON["SAMPMonitor<br/>USB sensor"]
  end
  subgraph STORE["Encrypted storage (ProgramData)"]
    DB[("samp.db<br/>SQLCipher")]
    LOG[("devicelog-YYYYMMDD.db<br/>HMAC chain")]
    ANC[("anchors.log + mirror<br/>+ Event Log")]
  end
  WIN["Windows: registry policy,<br/>pnputil, Firewall"]

  APP -->|"pipe samp-ui"| SVC
  GUARD -->|"pipe samp-ui"| SVC
  MON -->|"pipe samp-monitor"| SVC
  SVC <-.->|"mutual supervision"| MON
  SVC -->|"reads/writes"| STORE
  SVC -->|"enforces"| WIN
  SVC -.->|"starts app for alerts<br/>(WTS CreateProcessAsUser)"| APP
```

Key properties:

* **The service is the single writer and the single trust boundary.** The UI and the monitor are untrusted clients; every authorization decision is made in `SAMPService`, never in the UI.
* **Only SAMPService touches the databases.** Both are SQLCipher files opened by one long-lived connection; the current device-log file is opened exclusively.
* **The monitor only senses.** It reports arrivals/removals to the service, which decides, enforces and logs. Reports that cannot be delivered are queued (max 1000) and retried.
* **The UI is a thin client.** It can be killed or absent; policy enforcement, timers and logging continue. When a device is blocked and the UI is not running, the service starts it in the signed-in user's session (section 8.4).

### 4.1 Processes and services

| Component | Account | Start | Role |
|---|---|---|---|
| `SAMPService` ("SAMP USB Access Service") | LocalSystem | auto, restart-on-failure (5 s x3) | API, enforcement, timers, logging |
| `SAMPMonitor` ("SAMP Device Monitor") | LocalSystem | auto, restart-on-failure | WMI `Win32_DeviceChangeEvent` (type 2/3) + 10 s poll, 500 ms debounce |
| `SAMP.exe --tray` | the signed-in user | HKLM Run value **and** a Startup-folder shortcut (security software sometimes removes Run entries; a second instance exits) | UI, tray icon, countdown, alert popup |
| `SAMP.UninstallGuard.exe` | installer's token | on demand | `--begin-maintenance`, `--verify`, `--restore-policy` |

### 4.2 Watchdog (`WatchdogWorker`)

Reconcile on start, then a 30 s tick: expire USB and internet unblock windows, detect clock rollback and policy drift, retry stuck devices (max 3 revive attempts), close the maintenance window, supervise the monitor service (restart if stopped, logged as `supervisor.restarted_partner`). Every minute a heartbeat record is written; hourly: log maintenance (prune + external copy) and integrity verification.

## 5. Data architecture

### 5.1 Files and locations

| Path | Contents | Protection |
|---|---|---|
| `C:\Program Files\SAMP` | binaries (self-contained) | admin-writable only via installer / maintenance window |
| `C:\ProgramData\SAMP\samp.db` | users, settings, audit, rules, unblock sessions | SQLCipher AES-256; folder ACL SYSTEM only |
| `C:\ProgramData\SAMP\samp.key`, `log.key` | 256-bit keys | DPAPI **LocalMachine** + app entropy |
| `C:\ProgramData\SAMP\logs\devicelog-YYYYMMDD.db` | one encrypted file per UTC day | SQLCipher; current day opened exclusively |
| `C:\ProgramData\SAMP\anchors\anchors.log` and `C:\ProgramData\SAMP.Anchor\anchors.log` | chain-head anchors | separate folders/ACLs so deleting the log folder does not delete them |
| `C:\ProgramData\SAMP.Provision` | transient hand-over files (IT secret, default credentials) | locked to SYSTEM+Administrators **before** writing; wiped by the service after import |
| Windows Event Log | anchor copies (`EventLogAnchorSink`) | OS |

`DataPaths.Prepare()` creates the folders and removes ACL inheritance, granting SYSTEM only. `SAMP_DATA_DIR` overrides the root (tests).

### 5.2 Main database schema (migrations are ordered; the list index is the schema version)

| Ver | Change |
|---|---|
| v1 | `Users`, `PasswordHistory`, `Settings` (key/value), `AuditLog` (+ triggers that abort `UPDATE`/`DELETE`: append-only) |
| v2 | `UnblockSessions`, `BlockRules` |
| v3 | `InternetSessions` (same shape as `UnblockSessions`) |
| v4 | `BlockRules.DontLog` |

New migrations **must be appended last**; inserting earlier would skip the step on existing installs. A test builds a real v3 database and upgrades it.

Settings keys are centralised in `SettingKeys` (unblock durations, external log path, retention days, time zone, internet settings, TOTP secret/period/lockout state, uninstall/recovery hashes and lockouts, integrity alert).

### 5.3 Audit log (SQLite table)

Each row: `Id, TimestampUtc, UserId, Action, Details, PrevHash, Hash` where `Hash = SHA-256(fields + PrevHash)`. Triggers make it append-only; `Verify()` re-walks the chain and reports the first broken id. It is **never pruned**. `MirroringAuditLog` additionally appends each entry to the device log (`audit` events) so audit events are covered by the device log's chain and anchors as well. Audit rows record *who* did what (for example USB/internet block and unblock name the user), and never record passwords, TOTP codes or export paths.

### 5.4 Device log

* One SQLCipher file per UTC day; a single **HMAC-SHA256** chain runs across days. Keys are derived from the master log key with HKDF (separate encryption/MAC keys).
* Every 50 records (`AnchorEveryRecords`) and at start/stop the chain head is written to independent anchor sinks. `Verify()` checks the chain and compares against anchors; deleted or truncated days are detected as missing records/anchor mismatch.
* Event types: `device.connected|present|removed`, `heartbeat`, `service.start|stop|unclean_shutdown|error|hardening_failed`, `monitor.started|stopped`, `log.pruned`, `log.replicate_failed`, `integrity.failed`, `supervisor.restarted_partner`, mirrored `audit`.
* **Retention:** `RetentionDays` (7-3650, default 30, runtime-changeable, persisted in `log.retention_days`). `LogMaintenance.Run` (hourly) copies closed days to the external path (still encrypted) and prunes older days; a day is deleted only after its copy exists when a path is configured. A signed `log.pruned` record is appended first.
* **"Don't log" rules:** the arrival/removal record is skipped when any enabled, in-scope matching rule has `DontLog`; blocking and the alert popup are unaffected.

## 6. Security architecture

### 6.1 Identity, roles and sessions

| Role | Can |
|---|---|
| Viewer | read status and Dashboard (device activity table); cannot unblock |
| Operator | block/unblock USB (password re-entry, plus the TOTP code once the IT secret is provisioned) and internet (password + TOTP, always) for the configured duration |
| Admin | everything: users, rules, Policy, settings, logs, export, "until reboot", internet configuration; password only (no TOTP) |

* Passwords: **Argon2id** (m=64 MiB, t=3, p=2, 16-byte salt, fixed-time compare). Policy: min 12 chars, 3 of 4 classes, must not contain the username, last 5 not reusable. Lockouts and a global `LoginThrottle` (10 failures/min -> 30 s cool-down) blunt online guessing.
* Sessions: random token, 15-minute idle timeout, revoked on logout/disable. Roles are checked **per command inside the service**.
* Sensitive actions (unblock, internet unblock, log export, uninstall password change, TOTP provisioning) require **password re-entry** in addition to a session.
* **Error-code contract:** `unauthorized` means "your session is invalid or you lack the role"; the client signs the user out on it when the session is gone. Business refusals use `invalid`, so a wrong password never logs the user out.

### 6.2 IT-unlock TOTP

RFC 6238, HMAC-SHA1, 6 digits, **5-minute period** (configurable 30-3600 s), one **shared secret for all machines** (stand-alone fleet, one QR). Generated by `tools/TotpQr` into the git-ignored `TOTP_QR/` folder; the installer carries it to `SAMP.Provision`, the service imports it, protects it with DPAPI and stores it in `Settings`. Replay protection per purpose (`totp.last_step.usb|internet|enrol`) and failed-attempt lockout. The current step is accepted, plus the previous step for a short clock tolerance right after a step boundary. When the secret is provisioned, Operators must enter a code to unblock USB or internet; for the internet an Operator cannot unblock at all until it is provisioned. Admins never need one.

### 6.3 Uninstall protection and maintenance window

* The uninstall password (Argon2id, separate lockout) is mandatory at first run. `ServiceSecurity` gives SYSTEM full control and Administrators read-only on both services.
* Upgrade/uninstall by Inno Setup (not SYSTEM) therefore needs a **password-gated maintenance window**: `SAMP.UninstallGuard --begin-maintenance` -> pipe `maintenance.begin` -> the service temporarily relaxes the service DACL for a short period, which closes by itself; a service restart re-applies the restriction. Silent upgrades take `/UNINSTPASSWORDFILE=` (read and destroyed) or `/UNINSTPASSWORD=`.
* If no main service exists (a failed earlier install), the password cannot be checked and the removal is allowed so installs can be repaired.
* On uninstall: `--restore-policy` removes the USB policy, re-enables disabled devices and removes the firewall rule; then the data folders are deleted (section 10.3).

### 6.4 Recovery

A one-time **recovery key** (shown once at manual setup; only its hash is stored) can reset an Admin password (`recovery.reset`), with its own lockout and rotation. It is not issued in default-credentials mode (nobody would see it).

### 6.5 Local IPC security

* Named pipes: `samp-ui` (authenticated local users; every command except the few public ones needs a session token) and `samp-monitor` (**SYSTEM and Administrators only**, ACL set at creation).
* Newline-delimited JSON, 256 KB line limit, 30 s read timeout (silent clients are dropped), malformed input gets a `bad_request` and the server keeps serving.
* Public commands: `setup.status`, `setup.complete` (only while no users exist), `login`, `alerts.poll` (device names only, so the popup works on the sign-in screen), `status.public`, `recovery.reset`, `maintenance.begin`, `uninstall.verify`.

### 6.6 Handling of untrusted input

Device names/serials come from hardware. They are flattened (control characters -> spaces, length-capped) before reaching log exports or command lines, so a device cannot forge log lines or inject arguments. SQL always uses parameters.

## 7. IPC API

Request `{command, token?, args?}` -> response `{ok, error?, code?, data?}`. Dispatch is in `ServiceApi.HandleAsync` in three tiers.

| Tier | Commands |
|---|---|
| Public | `setup.status`, `setup.complete`, `login`, `alerts.poll`, `status.public`, `recovery.reset`, `maintenance.begin`, `uninstall.verify` |
| Any signed-in user | `logout`, `auth.verify`, `me`, `password.change`, `status`, `devices.recent`, `internet.status`, `totp.status`, `unblock`, `block`, `internet.unblock`, `internet.block` (role checks inside: Viewer cannot act; Operator TOTP rules apply) |
| Admin only | `users.list|create|setActive|setRole|resetPassword`, `rules.list|add|update|delete`, `settings.get|setDuration|setMax|setExternalLogPath|setTimeZone|setRetention`, `internet.settings|setEnabled|setDuration|setMax|setNetworks`, `totp.provision|clear`, `audit.query|verify`, `devicelog.query|verify`, `integrity.get|acknowledge`, `uninstall.change`, `logs.export.start|page|finish` |

Monitor pipe: `device.arrived`, `device.removed`, `device.present`, `monitor.started`, `monitor.stopped`.

The typed client (`ISampService`/`PipeSampService`) maps these to `Result<T>`; it is the only thing the UI sees, and tests substitute a `FakeService`.

## 8. Enforcement design

### 8.1 USB (`UnblockManager`, `RegistryUsbBlocker`)

State = global lock (default on) + an optional `UnblockSession` (user, expiry, last seen). `Apply(globalBlocked, rules)` rewrites the **entire** policy subtree every time (idempotent, self-healing):

* `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions` (device installation restrictions, deny list from rules)
* `...\RemovableStorageDevices\{53f56307-...}` (deny read/write for removable disks)
* `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start`

Devices already connected are enabled/disabled through `IDeviceController` (`pnputil`). A device stuck with a problem code (22 disabled, 28 no driver, 48 blocked by policy) is revived on unblock and by the watchdog (`/restart-device`, then `/remove-device` + `/scan-devices`), at most 3 attempts. Enforcement continues past a failing device (errors are collected, retried, audited once).

**Timer model:** durations come from settings (default, plus an Admin maximum); Operators get the configured duration only; Admins may choose any duration up to the maximum or "until reboot" (such a session ends when the service starts after a reboot, detected from the gap in its last-seen time). On service start `Reconcile` ends sessions that expired while the PC was off, and a backwards clock change ends the window rather than extending it.

### 8.2 Rules (`RuleEvaluator`)

Match types: device class, vendor id, vendor+product, serial. The **most specific** matching rule wins (serial 4 > vendor+product 3 > vendor 2 > class 1); at equal specificity **Block beats Allow**. Scope is `Always` or `OnlyWhenLocked`. `ShouldSkipLog` is evaluated over *any* matching enabled in-scope rule, independent of which rule decides the action. Rule add/update/delete is audited (including `dontLog=true`).

### 8.3 Internet (`InternetAccessManager`, `WindowsFirewallBlocker`)

Disabled until an Admin enables it. One outbound block rule named `SAMP - Block internet` (group `SAMP`, all profiles) whose `RemoteAddresses` are the **complement** of loopback, link-local, private ranges and the Admin's allowed networks, so only public destinations are blocked and local traffic, an internal proxy or an EDR endpoint on an allowed network are unaffected. The rule is only rewritten when it differs (no firewall churn), uses the COM API (language independent), and is removed when unblocked, on uninstall, and by `--restore-policy`. Timing, roles and TOTP mirror USB, using the `InternetSessions` table.

*Limitation:* tunnelling/proxy agents (for example Zscaler, SentinelOne, Trend Micro) can defeat a destination-based firewall rule. Validate on a clean machine.

### 8.4 Block alerts

`UnblockManager` raises a `DeviceBlockAlert` into `BlockAlertBuffer` (in-memory, 50 entries, ids restart at 1 after a service restart, which the app detects and does not replay). The running app polls `alerts.poll` and shows a bottom-right toast with the logo (respecting the per-user setting `ToastEnabled`). `AlertRelay` additionally launches the UI in the active console session with `WTSQueryUserToken` + `CreateProcessAsUser` as `SAMP.exe --tray --alert <base64url payload>` when it is not running, so alerts appear even with the app closed. No alert is shown for internet blocks.

## 9. Service internals

`Program.cs` composes everything by hand (no hidden DI magic): paths -> DPAPI keys -> `SqlCipherDatabase` + migrations -> stores -> `DeviceLog` (+ anchor sinks, retention from settings) -> audit (`MirroringAuditLog`) -> services (`UserService`, `UninstallPasswordService`, `RecoveryKeyService`, `TotpService`) -> managers -> `ServiceApi`/`MonitorApi` -> workers (`WatchdogWorker`, `PipeWorker`). Provisioning imports run before the pipe starts. `StartupChecks.RecordStart` detects an unclean previous shutdown (`service.unclean_shutdown`).

* `LogExportService` (section 9.1), `LogMaintenance`, `IntegrityMonitor` (persistent alert until an Admin acknowledges; unchanged damage does not re-alert), `MaintenanceWindow`, `LoginThrottle` live in the service assembly.
* Time: `IClock` everywhere (tests use `FakeClock`). Storage is UTC; the UI converts with the Admin-chosen display time zone (`AppTime`), which every user receives with `status`.

### 9.1 Log export

Admin-only, three steps over paged IPC so no message exceeds 256 KB:

1. `logs.export.start {password, fromUtc?, toUtc?, includeHeartbeats}` - re-verifies the Admin password, verifies **both** chains, grants this session a 15-minute export permission, audits `logs.export_started`, returns the header (integrity result, period, time zone, warning that the file is decrypted).
2. `logs.export.page {section: audit|device, after}` - up to 500 records or ~90 KB per page, oldest first; the mirrored `audit` copies and (by default) heartbeats are omitted from the device section.
3. `logs.export.finish {counts}` - audits `logs.exported` with counts only.

Text is human readable ("Device connected ... BLOCKED (USB is blocked) | Windows user ... | USB was unblocked by priya"), timestamps carry the zone offset, and all fields are flattened. The **app writes the file** with the signed-in user's permissions, so the SYSTEM service never writes to an Admin-chosen path; a partial file is deleted on failure.

## 10. Installation and lifecycle

### 10.1 Build

`installer\build.ps1` publishes the four executables self-contained (win-x64) and runs Inno Setup, passing build-time defines: version, publish dir, the IT-unlock secret (`TOTP_QR\totp-secret.txt`, optional), and the default credentials (`default-credentials.json`, optional, validated: real values, admin and uninstall passwords differ).

### 10.2 Install / upgrade

1. `InitializeSetup`: an existing install with a live service is "protected"; the uninstall password is required (page, or silent parameters) and a maintenance window is opened.
2. `PrepareToInstall`: stop/remove services and kill leftovers (including a stray `SAMP.exe`).
3. File copy, then in `ssPostInstall`: on a **fresh install only**, delete orphaned `SAMP`/`SAMP.Anchor` data (an old database whose key no longer matches would crash the service at start); write the provisioning files into the locked `SAMP.Provision`; create the two services (`sc create`, failure actions, restricted DACL applied by the service); start them; Run key + Startup shortcut.
4. **First start:** `TotpProvisioning` imports the IT secret; `AdminProvisioning` creates the first Admin and the uninstall password from the default credentials if no user exists (Admin forced to change the password at first sign-in unless the file says otherwise). Both files are overwritten and deleted. If the file is absent or rejected (policy violation, bad JSON) nothing is created and the **setup screen** appears; the reason is audited as `provision.failed`. The credentials JSON itself is never shipped: the installer embeds the values (base64 JSON) and writes them only into the locked folder.

Upgrades never touch ProgramData.

### 10.3 Uninstall

Password check (maintenance window) -> stop/delete services -> `--restore-policy` -> remove files -> `usPostUninstall`: take ownership, grant Administrators, and delete `ProgramData\SAMP`, `SAMP.Anchor` and `SAMP.Provision`, so a reinstall starts clean. **Logs are deleted with the product**; export them first if needed.

## 11. UI architecture

* `ShellViewModel` builds navigation from the signed-in role: everyone gets Dashboard and My Account; users who can unblock (Admin, Operator) also get Policy; Admins additionally get Users, Device Rules, Device Log, Audit Log and Settings. A `MustChangePassword` user is forced through a change-password page.
* Screens: Startup (animated loader) -> Login (or Setup when no users) -> Main. Dashboard (welcome, four equal status cards, device activity table with blocked = green / allowed = red, history), Policy (USB, internet, timing), Users, Rules (incl. "Don't log"), Device/Audit log, Settings (log location, time zone, log retention, export, uninstall password).
* `ViewModelBase.RunAsync` standardises busy/error/info handling. Secrets in `PasswordBox` are bound through an attached helper and cleared after use.
* `TrayController` provides the tray icon, countdown and re-block/unblock shortcuts; `BlockAlertPresenter` draws the toast.
* Styling lives in `App.xaml` (colour tokens, font, modern DataGrid/DatePicker/ComboBox templates, group boxes). Views were verified with a WPF render harness.

## 12. Threat model summary

| Threat | Mitigation | Residual risk |
|---|---|---|
| Operator plugs unauthorised USB | registry deny + device disable, auto re-block, rules | policy is per-PC; a local Admin who knows the uninstall password can remove SAMP |
| Delete/edit logs to hide activity | append-only triggers, HMAC chain, multi-location anchors, integrity alert | deleting everything incl. anchors on the same PC is detectable only if an anchor copy survives (Event Log, external copy) |
| Kill/stop the service | restricted DACL, mutual watchdog, restart-on-failure | an actor with SYSTEM bypasses this |
| Brute-force passwords | Argon2id, lockouts, global throttle | - |
| Steal the DB/keys | SQLCipher, DPAPI LocalMachine, SYSTEM-only ACLs | DPAPI LocalMachine is readable by SYSTEM-level code on the same PC |
| Sniff provisioning secrets | folder locked before writing, wipe after use | the **installer** contains the IT secret and default credentials: protect it |
| Forged log lines via device names | flattening/length caps | - |
| Internet block bypass | complement-based firewall rule | proxy/VPN/EDR tunnels; validate per environment |

## 13. Testing and quality

Seven xUnit projects cover: rule evaluation, enforcement with fakes (`FakeBlocker`, `FakeDevices`, `FakeNetBlocker`, `FakeClock`), the service API end to end (`ApiEnv`), migrations (including a real v3 -> v4 upgrade), device-log chain/verify/paging/retention, security primitives, view models (`FakeService`), and **static checks of the installer script** (guard options, protected-folder ordering, data removal only on uninstall/fresh install, credentials never listed as a shipped file). A render harness checks that every view loads.

Known state: six tests that use real named pipes and the guard process fail in this development environment; they are not caused by recent changes and should be re-checked on a CI agent.

**Not verified on real hardware/OS:** the end-to-end installer run, the SYSTEM-session app launch, the firewall rule on a clean machine, the real-stick scenarios (driver/problem-code recovery), and the WMI watcher.

## 14. Extension guidelines

* **New IPC command:** add it to the right tier in `ServiceApi.HandleAsync`, enforce role (+ password where it changes security state), use `ArgumentException`/`InvalidOperationException` for refusals (-> `invalid`), audit changes, add a client method, extend `FakeService`, add tests.
* **New setting:** add a key to `SettingKeys`, validate server-side, audit the change, expose via `settings.get`.
* **Schema change:** append a migration, never edit or reorder; add an upgrade test.
* **New log event:** use `DeviceLog.Append`; add a friendly label in `LogExportService.EventNames`.
* **Anything from hardware or users in logs/commands:** flatten and cap it.

## 15. Related documents

* [ADMIN_GUIDE.md](ADMIN_GUIDE.md) - operation, policy, rules, default credentials, log export.
* `IMPLEMENTATION_PLAN.md` - original phased plan.
