# CONTEXT.MD - SAMP technical setup, written for reuse

Purpose of this file: a complete, self-contained description of how SAMP (StandAlone Machine Protector) is built, so a new project (planned: **AutoIT**, in `D:\PlayArea\AutoIT`) can be created with the same technical setup. Read section 14 first for how to reuse it; sections 1-13 describe the setup itself. Deeper detail lives in `docs/ARCHITECTURE.md` (authoritative, 15 sections), `docs/ADMIN_GUIDE.md`, `IMPLEMENTATION_PLAN.md`, `installer/README.md`.

Everything below was verified against the source in `D:\PlayArea\SAMP` on 2026-11-16. Anything marked **(unverified)** was not run in the dev environment.

---

## 1. What SAMP is (so you know which parts are product-specific)

A **local-only, stand-alone Windows 10/11 security agent**: blocks USB storage (and optionally public internet) by default, lets a signed-in user unblock it for a limited time, auto re-blocks, and keeps tamper-evident logs. No domain, no server, no cloud.

Product-specific parts (do NOT copy blindly): USB/registry/firewall enforcement (`SAMP.Usb`), device monitor (`SAMP.Monitor`), rules, block-alert toast, TOTP IT-unlock policy.
Reusable platform parts: everything else (solution layout, service+UI split, IPC, encrypted DB, auth/roles, audit chain, installer, tests, UI shell, build scripts).

---

## 2. Technology stack

| Area | Choice |
|---|---|
| Runtime / language | .NET 8 (LTS), C# 12, `Nullable` enabled, `ImplicitUsings` enabled, **`TreatWarningsAsErrors=true`** |
| Solution format | `.slnx` (new XML solution format), folders `/src/`, `/tools/`, `/tests/` |
| Services | `Microsoft.Extensions.Hosting` 8.0.1 + `Microsoft.Extensions.Hosting.WindowsServices` 8.0.1, run as LocalSystem |
| UI | WPF (`net8.0-windows`, `UseWPF`, `UseWindowsForms` only for tray `NotifyIcon`), MVVM via `CommunityToolkit.Mvvm` 8.3.2 |
| Storage | SQLite + **SQLCipher**: `Microsoft.Data.Sqlite.Core` 8.0.11 + `SQLitePCLRaw.bundle_e_sqlcipher` 2.1.10 (hand-written SQL, no ORM) |
| Key protection | Windows DPAPI **LocalMachine** + app-specific entropy (`System.Security.Cryptography.ProtectedData` 8.0.0) |
| Passwords | Argon2id (`Konscious.Security.Cryptography.Argon2` 1.3.1): m=64 MiB, t=3, p=2, 16-byte salt, fixed-time compare |
| Other crypto | HMAC-SHA256 + HKDF (device-log chain), SHA-256 (audit chain), HMAC-SHA1 TOTP RFC 6238 |
| Windows integration | registry, `pnputil`, WMI (`System.Management` 8.0.0), Windows Firewall COM (`HNetCfg.FwPolicy2`), WTS + `CreateProcessAsUser`, Event Log (`System.Diagnostics.EventLog` 8.0.1), `System.ServiceProcess.ServiceController` 8.0.1 |
| IPC | Named pipes, newline-delimited JSON (`System.Text.Json`, Web defaults, string enums) |
| Installer | Inno Setup 6.4+ (`installer/SAMP.iss`), self-contained win-x64 publish |
| Tests | xUnit 2.9.2, `Microsoft.NET.Test.Sdk` 17.11.1, `xunit.runner.visualstudio` 2.8.2, hand-written fakes (no mocking library) |

### 2.1 `Directory.Build.props` (repo root, applies to every project)

```xml
<Project>
  <PropertyGroup>
    <LangVersion>12</LangVersion>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <Product>SAMP - StandAlone Machine Protector</Product>
    <Description>SAMP - StandAlone Machine Protector</Description>
    <!-- light background agent: workstation GC, no background GC, no PGO, release memory sooner -->
    <ServerGarbageCollector>false</ServerGarbageCollector>
    <ConcurrentGarbageCollection>false</ConcurrentGarbageCollection>
    <TieredPGO>false</TieredPGO>
  </PropertyGroup>
  <ItemGroup>
    <RuntimeHostConfigurationOption Include="System.GC.ConserveMemory" Value="5" />
  </ItemGroup>
</Project>
```
Plus `MemoryTrim.TryTrim()` called from the watchdog tick (rate-limited) to hand unused memory back to Windows.

### 2.2 `.gitignore`
`bin/ obj/ *.user .vs/ artifacts/ TOTP_QR/ default-credentials.json` - build output, the shared IT secret/QR, and the default credentials are never committed.

---

## 3. Solution layout and dependency rules

```
<repo>/
  <Name>.slnx
  Directory.Build.props
  CONTEXT.MD  IMPLEMENTATION_PLAN.md  .gitignore
  default-credentials.example.json        (real default-credentials.json is git-ignored)
  build/publish.sh                        (bash publish of all shipped exes)
  docs/ARCHITECTURE.md  docs/ADMIN_GUIDE.md
  installer/  <Name>.iss  build.ps1  README.md  wizard-large.bmp  wizard-small.bmp  repair/Repair-*.ps1|cmd
  src/
    X.Core            domain models, abstractions, pure logic, setting keys   (no dependencies)
    X.Data            SQLCipher DB, migrations, stores, DPAPI key protection  -> Core
    X.Security        Argon2id, password policy, users, sessions, TOTP, uninstall pwd, recovery key -> Core
    X.Logging         encrypted hash-chained device log + anchor sinks        -> Core, Data
    X.<Domain>        product-specific enforcement (SAMP: SAMP.Usb)           -> Core
    X.Ipc             pipe server/client, request/response envelope           (only ServiceController pkg)
    X.Client          typed client ISampService / PipeSampService + Result<T> -> Ipc
    X.Service         SYSTEM Windows service: API, workers, provisioning, hardening -> Core,Security,Data,Usb,Logging,Ipc
    X.Monitor         second SYSTEM service (sensor), reports over pipe      -> Core,Usb,Ipc
    X.UninstallGuard  console helper called by the installer                  -> Core,Usb,Ipc
    X.Repair          single-file self-contained repair exe (no deps)
    X.Cleanup         single-file forced-removal exe for IT (not in installer) -> Core,Usb
    X.App.Core        view models, NO WPF types                               -> Core, Client
    X.App             WPF shell: views, tray, toast (assembly name "SAMP")    -> Core, Client, App.Core
  tests/  X.App.Tests  X.Data.Tests  X.Installer.Tests  X.Logging.Tests  X.Security.Tests  X.Service.Tests  X.Usb.Tests
          Shared/TestSupport.cs   SharedUsb/Fakes.cs      (linked into test projects via <Compile Include=... Link=...>)
  tools/  TotpQr (generates the shared TOTP secret + QR PNG)  make_icon.py
  artifacts/ (git-ignored build output: publish/, repair-pkg/, SAMP.Repair/, SAMP.Cleanup/, Setup exe)
```

**Rules:**
* Dependency direction, no cycles: `Core` <- `Data`/`Security`/`Logging`/`Usb`/`Ipc` <- `Service`/`Monitor`; `Core` <- `Client` <- `App.Core` <- `App`.
* The UI never references Data/Security/Usb: it only talks to the service through `ISampService`.
* Business logic lives in plain libraries behind interfaces (`IClock`, `IAuditLog`, `ISettingsStore`, `IUserStore`, `IKeyProtector`, `IDeviceController`, ...). Windows-specific implementations are thin and injected; tests use fakes.
* Each csproj is tiny: TargetFramework + only its own packages/project refs (versions pinned per csproj, no central package management).
* Executables that run on a Windows box: `net8.0` (services/consoles) except the UI which is `net8.0-windows`. Service/Cleanup/UninstallGuard set `AllowUnsafeBlocks` (P/Invoke). Repair sets `InvariantGlobalization`. Every exe uses `SatelliteResourceLanguages=en` where applicable and shares one `.ico` (`src/SAMP.App/Assets/samp.ico`).

---

## 4. Runtime architecture

```
 User session:   SAMP.exe (WPF + tray)  --pipe "samp-ui"-->  SAMPService (SYSTEM)
 Installer:      SAMP.UninstallGuard    --pipe "samp-ui"-->  SAMPService
 SYSTEM:         SAMPMonitor            --pipe "samp-monitor"-> SAMPService   (mutual supervision)
 SAMPService  <->  encrypted storage (ProgramData) and Windows enforcement (registry, pnputil, firewall)
 SAMPService  --WTS CreateProcessAsUser-->  starts SAMP.exe --tray --alert <base64url> when UI is not running
```

Principles (keep these for any new project):
1. **The service is the single writer and single trust boundary.** The UI and monitor are untrusted clients; every authorization decision happens in the service, never in the UI.
2. **Only the service touches the databases** (one long-lived SQLCipher connection; all access serialized through a lock in `SqlCipherDatabase.With`).
3. **Sensors only sense** (monitor reports; service decides/enforces/logs; undelivered reports queued, max 1000, retried).
4. **UI is a thin, killable client.** Enforcement, timers and logging continue without it.
5. **Fail secure**: any error/missing record/corruption => default (blocked) state.
6. Time via `IClock` everywhere; storage in UTC; UI converts with an Admin-chosen display time zone (`AppTime`).

### 4.1 Processes
| Component | Account | Start | Notes |
|---|---|---|---|
| `SAMPService` | LocalSystem | auto, restart-on-failure (5 s x3) | API, enforcement, timers, logging |
| `SAMPMonitor` | LocalSystem | auto, restart-on-failure | WMI `Win32_DeviceChangeEvent` + 10 s poll, 500 ms debounce |
| `SAMP.exe --tray` | signed-in user | HKLM `Run` value **and** `{commonstartup}` shortcut (second instance exits) | tray, countdown, toast |
| `SAMP.UninstallGuard.exe` | installer token | on demand | `--begin-maintenance`, `--verify`, `--restore-policy` |

### 4.2 Watchdog (`WatchdogWorker : BackgroundService`, `PeriodicTimer` 30 s)
Reconcile on start; each tick: expire unblock windows, detect clock rollback and policy drift, retry stuck devices (max 3), close maintenance window, `MemoryTrim`, supervise partner service (restart if stopped, log `supervisor.restarted_partner`). Heartbeat record every minute; hourly: log maintenance (prune + external copy) and integrity verification. Every step wrapped in `Guard(name, action)` so one failure never kills the loop.

### 4.3 Service composition (`SAMP.Service/Program.cs`)
Manual composition root, no hidden DI magic. Order: `Host.CreateApplicationBuilder` + `AddWindowsService(ServiceName="SAMPService")` -> Windows-only guard -> `DataPaths.Prepare()` -> DPAPI keys (`DatabaseKeyStore.LoadOrCreate` for `samp.key` and `log.key`) -> `SqlCipherDatabase`(+migrations) -> `DeviceLog` (+anchor sinks) -> stores -> `MirroringAuditLog` -> services (User, UninstallPassword, RecoveryKey, Totp) -> managers -> **provisioning imports** (`TotpProvisioning.ImportPending`, `AdminProvisioning.ImportPending`) -> `ApplyServiceSecurity(true)` -> register singletons -> `AddHostedService<WatchdogWorker>()`, `AddHostedService<PipeWorker>()` -> `RunAsync()`. `StartupChecks.RecordStart` detects an unclean prior shutdown.

---

## 5. Data architecture

| Path | Contents | Protection |
|---|---|---|
| `C:\Program Files\SAMP` | self-contained binaries | writable only via installer / maintenance window |
| `C:\ProgramData\SAMP\samp.db` | users, settings, audit, rules, sessions | SQLCipher AES-256; folder ACL SYSTEM only |
| `...\samp.key`, `log.key` | 256-bit keys | DPAPI LocalMachine + entropy `"SAMP.DbKey.v1"` |
| `...\logs\devicelog-YYYYMMDD.db` | one encrypted file per UTC day | SQLCipher; current day opened exclusively |
| `...\anchors\anchors.log` + `C:\ProgramData\SAMP.Anchor\anchors.log` + Windows Event Log | chain-head anchors | separate folders/ACLs so deleting logs does not delete anchors |
| `C:\ProgramData\SAMP.Provision` | transient hand-over files (IT secret, default credentials) | locked to SYSTEM+Administrators **before** writing; wiped after import |
| `C:\ProgramData\SAMP.Repair` | hidden repair package (payload.zip + sha256 + repair exe) | Administrators/SYSTEM |

* `DataPaths` creates folders, removes ACL inheritance, grants SYSTEM only. Env var `SAMP_DATA_DIR` overrides the root (tests).
* `SqlCipherDatabase`: one `SqliteConnection` (`Pooling=false`, `DefaultTimeout=5`), `PRAGMA key = "x'<hex>'"`, verify via `SELECT count(*) FROM sqlite_master`, `foreign_keys=ON`, `journal_mode=WAL`, then `Migrator.Apply`. Wrong key => `InvalidOperationException`.
* `DatabaseKeyStore.LoadOrCreate`: random 32 bytes, write `.tmp` with DPAPI protection then atomic `File.Move`.

### 5.1 Migrations
Ordered list of SQL strings; **list index = schema version**. Append only, never edit or reorder (inserting earlier skips the step on existing installs). A test builds a real old-version DB and upgrades it. SAMP: v1 `Users, PasswordHistory, Settings, AuditLog (+ triggers aborting UPDATE/DELETE)`; v2 `UnblockSessions, BlockRules`; v3 `InternetSessions`; v4 `BlockRules.DontLog`.

### 5.2 Settings
Key/value table; all keys centralised in `SettingKeys` (const strings); validate server-side, audit changes, expose via `settings.get`.

### 5.3 Audit log (table)
`Id, TimestampUtc, UserId, Action, Details, PrevHash, Hash`, `Hash = SHA-256(fields + PrevHash)`; triggers make it append-only; `Verify()` re-walks and reports first broken id; never pruned. `MirroringAuditLog` also appends each entry to the device log. Never records passwords, TOTP codes, export paths.

### 5.4 Device log
One SQLCipher file per UTC day, one **HMAC-SHA256 chain across days**, encryption/MAC keys derived from the master log key with HKDF. Every 50 records and on start/stop the chain head goes to independent anchor sinks (`FileAnchorSink` x2, `EventLogAnchorSink`); `Verify()` compares chain vs anchors. Retention: `RetentionDays` 7-3650 (default 30), hourly `LogMaintenance.Run` copies closed days (still encrypted) to an optional external path and prunes old days only after the copy exists; a signed `log.pruned` record is appended first. Event naming: dotted lower-case (`service.start`, `device.connected`, `integrity.failed`...). Add friendly labels in `LogExportService.EventNames`.

---

## 6. Security architecture

* **Roles:** Viewer (read), Operator (act with password re-entry, + TOTP where provisioned), Admin (everything; password only). Roles checked **per command inside the service**.
* **Passwords:** Argon2id; policy min 12 chars, 3 of 4 classes, must not contain username, last 5 not reusable; per-account lockout + global `LoginThrottle` (10 failures/min -> 30 s cool-down).
* **Sessions:** random token, in-memory, 15 min idle timeout, revoked on logout/disable. Sensitive actions require password **re-entry** on top of the session.
* **Error-code contract:** `unauthorized` = invalid session/insufficient role (client signs out only if the session is truly gone, checked via `me`); business refusals use `invalid`, so a wrong password never logs the user out. Service refusals: throw `ArgumentException`/`InvalidOperationException` -> `invalid`.
* **TOTP (IT unlock):** RFC 6238, SHA1, 6 digits, 5-min period (30-3600 configurable), one shared secret for the fleet generated by `tools/TotpQr` into git-ignored `TOTP_QR/`; per-purpose replay protection (`totp.last_step.<purpose>`), lockout, previous step accepted for clock tolerance.
* **Uninstall protection:** mandatory uninstall password (Argon2id, own lockout). `ServiceSecurity` DACL = SYSTEM full, Administrators read-only on both services. Installer (not SYSTEM) needs a **password-gated maintenance window**: `UninstallGuard --begin-maintenance` -> pipe `maintenance.begin` -> service relaxes DACL briefly, closes by itself; restart re-applies. Silent installs: `/UNINSTPASSWORDFILE=` (read + destroyed) or `/UNINSTPASSWORD=`. No main service present => allow (repair).
* **Recovery key:** one-time key shown once at manual setup (hash only stored) resets an Admin password; not issued in default-credentials mode.
* **Pipes:** `samp-ui` = any authenticated local user (token needed for all but public commands); `samp-monitor` = **SYSTEM + Administrators only** (ACL at creation via `NamedPipeServerStreamAcl.Create`). 256 KB line limit, 30 s read timeout, malformed input -> `bad_request` and keep serving.
* **Untrusted input:** hardware/user strings are flattened (control chars -> spaces, length-capped) before logs/exports/command lines. SQL always parameterized.
* **Provisioning:** installer embeds default credentials (base64 JSON) and IT secret as compile-time defines, writes them only into the locked `SAMP.Provision` folder; service imports, overwrites and deletes. The credentials JSON is never shipped as a file. If rejected/absent -> UI shows the **setup screen**; reason audited `provision.failed`.

---

## 7. IPC contract

Wire: `{command, token?, args?}` -> `{ok, error?, code?, data?}`, one JSON line each (`IpcRequest`, `IpcResponse.Success/Fail`, `IpcJson.Options` = Web defaults + `JsonStringEnumConverter`). `PipeServer(pipeName, IIpcHandler, PipeAccessMode)`; `PipeClient.SendAsync(command, token, args)`.

Dispatch lives in `ServiceApi.HandleAsync` in three tiers:
* **Public:** `setup.status`, `setup.complete` (only while no users), `login`, `alerts.poll`, `status.public`, `recovery.reset`, `maintenance.begin`, `uninstall.verify`.
* **Any signed-in:** `logout`, `auth.verify`, `me`, `password.change`, `status`, `devices.recent`, `internet.status`, `totp.status`, `unblock`, `block`, `internet.unblock|block` (role checks inside).
* **Admin only:** `users.*`, `rules.*`, `settings.*`, `internet.*` config, `totp.provision|clear`, `audit.query|verify`, `devicelog.query|verify`, `integrity.get|acknowledge`, `uninstall.change`, `logs.export.start|page|finish`.
Monitor pipe: `device.arrived|removed|present`, `monitor.started|stopped`.

Client side: `ISampService` (interface) + `PipeSampService` (maps commands to `Result<T>`; returns `Result.Fail("The SAMP service is not reachable.","unreachable")` on IO errors; raises `SessionExpired`). It is the only thing the UI sees; tests substitute a `FakeService`.

**Adding a command:** put it in the right tier, enforce role (+ password re-entry if it changes security state), throw for refusals, audit changes, add client method, extend `FakeService`, add tests.

**Large data** (log export): paged over IPC (<=500 records or ~90 KB per page) with start/page/finish; the **app** writes the file with the user's permissions so SYSTEM never writes to a user-chosen path.

---

## 8. Enforcement design (SAMP-specific, but the pattern is reusable)

* State = global lock (default on) + optional timed session. `Apply(globalBlocked, rules)` rewrites the **entire** policy subtree every time (idempotent, self-healing); watchdog re-asserts it (drift correction).
* Timer model: durations from settings (default + Admin maximum); Operators get the configured duration only; Admins any duration up to max or "until reboot". On start `Reconcile` ends sessions that expired while off; backward clock change ends the window rather than extending it.
* Rules: most specific wins (serial 4 > vendor+product 3 > vendor 2 > class 1); equal specificity Block beats Allow; scope Always/OnlyWhenLocked; `DontLog` evaluated independently.
* Internet block: one outbound Windows Firewall rule (`SAMP - Block internet`, group `SAMP`) whose RemoteAddresses are the complement of loopback/link-local/private/allowed ranges; only rewritten when different; COM API (language independent). Known limit: proxy/VPN/EDR tunnels.
* Block alerts: `BlockAlertBuffer` (in-memory, 50), polled via `alerts.poll`; `AlertRelay` launches UI in the active session (`WTSQueryUserToken` + `CreateProcessAsUser`, `SAMP.exe --tray --alert <base64url>`); stealth-mode setting suppresses it.

---

## 9. UI setup (WPF, MVVM)

* `SAMP.App` (assembly `SAMP`, `WinExe`, `app.manifest` = `asInvoker`, PerMonitorV2 DPI) - views in `Views/*.xaml(.cs)`; helpers: `BoolToVisibility`, `PasswordBoxHelper` (attached property binding, cleared after use), `UtcToDisplay`, `JsonToText`, `RuleConverters`, `TrayController`, `BlockAlertPresenter`. `ShutdownMode=OnExplicitShutdown`; `--tray` starts hidden in the notification area; single instance. WinForms `System.Windows.Forms`/`System.Drawing` are removed from global usings (`<Using Remove=...>`) to avoid WPF name clashes.
* `SAMP.App.Core` (no WPF): `ViewModelBase` (`ObservableObject`; `ErrorMessage`, `InfoMessage`, `IsBusy`, `LoadAsync`, `LoadCommand`, `RunAsync<T>(...)` standardising busy/error/info), `ShellViewModel` (role-based navigation), `StartupViewModel`, `AuthViewModels`, `AdminViewModels`, `DashboardViewModel`, `PolicyViewModel`, `ServiceUnavailableViewModel`, `AppTime`, `StartupOptions`. Uses `[ObservableProperty]`/`[RelayCommand]` source generators.
* Flow: Startup (animated loader) -> Login (or Setup if no users) -> Main (sidebar nav). Views: Dashboard, Policy, Users, Rules, DeviceLog, Audit, Settings, ChangePassword, Recovery, ServiceUnavailable, BlockAlertWindow. `MustChangePassword` forces a change-password page.
* Navigation by role: everyone Dashboard + My Account; Admin/Operator also Policy; Admin also Users, Rules, Device Log, Audit Log, Settings.
* Styling: all tokens in `App.xaml` - Accent `#4F46E5`, Danger `#DC2626`, Ok `#059669`, Muted `#64748B`, Surface `#FFFFFF`, Border `#C7D2FE`; gradients `AppBackground` (#EEF2FF -> #F5F3FF -> #ECFEFF), `SidebarBackground` (#312E81 -> #4C1D95 -> #6D28D9), `HeaderBackground` (#4F46E5 -> #7C3AED); custom templates for TextBox/PasswordBox/ComboBox/ComboBoxItem/DataGrid/DatePicker/GroupBox. Dashboard: four equal status cards + activity table.
* Logo: `Assets/samp.ico` + `samp.png` as `Resource`; icon made by `tools/make_icon.py`.

---

## 10. Build, publish, installer

* **Build/test:** `dotnet build SAMP.slnx`, `dotnet test`. Windows targeting enabled on non-Windows via `EnableWindowsTargeting`.
* **Publish** (`build/publish.sh` or inside `installer/build.ps1`): for `SAMP.Service SAMP.Monitor SAMP.App SAMP.UninstallGuard`: `dotnet publish -c Release -r win-x64 --self-contained true -p:DebugType=none -p:DebugSymbols=false -o artifacts/publish` (all into ONE folder, shared runtime). `SAMP.Repair` and `SAMP.Cleanup` published separately as **single-file** (`PublishSingleFile`, `IncludeNativeLibrariesForSelfExtract`, `EnableCompressionInSingleFile`).
* **`installer/build.ps1 [-Version 1.0.0] [-Iscc path] [-TotpSecretFile path]`:** locate `ISCC.exe` -> publish -> build the **repair package** (zip of publish + `payload.sha256` + Repair scripts/exe -> installed to hidden `ProgramData\SAMP.Repair`) -> publish Cleanup (kept by IT, NOT in installer) -> read `TOTP_QR\totp-secret.txt` (Base32, validated) and `default-credentials.json` (validated: no `CHANGE-ME`, admin != uninstall password) -> pass as `/D` defines (`Version`, `PublishDir`, `RepairDir`, `TotpSecret`, `TotpPeriod`, `AdminProvision` = base64 JSON) -> `artifacts\SAMP-Setup-<Version>.exe`.
* **`SAMP.iss`:** fixed `AppId` GUID (never change), `PrivilegesRequired=admin`, x64, MinVersion 10.0, `lzma2/max`, `WizardStyle=modern`, custom wizard bitmaps, `CloseApplications=no` (we stop services ourselves). `[Files]` publish dir + repair dir; `[Icons]` start menu + common startup shortcut (`--tray`); `[Registry]` HKLM Run value `--tray`; `[Run]` start now. `[Code]` (Pascal): helpers `RunHidden/Sc/ServiceInstalled`, `InitializeSetup` (existing protected install needs uninstall password page or silent params + opens maintenance window via the guard; guard exit codes 0 ok / 1 wrong / 2 locked / 3 unreachable), `PrepareToInstall` (stop/remove services, kill strays; handles services pending removal via `DeleteFlag`), `ssPostInstall` (fresh install only: delete orphaned data; write provisioning files into locked folder; `sc create` both services with failure actions; start; Run key + shortcut), uninstall: password check -> stop/delete services -> `--restore-policy` -> remove files -> `usPostUninstall` takes ownership and deletes ProgramData folders. Upgrades never touch ProgramData.
* **UNVERIFIED:** the installer script has never been compiled/run in the dev environment; end-to-end install, SYSTEM-session app launch, firewall rule on a clean machine, real-stick scenarios and the WMI watcher were not verified on real hardware.

---

## 11. Testing conventions

* Seven xUnit projects mirroring source projects; `tests/Shared/TestSupport.cs` (`FakeClock` with `Advance`, `PassthroughKeyProtector`, `TestEnv` building a real temp SQLCipher DB with real stores/services, `Admin()` helper, fast Argon2 options `MemoryKb:1024, Iterations:1`) and `tests/SharedUsb/Fakes.cs` (`FakeBlocker`, `FakeDevices`, `FakeNetBlocker`) linked in with `<Compile Include="..\Shared\*.cs" Link="Shared\%(Filename)%(Extension)" />`.
* Each test csproj: `net8.0`, `IsPackable=false`, `<Using Include="Xunit" />`, project refs to the code under test.
* Covered: rule evaluation, enforcement with fakes, service API end-to-end (`ApiEnv`), migrations incl. real old-version upgrade, log chain/verify/paging/retention, security primitives, view models via `FakeService`, **static checks of the installer script** (guard options present, protected-folder ordering, data removal only on uninstall/fresh install, credentials never listed as shipped file), `CleanupEngine`/`RepairEngine`. A WPF render harness checks every view loads.
* Known: six tests using real named pipes + the guard process fail in the dev environment (re-check on CI).

---

## 12. Conventions to keep

* Warnings are errors; nullable on; file-scoped namespaces; primary constructors for services; records for DTOs; `sealed` by default.
* Dotted lower-case command/event/action names (`users.create`, `service.start`, `logs.exported`).
* Every state-changing action is audited with the acting user; secrets never logged.
* Comments explain *why* (security/ordering reasons), kept short.
* Never hard-code secrets; keys random + DPAPI; real credentials only in git-ignored files.
* Schema changes = append migration + upgrade test. New setting = `SettingKeys` + server validation + audit.
* Docs in `docs/` (ARCHITECTURE for engineers, ADMIN_GUIDE for operators); ARCHITECTURE has a Mermaid runtime diagram, threat-model table and extension guidelines.

---

## 13. File map: where each pattern lives (copy sources)

| Pattern | File(s) |
|---|---|
| Build-wide props | `Directory.Build.props` |
| Encrypted DB + key store + migrator | `src/SAMP.Data/SqlCipherDatabase.cs`, `KeyProtection.cs`, `Migrator.cs`, `SqliteStores.cs`, `SqliteOpsStores.cs` |
| Pipe server/client + envelope | `src/SAMP.Ipc/Ipc.cs` |
| Typed client + Result<T> | `src/SAMP.Client/ISampService.cs`, `PipeSampService.cs`, `Models.cs` |
| API dispatch, workers, hardening, provisioning | `src/SAMP.Service/ServiceApi.cs`, `Workers.cs`, `Hardening.cs`, `AdminProvisioning.cs`, `TotpProvisioning.cs`, `DataPaths.cs`, `Program.cs` |
| Users/passwords/sessions/TOTP | `src/SAMP.Security/*` |
| Hash-chained logs | `src/SAMP.Logging/DeviceLog.cs`, `EventLogAnchorSink.cs`; `src/SAMP.Service/MirroringAuditLog.cs`, `LogMaintenance.cs`, `LogExport.cs` |
| Launch UI from SYSTEM | `src/SAMP.Service/WindowsSessionLauncher.cs`, `src/SAMP.Usb/AlertRelay.cs` |
| WPF shell, tray, styles | `src/SAMP.App/App.xaml`, `MainWindow.xaml`, `TrayController.cs`, `Views/*` |
| View models | `src/SAMP.App.Core/*` |
| Installer / repair / cleanup | `installer/SAMP.iss`, `installer/build.ps1`, `src/SAMP.UninstallGuard`, `src/SAMP.Repair`, `src/SAMP.Cleanup` |
| Test scaffolding | `tests/Shared/TestSupport.cs`, `tests/SharedUsb/Fakes.cs` |

---

## 14. How to reuse this for "AutoIT" (instructions for the future task)

`D:\PlayArea\AutoIT` currently exists and is **empty**. The product purpose of AutoIT is not defined in this file; **ask the user for it (and which modules to keep) before generating code.** Then:

1. **Rename** every `SAMP` token to `AutoIT` (namespaces `AutoIT.Core`, ..., assembly names, service names `AutoITService`/`AutoITMonitor`, pipe names `autoit-ui`/`autoit-monitor`, ProgramData folders `AutoIT`, `AutoIT.Anchor`, `AutoIT.Provision`, `AutoIT.Repair`, env var `AUTOIT_DATA_DIR`, DPAPI entropy string `"AutoIT.DbKey.v1"`, firewall/rule names, event log source, installer name/`OutputBaseFilename`). **Generate a NEW `AppId` GUID** for the installer; never reuse SAMP's. Use a new icon/logo and wizard bitmaps.
2. **Keep (platform):** Directory.Build.props, `.slnx` layout, Core/Data/Security/Logging/Ipc/Client/Service/App.Core/App, UninstallGuard, Repair, Cleanup, installer + build scripts, test scaffolding, docs structure, provisioning of first Admin, audit chain, device log chain, roles, sessions, IPC tiers.
3. **Replace (domain):** `SAMP.Usb` and `SAMP.Monitor` -> AutoIT's own domain library (and sensor service only if AutoIT needs a second process). Replace USB-specific settings keys, migrations v2-v4, rules, alerts, and the Dashboard/Policy/Rules views with AutoIT's. Keep migration v1 (Users, PasswordHistory, Settings, AuditLog + triggers).
4. **Drop if not needed:** TOTP/IT-unlock, internet firewall block, block alerts/toast/`AlertRelay`, stealth mode, device rules. Dropping TOTP means also removing `TotpQr` tool, `TOTP_QR/` handling in `build.ps1`, and `TotpSecret` defines in the `.iss`.
5. **Build order:** (a) Core+Data+Security with tests -> (b) Logging -> (c) Ipc+Client -> (d) Service (API tiers, workers, provisioning, hardening) with `ApiEnv` end-to-end tests -> (e) App.Core view models with `FakeService` -> (f) WPF App -> (g) UninstallGuard/Repair/Cleanup -> (h) installer + `build.ps1` + installer static tests -> (i) docs. Run `dotnet build` and `dotnet test` after each stage; warnings are errors.
6. **Ship docs:** `docs/ARCHITECTURE.md`, `docs/ADMIN_GUIDE.md`, `IMPLEMENTATION_PLAN.md`, `default-credentials.example.json`, `.gitignore` as in SAMP.
7. Do **not** copy SAMP's real `default-credentials.json`, `TOTP_QR/*`, `artifacts/`, `.vs/`, `bin/`, `obj/`, or any secrets/keys.

### Open questions to ask the user before generating AutoIT
* What does AutoIT do (domain behaviour, what it enforces/automates)? Is it also a stand-alone local Windows agent, or a different shape?
* Which platform pieces to keep/drop (roles, TOTP, internet block, alerts, encrypted logs, installer protection)?
* Same tech (.NET 8 WPF + SYSTEM service + SQLCipher + Inno Setup) or any deviation?
* Product/publisher name, version start, branding assets.
