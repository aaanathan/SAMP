# SAMP – Administrator guide

## Roles
| Role | Can do |
|---|---|
| Admin | Everything: users, device rules, settings (auto-block duration, external log path, uninstall password), device and audit logs |
| Operator | Unblock/block USB storage (re-enters password to unblock, up to the configured duration), change own password |
| Viewer | See status only |

Only Admins can see the device log, audit log, rules and settings; the service enforces this, not just the UI.

## First run
1. Start **SAMP**. Create the administrator account and the **uninstall password** (different from the login password).
2. Write down the **recovery key** shown once. It is the only way to reset a lost Admin password. Store it offline.
3. Sign in. USB storage is blocked until someone unblocks it.

## Everyday use
* **Policy page** (Admins and Operators): everything to block or unblock USB storage and the internet, and how long an unblock lasts, is here. When the IT unlock code is set up, Operators also type the code (see below).
  The Dashboard shows the state (green = blocked, red = allowed) and the device activity; Operators see only the USB unblock panel.
* **Unblock USB**: Policy > *Unblock USB storage*, choose minutes (default 120, configurable by Admins), re-enter your password. The countdown
  runs in the service: it blocks again at the end even if the app is closed, you sign out, or the PC restarts.
  Warnings appear at about 10 minutes and 1 minute.
* **"Device blocked" popup**: whenever SAMP blocks a USB device (a new device plugged in while USB is blocked, a rule that blocks it, or a stick
  that was left plugged in when the unblock window ended) a card appears in the bottom-right corner with the SAMP logo, the title
  "USB device blocked", the device name, its class and why. It closes itself after about 9 seconds (it stays while the mouse is over it; click it or
  the ✕ to dismiss). Several devices at once are shown as one card. It also appears on the sign-in screen, and it does not depend on Windows
  notification settings, so it still shows when Windows notifications or Do Not Disturb are switched on or off. Blocking the internet shows nothing.
  **It does not need the app to be open:** if the SAMP app is not running when a device is blocked, the service starts it, minimised to the tray, in
  the signed-in user's session and shows the card. (Exiting the app from the tray is therefore undone by the next blocked device.) The app also
  starts quietly in the tray at sign-in, from two places (the Run key and the all-users Startup folder), because security software on some PCs removes Run entries.
* **Sign-out**: automatic after 15 minutes without input, when Windows is locked, or when you log off. Closing the window also signs out.
* **Rules** (Device Rules): allow or block by class, vendor, vendor+product or serial. Most specific wins; Block beats Allow on a tie.
  The easiest way to add one is Device Log > select an event > *Create rule from selected*. To add one by hand press *New rule* and
  follow the four steps (what should happen, which devices, when it applies, name). The form checks the value as you type, shows an
  example for the chosen match type, offers shortcuts for common USB classes, and ends with a one-sentence summary of what the rule will do.
  Pick a rule in the list to change it; *Delete rule* asks for a second click. "While USB is blocked" means the rule is ignored during an unblock window.

## IT unlock code (shared TOTP)
Operators cannot unblock on their own once this is set up: they type their **password and a 6-digit code** that an IT Admin reads
from an authenticator app. Admins need only their password.

* **One shared key for every machine.** Create it once on the build PC: `dotnet run --project tools/TotpQr`. It writes `TOTP_QR/`
  in the repository root: `SAMP-IT-Unlock-QR.png` (scan it), `totp-secret.txt` (the key) and a README. The folder is git-ignored; keep it as
  protected as a password. `--force` makes a new key; `--period 30` makes 30-second codes.
* **Code period: 5 minutes by default.** The code changes every 5 minutes and is valid until the next change, plus about 30 seconds of
  clock tolerance. Authenticator apps that support custom periods work (Aegis, Bitwarden, 1Password, 2FAS, Ente Auth, FreeOTP).
  **Google and Microsoft Authenticator always use 30 seconds**; with those, generate with `--period 30` instead.
* **Getting it onto the machines.** `installeruild.ps1` picks up `TOTP_QR	otp-secret.txt` and builds the secret into the installer
  (anyone who can read the installer can extract it, so protect installer files too). The installer leaves the secret in a folder only SYSTEM and
  Administrators can read; the service stores it protected and deletes the file the first time it starts. For a machine that is already
  installed: Policy > *IT unlock code* > your password, the key, the code your app shows now > *Save key*. *Remove* switches it off.
* **What Operators can do with it.** Unblock USB storage or the internet for the configured duration (never "until reboot"). Each code works
  once for USB and once for the internet, so one code can open both but not twice. Blocking again needs no code.
  Operators see the Internet panel only once the code is set up. Until then Operators unblock USB with their password alone and cannot
  unblock the internet.
* **Safeguards.** The service checks the password and the code itself, not just the screen. A wrong password never uses up a code.
  Five wrong codes lock the code for 15 minutes for Operators (Admins are unaffected). Setting the clock back does not make an old code valid again.
  Audit entries: `totp.provisioned`, `totp.failed`, `totp.locked`, `totp.replay`, `totp.cleared`, plus the usual `usb.unblock` / `net.unblock`.
* **Both clocks matter.** The phone and the PC should agree to within about 30 seconds.

## Internet access (optional, Admin only)
SAMP can block the **public internet** while leaving the local network alone. It is **off** until an Admin turns it on
(Policy > *Internet policy* > *Control internet access*); turning it on blocks the internet immediately.

* **How it works**: one outbound Windows Firewall rule, "SAMP - Block internet", covers every public address. Traffic to the
  networks listed under *Networks that stay reachable* is never touched. By default that list is the private ranges
  (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Loopback, link-local, multicast and broadcast are always reachable and not editable.
* **Unblock / block**: Policy > *Unblock internet*. Admins only, with password re-entry, for a number of minutes
  (default 120, maximum 1440, both set under *Internet policy*) or *Until reboot*. It blocks again by itself when the time runs out or the PC restarts.
  The Dashboard tile is green while blocked and red while allowed, and everyone can see it.
* **Internal proxy / security agents (e.g. SentinelOne)**: a proxy on a private address is reachable by default, so agents that
  go through it keep working. If a proxy or gateway has a **public** address, add it under *Networks that stay reachable*
  (an address, a subnet such as 203.0.113.0/24, or a range such as 10.1.0.1-10.1.0.9). The same goes for a public DNS server.
* **What it does not do**: it filters by destination address. Internet traffic that you allow through a proxy on a private
  address is, by design, not blocked by SAMP; limit that at the proxy. Traffic from virtual machines or WSL behind NAT on this PC
  is not covered either.
* **Tampering**: if the rule is deleted or changed, the service restores it within about 30 seconds and logs `tamper.net_drift`.
  Unblocks, blocks and settings changes are in the Audit Log (`net.*`, `settings.net_*`). Uninstalling SAMP removes the rule.
* Remote sessions that travel over the internet (VPN, remote desktop through the internet) drop while it is blocked, so unblock
  first or allow the gateway's address.

## Settings
* *Auto-block duration* / *maximum* are on the **Policy** page (USB auto-block timing and Internet policy): 5-1440 minutes; changes apply to new windows (a running one is never extended).
* *External log location*: folder, drive or UNC path. Closed daily log files are copied there (still encrypted). Local device logs are kept for the number of days set under *Log retention* (default 30); a day is deleted only after its copy exists when a location is set.
* *Uninstall password*: change it with the current password, or with your own login password if forgotten.

## Who did what (audit trail)
Every block and unblock of USB storage and of the internet records **who** did it, in the Audit Log and in the Dashboard's *Recent changes*:
* The **User** column shows the account name (automatic actions show *System*). The entry's details also name the person and their role,
  for example `30 min, expires ... - by oper (Operator)`, so the name is part of the tamper-evident record even if the account is later disabled.
* **Blocking again** says who did it and whose unblock they ended: `manual - by admin (Admin); ended the unblock opened by oper (Operator)`.
* **Automatic blocks** (the timer ran out, or an Until-reboot window ended) say who had opened the window: `... (the unblock was by oper (Operator))`.
* **Operator unlocks with the IT code** add a `totp.accepted` entry for the same person, next to the `usb.unblock` / `net.unblock` entry.
* The same applies to the internet (`net.unblock`, `net.block`, `net.autoblock`, `net.enabled`, `net.disabled`).

## Devices that were blocked and do not come back (error 28)
A stick plugged in **while USB is blocked** is refused its driver by Windows ("drivers not installed", error 28). When USB is then unblocked
SAMP asks Windows to install the driver at once, so the stick works without being unplugged (`device.revived` in the Audit Log; `device.revive_failed`
if Windows would not). While a window is open the watchdog also does this for a stick that gets stuck. A device that cannot be switched off
no longer stops the others being blocked: it is logged once (`enforcement.error`) and retried every 30 seconds.

## Logs and integrity
* Device events and every audit event go to a per-day encrypted file under `%ProgramData%\SAMP\logs`, chained with HMACs and anchored in a second folder and the Windows Application event log.
* The service verifies both logs at start and hourly. A red banner (dashboard) and an alert (Audit Log page) mean something was altered, deleted or truncated. Investigate first, then **Acknowledge**.
* `service.unclean_shutdown` entries mean the service was killed or the machine lost power.

## Lost passwords
* **Admin login**: *Forgot password?* on the sign-in screen with the recovery key (5 wrong tries = 15 min lock). A new key is issued; store it.
* **Uninstall password**: an Admin changes it in Settings using their own login password.
* **Both lost**: there is no back door by design. Remove the old install by hand as an administrator and install fresh (data is lost).
* **Upgrades**: running a newer setup over an existing install asks for the uninstall password, like uninstalling does.

## Backup
The database and log keys are protected by Windows DPAPI for this machine only, so file copies of `%ProgramData%\SAMP` cannot be opened elsewhere. Use the external log location for off-box copies of the logs.

### Log retention and exporting logs (Admin only)

* *Log retention*: how many days of daily device-log files are kept (7 to 3650, default 30). The change is audited and applied at the next hourly clean-up. The audit log itself is never deleted.
* *Export logs to a text file*: saves the audit log and the device log as decrypted, human-readable text. Pick an optional From/To date (whole days, inclusive, in the display time zone), choose whether to include the once-a-minute heartbeat records, choose the file with *Browse…*, enter your own password and click *Export logs*.
  * The file begins with the integrity result of both logs. If a log fails its check, the export is still produced and says so.
  * The file is **not encrypted**. Store it as carefully as a password and delete it when no longer needed.
  * Only Admins can export; the service re-checks the role and your password. Starting and finishing an export are written to the audit log (counts only, never the file path).
  * The file is written by the app with your own Windows permissions, so choose a folder you can write to.

### Default credentials (first install without the setup screen)

Copy `default-credentials.example.json` to `default-credentials.json` in the repository root and set the first Admin's username/password and the uninstall password (they must meet the password policy and differ). `installer\build.ps1` reads it and builds the values into the installer.

* The file is git-ignored and is **not** copied to the end user's PC. At install time the installer writes the values to a folder only SYSTEM and Administrators can read; the service creates the Admin and the uninstall password on its first start and then wipes them. Passwords are never logged or audited.
* The Admin is asked to change the password at first sign-in unless `requireAdminPasswordChange` is `false`.
* The values are inside the installer (not the JSON file), so protect the installer like the file. Without `default-credentials.json`, or if its values are rejected (the reason is in the audit log as `provision.failed`), the normal setup screen is shown.
* No recovery key is issued in this mode (nobody would see it). Use *Change password* from Users to rotate the Admin password.
