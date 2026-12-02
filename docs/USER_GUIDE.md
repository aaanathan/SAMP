# SAMP – User guide

SAMP (StandAlone Machine Protector) keeps this PC safe from unwanted USB storage devices and, if your organisation turns it on, from the
public internet. It runs in the background all the time. This guide explains what you will see and what you can do. IT staff should also
read the [Administrator guide](ADMIN_GUIDE.md).

## 1. What SAMP does

* **USB storage is blocked by default.** Plugging in a USB stick or external drive does nothing until someone with permission unblocks it.
  Keyboards, mice and other non-storage devices are not affected unless your Admin has set a rule for them.
* **The internet can be blocked too** (optional, set by an Admin). Your local network keeps working.
* **Everything is recorded.** Device connections, network activity and every block or unblock (who did it, and when) go into a log that
  cannot be changed without being noticed.
* **Unblocking is temporary.** USB or internet access opens for a set number of minutes and then closes by itself, even if the app is closed
  or the PC restarts.

SAMP has two parts: a **background service** that does the enforcing (it keeps running when you close the window) and the **SAMP app** you
sign in to, which also lives in the system tray (bottom-right corner of the screen) from sign-in.

## 2. Roles

What you see depends on your role.

| Role | What you can do |
|---|---|
| **Viewer** | See the status on the Dashboard. |
| **Operator** | Everything a Viewer can, plus unblock and re-block USB storage (and the internet, once IT has set up the unlock code), and change your own password. |
| **Admin** | Everything: users, device rules, settings, internet policy, and the device, network and audit logs. |

The service checks your role itself, so a menu that is hidden for your role cannot be reached another way.

## 3. Signing in and out

1. Open **SAMP** from the Start menu, or double-click its tray icon.
2. Enter your username and password and sign in.
3. The first time you sign in with a password you were given, SAMP asks you to **choose your own password**. Pick one that meets the
   on-screen rules; you will not be let past this screen without one.

You are signed out automatically after **15 minutes without input**, when Windows is locked, and when you log off. Closing the window also
signs you out. Use **Sign out** (left side, bottom) to leave on purpose. SAMP keeps protecting the PC whether you are signed in or not.

**Forgot your password?** Use *Forgot password?* on the sign-in screen with the **recovery key**. It is issued to the Admin who completes the setup screen and
is shown just once, so keep it offline (installs that use default credentials issue none). Operators and Viewers should ask an Admin to reset their password
(Users page); you then choose a new password at your next sign-in. Five wrong recovery tries lock the screen for 15 minutes.

## 4. The pages

The menu on the left lists only the pages your role may use.

| Page | Who | What it is for |
|---|---|---|
| Dashboard | Everyone | Current status and recent activity |
| Policy | Admin, Operator | Unblock or re-block USB storage and the internet |
| Users | Admin | Create and manage accounts |
| Device Rules | Admin | Allow or block particular devices |
| Device Log | Admin | Every device connected or removed |
| Network Log | Admin | Who this PC talked to |
| Audit Log | Admin | Every action in SAMP, with log-integrity checks |
| Settings | Admin | Log location, retention, export, uninstall password |
| My Account | Everyone | Change your own password |

### Dashboard

* **USB ACCESS** tile: **green = blocked**, **red = access is allowed right now**. While allowed, a countdown shows when it closes.
* **INTERNET** tile: shown if your Admin controls internet access. Same colours.
* **SERVICE** status: **CONNECTED** means the app is talking to the background service. **DISCONNECTED** means it is not; see
  [Troubleshooting](#10-troubleshooting).
* **Device activity** lists recent devices, each marked *Allowed* or *Blocked*. Hover a decision to see why.
* **Recent changes** shows the latest 15 block and unblock actions and who made them.
* A red **Log integrity warning** banner means something may have been altered, deleted or cut off in the logs. Tell your Admin; do not
  ignore it.

## 5. Unblocking USB storage (Operators and Admins)

1. Go to **Policy** and find *Unblock USB storage*.
2. Choose how many **minutes** (the default is usually 120; Admins set the limit).
3. Enter your **password**.
4. If your organisation uses the **IT unlock code** (see below), Operators also enter the current **6-digit code**.
5. Press the unblock button. The Dashboard tile turns red and the countdown starts.

Then plug in your device. If the device was already plugged in while USB was blocked, SAMP asks Windows to start it for you, so you should
not need to unplug and re-plug it.

You are warned about **10 minutes** and **1 minute** before access closes. When time is up, SAMP **blocks again by itself**, and any
storage device still plugged in is disabled, so save and safely remove your files before then. You can also block earlier: Policy >
block again (no code needed). Your name is recorded against both the unblock and the block.

### The IT unlock code (Operators)

When your organisation has set it up, Operators cannot unblock with a password alone. IT gives you a **6-digit code** from an
authenticator app. Type it with your password when unblocking.

* A code changes every few minutes (5 by default) and works **once** for USB and once for the internet.
* A **wrong password never uses up a code.** Five wrong codes lock the code for 15 minutes for Operators.
* The clocks of the phone and the PC must agree to within about half a minute, otherwise correct codes are refused.
* Admins only need their password.

## 6. Unblocking the internet (when enabled)

The internet is blocked only if an Admin has switched on internet control. Only the **public internet** is blocked; the local network, the
company intranet and private addresses stay reachable.

1. Policy > *Unblock internet*.
2. Choose the minutes (or *Until reboot* where your Admin allows it), enter your password (and the IT code if you are an Operator).
3. It blocks again on its own when the time ends or the PC restarts.

Remote sessions that travel over the internet (VPN, remote desktop) drop while it is blocked, so unblock first if you need them.

## 7. The "USB device blocked" card

Whenever SAMP blocks a device, a small card appears in the **bottom-right corner**: *USB device blocked*, with the device name, its type
and the reason. It closes itself after about 9 seconds (it stays while the mouse is over it; click it or ✕ to dismiss). Several devices
at once appear as one card. It appears even on the sign-in screen, and even if the app was closed (SAMP starts it in the tray to show the
card). It does not appear when only the internet is blocked.

## 8. Admin tasks

### Users (Admin)

* **New user**: press *＋ New user*, enter a username (and optional display name), choose a role and a **temporary password**, confirm
  it, and press *Create user*. The person must choose their own password at first sign-in.
* **Change a person**: select the account on the left, then *Save role*, disable it, or *Reset password* (issues a new temporary password).
* Passwords must satisfy the password rules shown on screen, and cannot be reused recently.

### Device Rules (Admin)

Rules decide what happens to devices **even when USB is unblocked or blocked in general**: allow or block by **class**, **vendor**,
**vendor and product**, or **serial number**. The most specific rule wins, and *Block* beats *Allow* on a tie.

* Easiest way: **Device Log** > select an event > *Create rule from selected*.
* By hand: *New rule*, then follow the four steps (what should happen, which devices, when it applies, name). The form checks the value as
  you type and ends with a one-line summary of what the rule will do. Pick a rule in the list to change it; *Delete rule* asks for a second click.
* A rule marked *While USB is blocked* is ignored during an unblock window.

### Device Log

The latest 500 device events with *Time*, *Device*, *Class*, *Serial number* and the *Decision* (hover for why). The counters above the list
use the same events. Times use the time zone chosen in Settings.

### Network Log

Shows every conversation between this PC and other computers (*Allowed*) and every connection SAMP stopped while the internet was blocked
(*Blocked*). Only **who talked to whom and how much** is kept, never the content, added up per minute.

* Columns include the program, its path, the address and host name, port, protocol, direction, bytes sent and received, and connection count.
* Use *Filter* to search by program, address or host name, and choose the date range with *From* and *To*.
* A line at the top says whether **packet capture** is running. It needs **Npcap**, which the SAMP installer offers to install. Without
  it only blocked connections are recorded; once Npcap is installed, capture starts by itself within a minute.

### Policy settings (Admin)

* *USB auto-block timing*: default and maximum unblock length (5-1440 minutes). Changes apply to new unblock windows only.
* *Internet policy*: switch internet control on or off, set the default and maximum unblock length, and list **Networks that stay
  reachable** (an address, a subnet such as 203.0.113.0/24, or a range such as 10.1.0.1-10.1.0.9). A proxy or DNS server with a **public**
  address must be added here.
* *IT unlock code*: set up, replace or remove the shared code (see the Administrator guide).

### Audit Log and Settings (Admin)

* **Audit Log**: every action, who did it and when. Events such as `usb.unblock`, `net.unblock`, `device.revived` and `tamper.net_drift` are
  listed here. If the integrity alert appears, investigate first, then press *Acknowledge*.
* **Settings**: the display time zone, an **external log location** (a folder, drive or network share where finished daily logs are copied,
  still encrypted), **log retention** (days kept, default 30), **Export logs** to a readable text file (needs your password; the file is
  **not encrypted**, so protect it), and the **uninstall password**.

## 9. My Account

*My Account* lets you change your password. Enter your current password and the new one twice.

## 10. Troubleshooting

| What you see | What to do |
|---|---|
| **DISCONNECTED** or a "service unavailable" screen | The background service is not reachable. Wait a minute and press *Refresh*. If it stays, ask IT to check that the **SAMP** service is running. |
| A USB stick will not appear after unblocking | Wait a few seconds. If it still does not work, unplug and re-plug it. If that fails, tell IT: the Audit Log shows `device.revive_failed`. |
| The unblock code is refused | Check the PC and phone clocks, and that you are using the newest code. A code works once per USB and once per internet unblock; wait for the next one. |
| *Code locked* | Five wrong codes lock Operators for 15 minutes. An Admin can unblock with their password alone. |
| No internet after unblocking | A VPN or remote session may need to reconnect. If the internet panel is missing for an Operator, the IT code is not set up yet. |
| Network Log says packet capture is **OFF** | Npcap is not installed on this PC. Ask IT to install it (the SAMP installer includes it). |
| Red **Log integrity warning** | Report it to your Admin straight away. Do not delete anything. |
| You were signed out | Normal after 15 minutes without input or when Windows locks. Sign in again. |
| Forgot your password | See [Signing in and out](#3-signing-in-and-out). |

## 11. Installing, upgrading and removing SAMP

* **Install** with the SAMP setup program as an administrator. The setup offers to install Npcap (needed for the Network Log's traffic
  capture) if it is missing. The first Admin and the default accounts are created for you; each must choose a new password at first sign-in.
* **Upgrade** by running a newer setup over the old one. It asks for the **uninstall password**, keeps all your accounts, logs and settings,
  and adds the IT Admin account if it is missing.
* **Uninstall** needs the uninstall password. SAMP is protected on purpose; without the password it cannot be removed quietly. If the
  password is lost, see the Administrator guide.
* If the program folder is damaged, IT can restore it with the **SAMP.Repair** tool.

## 12. Privacy

SAMP records device details (name, class, serial number), which programs on this PC connected to which addresses and how much data moved,
and who used SAMP and when. It does **not** record the content of your files or network traffic.
