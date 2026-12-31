# The fingerprint service (hfpd) and fingerprint for sudo

> "hfpd", "hfpctl" and "hfp-sudo" are working names. Every name lives in
> `src/daemon/hfp-protocol.h`, so renaming later is one edit.

`hfpd` runs in the background as root (a LaunchDaemon) and owns the reader.
Everything else asks it over XPC: `hfpctl` (Terminal), the sudo module, the
lock-screen agent, the admin-dialog plugin, and later the settings pane.

What it does on its own:
- **At startup and after every wake** it checks the reader's pairing and
  re-pairs it to macOS if Windows took it back. No more `fppair --ensure`.
- Keeps the calibration (`baseline.bin`) and each user's fingers
  (`/usr/local/hackintoshfp/users/<uid>/`, root-only).
- Releases the reader 5 seconds after the last use (and before sleep); macOS
  then suspends its USB port - see "USB power" below.
- Learns new parts of your finger from confident matches, like fpmatch 0.10.

## Install

From the CI run, download **hackintoshfp-daemon-pkg** and open the `.pkg`
(it's unsigned: allow it in System Settings > Privacy & Security > Open Anyway,
or use `sudo installer -pkg <file> -target /`).
Upgrading = install the new one; your fingers, key, calibration and switches are
kept. A fresh install starts with **every switch off**: turn on what you want in
the Fingerprint & Password pane (it offers them after your first finger) or with
`hfpctl set` (below).

```sh
hfpctl status                  # is it running, is the reader there and paired
```

## Enroll and test (no sudo needed)

```sh
hfpctl enroll "Right index"    # asks for your login password, then 20 presses
hfpctl list
hfpctl verify
hfpctl rename 1 "Index"
hfpctl delete 1                # asks for your password
```

Fingers enrolled with `fpmatch` aren't used by the service: enroll again with
`hfpctl`. There is no limit on the number of fingers.

## Fingerprint for sudo

```sh
sudo hfp-sudo enable           # checks OpenPAM can load the module first
# then, in a NEW Terminal window:
sudo -k; sudo -v               # touch the reader
```

It adds one line to `/etc/pam.d/sudo_local` (the file macOS keeps across
updates; `/etc/pam.d/sudo` itself is never touched). The line is
"sufficient": no match, Ctrl-C, a timeout or the service being down all fall
back to your password. `sudo hfp-sudo disable` removes it.

If sudo ever stops working, remove the line with a password dialog that
doesn't use sudo:

```sh
osascript -e 'do shell script "sed -i \"\" /pam_hfp/d /etc/pam.d/sudo_local" with administrator privileges'
```

## Lock screen

```sh
hfpctl password set            # store your login password (checked first)
```
Then **System Settings > Privacy & Security > Accessibility**: switch on
**HFP Agent**. If it isn't listed: click **+**, press **Cmd-Shift-G**, paste
`/usr/local/hackintoshfp/HFPAgent.app`, click Open, switch it on.
Lock the screen (**Ctrl-Cmd-Q**) and touch the reader.

How it works: when the screen locks, the agent (running in your session) asks
the service to wait for your finger. After a match the service hands your
stored password to the agent - only to the genuine, root-owned agent, only
while your screen is locked - and the agent types it into Apple's own lock
screen. macOS stays in charge, so your keychain unlocks as usual.

- After 5 wrong fingers it waits for your password for that lock.
- Changed your login password? The service notices the next time you type your
  password (and `hfpctl doctor` / `hfpctl password check` tell you too). Until you
  update the stored copy - **Update…** in the pane, or `hfpctl password set` -
  the lock screen doesn't ask for a finger (typing the old password would only
  fail), and a notice tells you once in a while.
- `hfpctl password clear` removes it; the lock screen then needs your password.
- Agent log: `~/Library/Logs/HackintoshFP-agent.log` (never contains the password).

**About the stored password:** there's no Secure Enclave here, so this is how
the lock screen can work at all (the same approach as RidgeKey). It lives in
the System keychain - encrypted on disk, readable only by root - and is
checked against your account before it's stored and before every use. With
SIP disabled (common on Hackintoshes), anything running as root could read
it; but root can already do anything on the Mac.

### Dark display

A touch also wakes a display that has gone fully dark. If the screen locked
when the display slept, the same touch wakes it and unlocks (the password goes
in as above). If it isn't locked yet, the touch just wakes the display, as a
key press would.

### Lock-screen message (optional)

```sh
sudo hfpctl set lock-message on     # or the switch in the Fingerprint & Password pane
```
Uses macOS's own **Show message when locked** text to say what the reader will
do, following Touch ID's rules:

- 🫆 Touch the fingerprint sensor to unlock (before 0.14.15: "reader")
- 🫆 Your password is required to turn on fingerprint unlock (when the screen
  locks after 48 hours without the password, or after logging out)

macOS reads the message once, as the screen locks, and never redraws it while
it's locked - so it's set while you're working, to what will be true at the
next lock. (That's why nothing changes after wrong fingers: the alert sound
says so.) Your own message - or none - shows at the login window (macOS says
there itself that the password is needed), whenever fingerprint unlock can't be
used (switched off, no fingers, no stored password, the reader missing), and
comes back when you turn this off or uninstall.

## Filling macOS password prompts (optional, "autofill")

```sh
hfpctl set autofill on              # needs a stored password (hfpctl password set)
```
On a Mac without Touch ID, Safari fills saved passwords without asking, so
there's nothing to replace there. Where macOS does ask for your login
password, a matching finger types it in and presses Return (3 tries, then type
it):

- Safari's autofill menu → **Other Passwords…**
- opening the **Passwords** app (and Safari → Settings → Passwords)

Only macOS's own prompts are filled: a password field in a process under
`/System` on the allow list (`coreautha` and `Passwords` built in), never a
web page. Every keystroke first checks the same field still has focus. If a
macOS prompt isn't filled, the agent log shows
`autofill: password field of /System/... (not on the allow list)`; that name
can be added, one per line, to `/usr/local/hackintoshfp/autofill-allow`
(root-owned, `sudo` to edit). The admin dialog and the lock screen are never
filled this way; they have their own paths.

## Switches

```sh
hfpctl settings                              # everything at a glance
hfpctl set unlock on|off                     # yours: lock screen
hfpctl set autofill on|off                   # yours: macOS password prompts
hfpctl set lock-message|sudo|admin-dialogs|wake-touch on|off   # whole Mac: an administrator's password
sudo hfpctl set usb-suspend on|off           # whole Mac: on by default (see "USB power")
```
Every switch starts **off** on a new install (USB suspend aside). The
Fingerprint & Password pane (HackintoshFPGUI) uses the same switches.

### Switching everything off for a while

```sh
sudo hfpctl pause     # sudo, admin dialogs and the lock screen back to the password only;
                      # the service and helpers stopped and kept stopped (even across restarts)
sudo hfpctl resume    # everything back on, with the switches that were on before
```
`resume` is also the one-line repair when the service or a helper was left
switched off in launchd some other way (`hfpctl` and `hfpctl doctor` say so, and
installing the package clears it too).

## Admin dialogs

```sh
sudo hfp-admin enable          # System Settings locks, installers, "... wants to make changes"
hfp-admin status
sudo hfp-admin disable         # macOS's original rules back, exactly
```
Approving needs an **administrator** with enrolled fingers **and** a stored
password (`hfpctl password set`). A small notice asks you to touch the reader
(with HackintoshFPGUI installed, a proper Touch ID-style panel instead);
**Use Password**, 3 wrong fingers or 20 seconds without a touch bring up the
normal password dialog. Your password always works: the plugin can only
approve or step aside, never block.

`enable` first proves macOS can load the plugin, and keeps a copy of every rule
it changes; `disable` (and uninstalling) put them back. If admin dialogs ever
misbehave: `sudo hfp-admin disable` (sudo itself isn't affected).
`hfp-admin watch` shows which rule a dialog uses; `sudo hfp-admin enable RIGHT`
adds one that isn't covered.

App Store installs in the background are left to macOS (since 0.14.17): Apple's
installer asks for `system.install.software` without allowing a dialog, and macOS
turns that down silently. The fingerprint rule can't see that no dialog was
allowed, so it used to show the panel out of nowhere. The log says
"background App Store install - left to macOS" when it happens.

## When it asks for your password instead (Touch ID's rules)

- **After a restart**, until you've used your password once. Logging in at the
  login window counts (automatic login doesn't).
- **After 48 hours** without using your password.
- **After 5 unrecognised fingers** in a row.
- **After logging out** (switching users with fast user switching doesn't count).

Using your password turns fingerprint back on: logging in, unlocking the
screen by typing it, sudo (the module asks for it and says why), `hfpctl
password`, `hfpctl password set`, or enrolling a finger. Unlocking the screen
with your finger doesn't count, like on a real Mac.

Right after installing, the service hasn't seen you log in, so the first sudo
(or `hfpctl password`) asks for your password once.

## fppair / fpmatch

They still work, but only while the service isn't using the reader (it lets go
5 s after each use). Prefer `hfpctl`; `sudo hfpctl repair` re-checks the
pairing on demand.

## Sleep and wake

On wake, macOS power-cycles the reader's USB port, so the reader comes back as a
new device about a second later. The service waits for it, reconnects, and
tells the lock-screen helper, so the next touch unlocks.

```sh
sudo hfpctl set wake-touch on    # a touch wakes the Mac from sleep (or the pane's switch)
```
With **wake by touch** on, the reader is left watching for a finger when the Mac
sleeps, so a touch wakes it (a background "DarkWake" that macOS, or a helper
such as wakeupscr, turns into a full wake). For the first 15 seconds after such
a wake, the service looks for a finger by taking pictures rather than relying on
the reader's finger detection: keep your finger on the reader and it unlocks,
like Touch ID - pictures taken while the finger settles are tried quietly (no
miss counted, no alert sound) until one matches. As soon as the reader is empty,
or after the 15 seconds, the empty reader is measured again, so its own finger
detection works for the next touch. Off (the default), the reader is put to idle
before sleep and can't wake the Mac.

If the reader feels nothing for a while, the service measures the empty reader
again. If it then stays silent for another while, it resets the reader
completely - at most once every 10 minutes, since a lock screen nobody touches
is silent too: a new session (sensor reset, set-up, encryption) and the empty
reader measured from scratch, as on the very first run. The saved calibration is
replaced only once a finger proves the new one. If a request still times out,
the service reconnects the reader before the next one.

The empty reader's measurement is checked against the reader's known empty
levels (from the last calibration a finger proved): one taken with a finger on
the reader reads far below them, and is refused - the service waits for the lift
and measures again. If a table taken with a finger on slipped through anyway
(the reader then reads far above it, or touch-wake pictures keep coming back
"brighter than the empty reader"), it's measured again at once - since 0.14.14 also
when just one of the reader's six zones reads far above it (outside the touch-wake
window). The reading taken when a finger lifts still follows small drift during a
session, but since 0.14.14 it is never saved: the saved calibration only changes
when the empty reader is properly measured, so a finger edge still on the reader
at a lift can't creep into it over days. The reader's
chip ID and factory data, which the saved calibration is filed under, are read
with retries and remembered in `reader-id` (next to the pairing key): the chip
ID read fails often - after a restart, in every session - and the remembered
values stand in, across restarts too. The chip ID is read after the sensor
settings are sent: read before them, an idled sensor answers zeros. If the reader's identity can't be known at
all, the saved calibration is used anyway (this laptop has one reader), and
nothing new is saved. If an empty-reader measurement can't be taken because a
finger stays on the reader, the reader's known empty levels are used instead.

After macOS shuts down or restarts, the reader feels touches but sends no
pictures until it gets a fresh pairing key (Windows writes one on every boot).
So once per boot, at startup, the service writes a fresh key as well
("startup: wrote a fresh pairing key for this boot"); restarting the service
alone doesn't repeat it. Fingerprints aren't affected: they're kept on the Mac.

If the reader stops sending pictures anyway - it still feels touches and answers, but
every picture request goes unanswered (seen after a shutdown; booting Windows
cured it, as it re-pairs the reader) - the service asks once more, then writes a
fresh pairing key, as after every Windows boot, and carries on with the same
request. At most once an hour; the log says `reader: ...` when it happens.

A touch-wake picture judged "empty" that still differs clearly from the empty
reader (3% of its pixels or more) is matched anyway: a finger resting lightly
after the wake can read as "empty" for seconds. The debug log gives each
picture's difference.

0.14.9 experiment: the session right after a touch-wake starts without resetting
the sensor or sending it its settings (it keeps those from before the sleep). A
reset with the finger resting on the sensor seems to make that finger invisible
until it moves. If the unreset sensor doesn't answer, the session starts over
the usual way, and once the 15 s are over it's reset as usual too. To go back
to 0.14.8's way: `sudo hfpctl set wake-keep-sensor off`.

Since 0.14.10 the 15 s after a touch-wake start with two pictures (for a finger
still resting from the waking touch); after that the reader's own finger
detection watches, with one picture each second in between. A quick tap could
fall between two pictures; the finger detection catches it at once, as on the
normal lock screen.

While the pane is open it asks, over and over, which of your fingers is on the
reader (`which-finger`), and lights up that finger's tile. Nothing is approved,
counted or logged for it, and any real request takes the reader from it at once.

After a touch woke the Mac, the service looks for the finger by taking pictures
for 15 seconds - the whole time, even while the pictures still show an empty
reader - so the finger that woke the Mac (or one put on a moment later) unlocks
it without lifting.

While the display is dark but the Mac is awake and unlocked, a touch wakes the
display, for the first 10 minutes of darkness.

## USB power

The reader is the only device on its USB controller (XHC1 on the MateBook).
Since 0.14.3 the service uses macOS's own idle suspend, the way IntelBTIdle's
Goodix driver did it, from user space: it keeps interface 0 of the reader open
(IOUSBHost.framework) with a 2-second idle timeout. Interface 0 carries no
fingerprint data; everything else goes over interface 1 (libusb).

- Five seconds after the reader was last used, the service closes its session
  (the sensor set to idle first, so a touch or noise can't wake its USB port).
  Two seconds later macOS suspends the reader, and the controller with it.
- The next request (the lock screen, sudo, an admin dialog) opens a session; the
  idle timeout goes to 0 while it's open, and macOS resumes the reader by
  itself. The service never suspends or resumes it by hand any more.
- After every wake the reader comes back as a new device (new IORegistry ID:
  macOS powers its port off on wake); the service takes the new one when it's
  done with its wake check, or within 30 seconds.

```sh
hfpctl doctor                    # "USB suspend: on: suspended N min (N%) of the last hour - by macOS"
sudo hfpctl set usb-suspend off  # let go of interface 0: the reader stays powered (on is the default)
```
If the reader ever refuses its set-up without interface 0, the service lends
interface 0 to that session and takes it back afterwards (logged once).

0.14.0-0.14.2 suspended the reader by hand (`USBDeviceSuspend`), and with that
the reader's finger detection could stop reporting touches. At startup 0.14.3
wakes a reader an older version left suspended.

## When something's off

```sh
hfpctl doctor            # checks everything and says what to fix
hfpctl calibrate         # measure the empty reader again (finger OFF, then one touch;
                         # without that touch the previous calibration is kept)
sudo hfpctl debug on     # 24 hours: keep every captured image in /Library/Logs/HackintoshFP/images,
                         # and log what the reader reports ("debug:" lines in hfpd.log)
sudo hfpctl debug off
```
A bad calibration (taken while a finger was on the reader) makes every finger
match poorly: recalibrate, and if that alone doesn't help, enroll the finger
again. Debug images are your fingerprints: they're readable by root only, and
each is deleted after 24 hours (the switch turns itself off after 24 hours too).

The lock-screen helper tells the service whenever its Accessibility permission
changes (0.14.8: before, only when it started - switched on later, the pane and
doctor kept saying it was off).

The detailed reader log has, for every request: the reader's IORegistry ID and
power state when it's opened, its chip ID and factory data (read now, or the
values from earlier), the saved calibration in use, every
finger-detection event with its six readings, each picture's verdict, every
measuring of the empty reader, the full reset if one happens, and - when a
picture doesn't come - what the reader sent instead (encrypted frames, how many
decrypted, plain commands).
`grep debug: /Library/Logs/HackintoshFP/hfpd.log` shows it.

## Logs and uninstall

- Service log: `/Library/Logs/HackintoshFP/hfpd.log` (kept under 2 MB: the
  older part moves to `hfpd.log.1` … `.3`)
- Agent log: `~/Library/Logs/HackintoshFP-agent.log` (1 MB, then `.1`, `.2`)

The logs time the unlock: when the finger was read, how long matching took,
how long after a wake, how long getting the field ready and typing took, and
how long after typing the screen unlocked.

```sh
sudo hfp-uninstall           # remove everything, the Fingerprint & Password pane included
```
It puts sudo, admin dialogs and your lock-screen message back first, then
removes every trace: the service, fingers, every setting, the pairing key and
calibration, stored passwords, the helper's certificate and Accessibility
entry, the logs, launchd's "keep stopped" notes, and - if installed - the pane
and its panel (System Settings closes at the end). A new install starts from
nothing: every switch off, the reader paired and calibrated again by itself.
Don't delete `/usr/local/hackintoshfp` by hand: the uninstaller is what restores
macOS's admin rules from the copies kept there.
(Since 0.13.1 the sudo module lives in `/Library/Security/HackintoshFP`, so even
deleting that folder by hand no longer breaks sudo.)

If sudo ever says "unable to initialize PAM", fix it with macOS's own password
dialog (it doesn't use sudo):
```sh
osascript -e 'do shell script "sed -i \"\" \"/pam_hfp/d\" /etc/pam.d/sudo_local" with administrator privileges'
```

The service, `hfpctl`, the sudo module, the lock-screen agent, the admin-dialog plugin,
`hfp-sudo`, `hfp-admin` and `hfp-sign` are ported from
[RidgeKey](https://github.com/labrouss/ridgeKey) by Konstantinos (labrouss) (MIT, see
`docs/LICENSE-RidgeKey.txt`). The full list of what came from where is under "Credits and
licence" in the README.
