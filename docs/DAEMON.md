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
  (`/usr/local/hack-touchid/users/<uid>/`, root-only).
- Releases the reader 20 seconds after the last use, and before sleep.
- Learns new parts of your finger from confident matches, like fpmatch 0.10.

## Install

From the CI run, download **hackintoshfp-daemon-pkg** and open the `.pkg`
(it's unsigned: right-click > Open, or `sudo installer -pkg <file> -target /`).
Upgrading = install the new one; your fingers, key and calibration are kept.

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
`/usr/local/hack-touchid/HFPAgent.app`, click Open, switch it on.
Lock the screen (**Ctrl-Cmd-Q**) and touch the reader.

How it works: when the screen locks, the agent (running in your session) asks
the service to wait for your finger. After a match the service hands your
stored password to the agent - only to the genuine, root-owned agent, only
while your screen is locked - and the agent types it into Apple's own lock
screen. macOS stays in charge, so your keychain unlocks as usual.

- After 5 wrong fingers it waits for your password for that lock.
- Changed your login password? `hfpctl password set` again (`hfpctl password
  check` tells you if the stored one is outdated).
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

- 🫆 Touch the fingerprint reader to unlock
- 🫆 Your password is required to turn on fingerprint unlock (after a restart,
  48 hours or 5 misses, and at the login window)
- 🫆 Not recognised. Try again. (for a few seconds after a miss, with the alert
  sound)

Your own message is kept and comes back when you turn this off (or uninstall).
It's also shown while fingerprint unlock isn't set up for the user at the
screen. Whether the text changes while the lock screen is already showing is up
to macOS; it's always right the next time the lock screen appears.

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
can be added, one per line, to `/usr/local/hack-touchid/autofill-allow`
(root-owned, `sudo` to edit). The admin dialog and the lock screen are never
filled this way; they have their own paths.

## Switches

```sh
hfpctl settings                              # everything at a glance
hfpctl set unlock on|off                     # yours: lock screen
hfpctl set autofill on|off                   # yours: macOS password prompts
hfpctl set lock-message|sudo|admin-dialogs on|off   # whole Mac: asks an administrator's password
```
The Fingerprint & Password pane (HackintoshFPGUI) uses the same switches.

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

## When it asks for your password instead (Touch ID's rules)

- **After a restart**, until you've used your password once. Logging in at the
  login window counts (automatic login doesn't).
- **After 48 hours** without using your password.
- **After 5 unrecognised fingers** in a row.

Using your password turns fingerprint back on: logging in, unlocking the
screen by typing it, sudo (the module asks for it and says why), `hfpctl
password`, `hfpctl password set`, or enrolling a finger. Unlocking the screen
with your finger doesn't count, like on a real Mac.

Right after installing, the service hasn't seen you log in, so the first sudo
(or `hfpctl password`) asks for your password once.

## fppair / fpmatch

They still work, but only while the service isn't using the reader (it lets go
20 s after each use). Prefer `hfpctl`; `sudo hfpctl repair` re-checks the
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
such as wakeupscr, turns into a full wake). The touch that wakes it is lost while
the reader restarts; the next one unlocks. Off (the default), the reader is put
to idle before sleep and can't wake the Mac.

While the display is dark but the Mac is awake and unlocked, a touch wakes the
display, for the first 10 minutes of darkness.

`sudo hfpctl set usb-suspend on` is an experiment: the reader's USB device is
suspended when unused (as Windows does) and resumed when needed. `hfpctl doctor`
shows the USB power state and how long the reader was in use in the last hour.

## When something's off

```sh
hfpctl doctor            # checks everything and says what to fix
hfpctl calibrate         # measure the empty reader again (finger OFF, then one touch)
sudo hfpctl debug on     # keep every captured image in /Library/Logs/HackintoshFP/images
sudo hfpctl debug off
```
A bad calibration (taken while a finger was on the reader) makes every finger
match poorly: recalibrate, and if that alone doesn't help, enroll the finger
again. Debug images are your fingerprints: they're readable by root only, and
each is deleted after 24 hours (the switch turns itself off after 24 hours too).

## Logs and uninstall

- Service log: `/Library/Logs/HackintoshFP/hfpd.log`
- Agent log: `~/Library/Logs/HackintoshFP-agent.log`

```sh
sudo hfp-uninstall           # remove the service; keep fingers, settings, pairing key, calibration
sudo hfp-uninstall --purge   # remove everything (a new install pairs and calibrates again by itself)
```
Both put sudo, admin dialogs and your lock-screen message back first, and remove
the stored passwords. Don't delete `/usr/local/hack-touchid` by hand: the
uninstaller is what restores macOS's admin rules from the copies kept there.
(Since 0.13.1 the sudo module lives in `/Library/Security/HackintoshFP`, so even
deleting that folder by hand no longer breaks sudo.)

If sudo ever says "unable to initialize PAM", fix it with macOS's own password
dialog (it doesn't use sudo):
```sh
osascript -e 'do shell script "sed -i \"\" \"/pam_hfp/d\" /etc/pam.d/sudo_local" with administrator privileges'
```

The sudo module, the lock-screen agent, the admin-dialog plugin, `hfp-sudo`,
`hfp-admin`, `hfp-sign` and parts of the service are adapted from
[RidgeKey](https://github.com/labrouss/ridgeKey) (MIT, see
`docs/LICENSE-RidgeKey.txt`).
