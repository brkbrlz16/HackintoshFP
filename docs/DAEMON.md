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

## Admin dialogs

```sh
sudo hfp-admin enable          # System Settings locks, installers, "... wants to make changes"
hfp-admin status
sudo hfp-admin disable         # macOS's original rules back, exactly
```
Approving needs an **administrator** with enrolled fingers **and** a stored
password (`hfpctl password set`). A small notice asks you to touch the reader;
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

## Logs and uninstall

- Service log: `/Library/Logs/HackintoshFP/hfpd.log`
- `sudo /usr/local/hack-touchid/bin/hfp-uninstall` turns sudo and admin
  dialogs off first, removes the stored passwords, and keeps your fingers
  unless you add `--purge`.

The sudo module, the lock-screen agent, the admin-dialog plugin, `hfp-sudo`,
`hfp-admin`, `hfp-sign` and parts of the service are adapted from
[RidgeKey](https://github.com/labrouss/ridgeKey) (MIT, see
`docs/LICENSE-RidgeKey.txt`).
