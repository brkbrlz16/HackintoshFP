# The fingerprint service (hfpd) and fingerprint for sudo

> "hfpd", "hfpctl" and "hfp-sudo" are working names. Every name lives in
> `src/daemon/hfp-protocol.h`, so renaming later is one edit.

`hfpd` runs in the background as root (a LaunchDaemon) and owns the reader.
Everything else asks it over XPC: `hfpctl` (Terminal), the sudo module, and
later the lock screen, admin dialogs and the settings pane.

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

## When it asks for your password instead (Touch ID's rules)

- **After a restart**, until you've used your password once. Logging in at the
  login window counts (automatic login doesn't).
- **After 48 hours** without using your password.
- **After 5 unrecognised fingers** in a row.

Using your password turns fingerprint back on: logging in, unlocking the
screen with it, sudo (the module asks for it and says why), `hfpctl password`,
or enrolling a finger.

Right after installing, the service hasn't seen you log in, so the first sudo
(or `hfpctl password`) asks for your password once.

## fppair / fpmatch

They still work, but only while the service isn't using the reader (it lets go
20 s after each use). Prefer `hfpctl`; `sudo hfpctl repair` re-checks the
pairing on demand.

## Logs and uninstall

- Log: `/Library/Logs/HackintoshFP/hfpd.log`
- `sudo /usr/local/hack-touchid/bin/hfp-uninstall` (turns sudo off first;
  keeps your fingers unless you add `--purge`)

Parts of the service, the sudo module and `hfp-sudo` are adapted from
[RidgeKey](https://github.com/labrouss/ridgeKey) (MIT, see
`docs/LICENSE-RidgeKey.txt`).
