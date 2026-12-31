# Changelog

Newest first. HackintoshFPGUI has its own changelog.

## 0.14.17
- No more fingerprint panel for App Store installs in the background, which macOS never asks about.

## 0.14.16
- Autofill shows the panel (with HackintoshFPGUI 0.1.14) and no longer gives up a second after it starts.
- Lighter at idle: the lock-screen message is checked every 15 seconds and right after hfpd's own changes instead of
  every second, and checking whether there are any fingers no longer reads the fingerprint files.

## 0.14.15
- Says "sensor", like Apple, in sudo and in the lock-screen message.
- No false lock-screen-message errors in the log at shutdown.

## 0.14.14
- The saved calibration can no longer drift a little after every touch.
- One stale zone of the sensor is noticed and measured again at once.
- `hfpctl doctor` only counts the real last hour for USB suspend.
- If the sensor stops suspending, the log says what keeps it awake.

## 0.14.13
- Installs into `/usr/local/hackintoshfp` instead of `/usr/local/hack-touchid`. Nothing is moved: uninstall an older
  version first and set up again.
- `hfp-admin` keeps the backup of an administrator rule if putting the original back ever fails.
- Credits completed.

## 0.14.12
- 0.14.10 without its change to removing panes in System Settings. (0.14.11 was withdrawn.)

## 0.14.10
- Quick taps count right after a wake by touch.
- The pane can show which finger is on the sensor.

## 0.14.9
- Wake by touch no longer resets the sensor (`hfpctl set wake-keep-sensor off` undoes it).

## 0.14.8
- The Accessibility status is kept up to date.
- Lightly resting fingers are found sooner after a wake by touch.

## 0.14.6 and 0.14.7
- The sensor's identity is remembered and read reliably, so the saved calibration is always used.
- Recalibrate keeps the old calibration until the new one is confirmed.

## 0.14.5
- Writes a fresh pairing key once per start, as Windows does. This fixes the sensor sending no pictures after a
  shutdown or restart.

## 0.14.4
- A calibration taken with a finger on the sensor is refused or done again.
- Pairs again when the sensor stops sending pictures.

## 0.14.3
- Uses macOS's own USB idle suspend.
- A detailed sensor log with `hfpctl debug on`.

## 0.14.1 and 0.14.2
- USB suspend, wake by touch, `hfpctl pause` and `resume`, and an uninstaller that removes everything.

## 0.13
- Switches for the pane, the lock-screen message, waking a dark display, macOS password prompts, the panel for
  administrator requests and sudo, and `hfpctl doctor`, `calibrate` and `debug`.

## 0.11
- The background service (`hfpd`), `hfpctl` and fingerprint for sudo. Matching limits adjusted.

## Before that
- Read-only probe, macOS's own pairing key, encrypted connection, picture capture, finger detection, enrolling and
  matching. Reusing Windows's pairing key was tried and given up: its driver seals the key with a secret that can't be
  reproduced.
