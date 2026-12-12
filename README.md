# HackintoshFP

macOS support for the **Goodix 27c6:5125** fingerprint reader of the Huawei
MateBook 16 (USB, Windows Hello), on a Hackintosh (OpenCore, macOS Tahoe).

## Status

| Milestone | State |
|---|---|
| 0. Read-only probe (`fpprobe`): firmware, chip ID, OTP, pairing records | done |
| 1. Windows key reuse: blocked - the driver seals its key with a secret we can't reproduce | abandoned |
| 1b. `fppair`: macOS's own pairing key, TLS session, image capture, finger detection | done |
| 2. `fpmatch` enroll + match (SIGFM/OpenCV 4): calibration, two-round enrollment, learning | done (0.11 retunes the cut-offs) |
| 3. `hfpd` background service + `hfpctl` + fingerprint for `sudo` (see `docs/DAEMON.md`) | done |
| 4. Lock screen and admin dialogs | done |
| 4b. Switches for the pane, lock-screen message, wake on a dark display, macOS password prompts, Touch ID-style panel for admin requests and sudo, `hfpctl doctor` / `calibrate` / `debug` (0.13) | done |
| 5. Fingerprint & Password pane + admin panel: the **HackintoshFPGUI** repo, its own installer | done |
| 6. USB suspend while unused (default on), wake by touch that unlocks with the waking finger, `hfpctl pause` / `resume`, an uninstaller that removes everything (0.14.1-0.14.11; 0.14.11: fixes 0.14.10 letting System Settings remove panes without asking - admin rights that also need an entitled app keep that requirement; 0.14.10: quick taps count right after a touch-wake, the pane can show which finger is on the reader, fingerprint for removing a pane in System Settings; 0.14.9: touch-wake without a sensor reset, as an experiment (`hfpctl set wake-keep-sensor off` undoes it); 0.14.8: Accessibility status kept up to date, lightly resting fingers found sooner after a touch-wake; 0.14.6-0.14.7: the reader's identity remembered and read reliably, so the saved calibration is always used, and Recalibrate keeps the old one until confirmed; 0.14.5: a fresh pairing key once per boot, as Windows does; 0.14.3: macOS's own idle suspend, a detailed reader log with `hfpctl debug on`; 0.14.4: calibration taken with a finger on is refused or redone, re-pairing when the reader stops sending pictures) | **this build** |

## The reader

- USB CDC-ACM device. On macOS `AppleUSBCDCCompositeDevice` sits on the device
  but no driver takes the interfaces, so a user-space program can claim them.
  No kext is needed: the service also lets macOS suspend the reader's USB port
  while it's unused (an idle timeout on interface 0), from user space.
- STM32 MCU running Goodix firmware `GF_ST411SEC_APP_12508` (the Windows driver
  1.1.125.12 carries this exact image), SPI sensor "ChicagoHS" 80x64.
- Commands in plain A0 frames; images over TLS 1.2 PSK
  (`TLS-PSK-WITH-AES-128-GCM-SHA256`), with the host as the TLS server.
- The PSK is stored on the reader inside a "white-box" AES-256-GCM envelope,
  which the reader does not hand back. The Windows driver also stores a
  DPAPI-sealed copy on the reader (record 0xBB010002) and unseals it at start.
  The reader reports SHA-256 of the envelope (0xBB020003), so a recovered key
  can be checked without TLS or any write.
- Fingerprints are not stored on the reader: it only sends images. Each OS
  keeps its own enrolled fingers.

## Building

GitHub Actions builds on `macos-26-intel` (see `.github/workflows/build.yml`)
and uploads the tools (`hackintoshfp-macos-x86_64`) and the service installer
(`hackintoshfp-daemon-pkg`). libusb, OpenSSL and OpenCV are linked
statically, so the binaries need nothing from Homebrew. All three come from
`scripts/build-deps.sh` (OpenCV: only the four modules the matcher uses - core,
imgproc, features2d, flann), cached between CI runs: Homebrew no longer builds
Intel bottles, so `brew install` compiles from source every time.

Locally on a Mac: `bash scripts/build-deps.sh && make && make test && make pkg`
(the Makefile uses `deps/` when it's there, else Homebrew's libusb, openssl@3
and opencv@4).

`make test` runs the protocol code against a simulated reader: frame
encoding against captured frames, the read-only allowlist, the key envelope
against an independent Python implementation, and every probe outcome
(shaped like the real reader, Windows-paired, never paired, Linux-paired,
damaged key, bootloader mode, silent reader), the DPAPI header parser and
the key check.

Running it: see [docs/RUNNING.md](docs/RUNNING.md).

## Credits and licence

Protocol knowledge comes from
[Rockytkg/goodix-linux-27c6-5125](https://github.com/Rockytkg/goodix-linux-27c6-5125)
(GPL-2.0-or-later), with background from
[sorguido/goodix-27c6-5125](https://github.com/sorguido/goodix-27c6-5125) and
[goodix-fp-linux-dev](https://github.com/goodix-fp-linux-dev). Because the
white-box constants and framing are derived from Rockytkg's code, this project
is GPL-2.0-or-later (see `LICENSE`). The SIGFM matcher in `src/sigfm/` is vendored
from the goodix-fp-linux-dev libfprint fork (LGPL-2.1-or-later; see
`src/sigfm/README.md`). No Goodix firmware or driver files are included.
