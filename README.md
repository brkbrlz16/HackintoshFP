# HackintoshFP

macOS support for the **Goodix 27c6:5125** fingerprint reader of the Huawei
MateBook 16 (USB, Windows Hello), on a Hackintosh (OpenCore, macOS Tahoe).

## Status

| Milestone | State |
|---|---|
| 0. Read-only probe (`fpprobe`): firmware, chip ID, OTP, pairing records | **this build** |
| 1. TLS session with the reader, using the existing pairing if it can be read | next |
| 2. Finger detection and image capture (80x64) | |
| 3. Enrollment and matching | |
| 4. Lock screen, admin dialogs, `sudo`; settings pane | |

## The reader

- USB CDC-ACM device. On macOS `AppleUSBCDCCompositeDevice` sits on the device
  but no driver takes the interfaces, so a user-space program can claim them.
  No kext is needed for now.
- STM32 MCU running Goodix firmware `GF_ST411SEC_APP_12508` (the Windows driver
  1.1.125.12 carries this exact image), SPI sensor "ChicagoHS" 80x64.
- Commands in plain A0 frames; images over TLS 1.2 PSK
  (`TLS-PSK-WITH-AES-128-GCM-SHA256`), with the host as the TLS server.
- The PSK is stored on the reader inside a "white-box" AES-256-GCM envelope.

## Building

GitHub Actions builds on `macos-26-intel` (see `.github/workflows/build.yml`)
and uploads `fpprobe-macos-x86_64`. libusb and libcrypto are linked
statically, so the binary needs nothing from Homebrew.

Locally on a Mac: `brew install libusb openssl@3 && make && make test`.

`make test` runs the protocol code against a simulated reader: frame
encoding against captured frames, the read-only allowlist, the key envelope
against an independent Python implementation, and every probe outcome
(Windows-paired, never paired, Linux-paired, damaged key, bootloader mode,
silent reader).

Running it: see [docs/RUNNING.md](docs/RUNNING.md).

## Credits and licence

Protocol knowledge comes from
[Rockytkg/goodix-linux-27c6-5125](https://github.com/Rockytkg/goodix-linux-27c6-5125)
(GPL-2.0-or-later), with background from
[sorguido/goodix-27c6-5125](https://github.com/sorguido/goodix-27c6-5125) and
[goodix-fp-linux-dev](https://github.com/goodix-fp-linux-dev). Because the
white-box constants and framing are derived from Rockytkg's code, this project
is GPL-2.0-or-later (see `LICENSE`). No Goodix firmware or driver files are
included.
