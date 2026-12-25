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
| 6. USB suspend while unused (default on), wake by touch that unlocks with the waking finger, `hfpctl pause` / `resume`, an uninstaller that removes everything (0.14.1-0.14.17; 0.14.17: no more fingerprint panel for App Store installs in the background, which macOS never asks about; 0.14.16: autofill shows the panel (with HackintoshFPGUI 0.1.14) and no longer gives up a second after it starts; lighter at idle - the lock-screen message is checked every 15 s and right after hfpd's own changes instead of every second, and "any fingers?" no longer reads the fingerprint files; 0.14.15: says "sensor" like Apple in sudo and the lock-screen message, and no false lock-screen-message errors at shutdown; 0.14.14: the saved calibration can no longer creep after finger lifts, one stale zone is noticed and re-measured at once, doctor's suspend minutes are only the real last hour, and a watchdog logs what keeps the reader awake if it stops suspending; 0.14.13: installs into `/usr/local/hackintoshfp` instead of `/usr/local/hack-touchid` (nothing is moved: uninstall the old version first and set up again), credits completed, hfp-admin keeps an admin rule's backup if putting the original back ever fails (and `disable` restores it); 0.14.12: 0.14.10 without the pane-removal change (admin dialogs exactly as in 0.14.9); 0.14.10: quick taps count right after a touch-wake, the pane can show which finger is on the reader; 0.14.9: touch-wake without a sensor reset, as an experiment (`hfpctl set wake-keep-sensor off` undoes it); 0.14.8: Accessibility status kept up to date, lightly resting fingers found sooner after a touch-wake; 0.14.6-0.14.7: the reader's identity remembered and read reliably, so the saved calibration is always used, and Recalibrate keeps the old one until confirmed; 0.14.5: a fresh pairing key once per boot, as Windows does; 0.14.3: macOS's own idle suspend, a detailed reader log with `hfpctl debug on`; 0.14.4: calibration taken with a finger on is refused or redone, re-pairing when the reader stops sending pictures) | **this build** |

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

HackintoshFP stands on other people's work. Here is what came from where, including
projects that were only read or looked at and from which nothing was taken.

**Code taken or ported**

- **[Rockytkg/goodix-linux-27c6-5125](https://github.com/Rockytkg/goodix-linux-27c6-5125)**
  (GPL-2.0-or-later), the Linux driver for this exact reader. Everything that talks to the
  reader is ported from it or follows it:
  - USB setup and the message format (`src/fp_usb.c`, `src/fp_proto.c/.h`, from its
    `docs/protocol.md`);
  - writing the pairing key and the white-box key layout and constants (`src/fp_pair.h`,
    `src/fp_wb.c/.h`, from `goodix_psk.c`);
  - finger detection, picture capture and the factory-data (OTP) sensor settings
    (`src/fp_capture.c/.h`, from `goodix_capture.c` and `goodix_otp.c`);
  - picture decoding and the image clean-up pipeline in front of the matcher
    (`src/fp_img.c/.h`, `src/fpmatch.c`, from `goodix_imgproc.c`);
  - the starting match threshold (`src/fp_enroll.h`).

  Because of this, HackintoshFP as a whole is GPL-2.0-or-later (see `LICENSE`).
- **SIGFM**, the fingerprint matcher, by Matthieu Charette, Natasha England-Elbro and Timur
  Mangliev, from the [goodix-fp-linux-dev](https://github.com/goodix-fp-linux-dev) libfprint
  fork (LGPL-2.1-or-later). Vendored in `src/sigfm/` with one marked bug fix; see
  `src/sigfm/README.md`.
- **[RidgeKey](https://github.com/labrouss/ridgeKey)** by Konstantinos (labrouss) (MIT, see
  `docs/LICENSE-RidgeKey.txt`), a macOS fingerprint project. The whole macOS side is ported
  from it, with the reader and matching swapped for this project's own:
  - the background service's request handling, permission model and XPC use (`hfpd.c`),
    its peer checks, password storage and prompt (`hfpd_peer`, `hfpd_secret`,
    `hfpd_prompt`), and its console state and password check (`hfpd_sys`);
  - the message protocol (`hfp-protocol.h`) and the command-line tool (`hfpctl`);
  - the sudo module (`pam_hfp`: XPC session, Ctrl-C handling, module pinning);
  - the lock-screen agent (`hfp-agent`: the typing code, lock tracking and safety checks);
  - the admin-dialog plugin (`hfp-authplugin`) and the test tools `hfp-authcheck` and
    `hfp-pamcheck`;
  - the scripts `hfp-sudo`, `hfp-admin` and `hfp-sign`.

  Each of these files names RidgeKey at the top.

**Read for background, nothing taken**

- [sorguido/goodix-27c6-5125](https://github.com/sorguido/goodix-27c6-5125), another
  driver for this reader: read alongside Rockytkg's to understand the protocol, and its
  firmware version is listed by the probe tool for comparison.
- [goodix-fp-linux-dev/goodix-fp-dump issue #80](https://github.com/goodix-fp-linux-dev/goodix-fp-dump/issues/80):
  background on this reader.

**Inspiration, nothing taken**

- **[hack-touchid](https://github.com/hackintosh-user/hack-touchid)** by hackintosh-user,
  Touch ID-style fingerprint login for Hackintoshes with other readers. It showed this was
  doable and was looked at as a similar project. No code, design or files come from it.
  Versions up to 0.14.12 installed into `/usr/local/hack-touchid`, a name borrowed from it;
  since 0.14.13 the folder is `/usr/local/hackintoshfp`.

**Libraries used** (built and linked, not changed)

- [libusb](https://libusb.info) 1.0 (LGPL-2.1-or-later): USB access.
- [OpenSSL](https://www.openssl.org) 3 (Apache-2.0): the reader's encrypted connection.
- [OpenCV](https://opencv.org) 4 (Apache-2.0): used by the matcher.

**People**

- **brkbrlz16** (project owner): the laptop, the idea and direction, every test on real
  hardware, the logs that found the bugs.
- **Claude** (AI assistant by Anthropic) wrote most of the code and documentation, and
  **ChatGPT** (OpenAI) helped fix CI build failures. This project was written with the help
  of AI: it's tested on one laptop, so review it and use it at your own risk.

No Goodix firmware or Windows driver files are included.
