# HackintoshFP

Fingerprint support for macOS on the Huawei MateBook 16, using its built-in **Goodix 27c6:5125** sensor.
It works much like Touch ID, runs entirely in user space and needs no kext.

This repository is the background service. The settings pane and the fingerprint panel are in
**[HackintoshFPGUI](https://github.com/brkbrlz16/HackintoshFPGUI)**.

> [!WARNING]
> Tested on one laptop only: a Huawei MateBook 16 (Ryzen 7 5800H) with macOS Tahoe 26.7.1. Other laptops with
> this sensor may behave differently. Use it at your own risk, and keep your password at hand.

## What it does

- Unlocks the lock screen
- Wakes the Mac from sleep and unlocks it with the same touch
- Approves administrator requests, such as installing software
- Approves `sudo` in Terminal
- Fills in your login password when macOS asks for it, for example in the Passwords app
- Lets macOS suspend the sensor's USB port while it isn't used

Your password always keeps working. As with Touch ID, it's required after a restart, after logging out, after
48 hours without using it, and after 5 fingers that aren't recognized.

## What it can't do

There is no Secure Enclave, so this isn't real Touch ID. Apple Pay, Touch ID inside other apps and Safari's Touch ID
prompt for saved passwords can't work.

## Before you install

- **Check your sensor.** Its USB ID must be `27c6:5125`:
  ```sh
  ioreg -rn "Goodix Fingerprint Device" -l -w0 -d1 | grep -E '"idVendor"|"idProduct"'
  ```
  It should show `"idVendor" = 10182` and `"idProduct" = 20773`. If it shows nothing, macOS doesn't see this sensor.
- **It writes a pairing key to the sensor**, once at every start of macOS. Windows writes its own again when it
  boots, so Windows Hello keeps working on the test laptop. Firmware is never touched: the erase and flash commands
  are blocked in the code.
- **Your login password is stored** in the System keychain if you turn on unlocking, autofill or administrator
  requests, because macOS needs it for those. Only root can read it.
  [More about this](docs/DAEMON.md#lock-screen).
- **Fingerprints stay on your Mac.** The sensor only sends images and doesn't store any fingerprints.

## Install

1. Get both packages from the latest successful run under **Actions** in each repository (you need to be signed in
   to GitHub): `hackintoshfp-daemon-pkg` here and `HackintoshFPGUI-pkg` in
   [HackintoshFPGUI](https://github.com/brkbrlz16/HackintoshFPGUI).
2. Open the HackintoshFP package first, then the HackintoshFPGUI one. They aren't signed, so macOS blocks them at
   first: go to **System Settings > Privacy & Security** and click **Open Anyway**.
3. Open **System Settings > Fingerprint & Password**, at the bottom of the sidebar, and add a fingerprint.
4. Choose what to use it for. Every switch is off on a new install.
5. For unlocking and autofill, turn on **HFP Agent** in **Privacy & Security > Accessibility**.

To upgrade, install the new packages over the old ones. Your fingerprints and settings are kept.

## If something doesn't work

```sh
hfpctl doctor          # checks everything and says what to fix
sudo hfpctl pause      # turns fingerprint off everywhere; "resume" turns it back on
```

If your fingerprints stop being recognized, use **Recalibrate...** in the pane. If the sensor is missing completely,
check that macOS still sees it on USB with the command above.

When you open an issue, please include the output of `hfpctl doctor`, your laptop model and your macOS version.

## Uninstall

```sh
sudo hfp-uninstall
```

This removes everything, including the pane, your fingerprints and the stored password, and puts macOS's own rules
back. Please don't delete `/usr/local/hackintoshfp` by hand: the uninstaller needs the backups in it.

## More

| | |
|---|---|
| [docs/DAEMON.md](docs/DAEMON.md) | The service, all `hfpctl` commands, and how each part works |
| [docs/RUNNING.md](docs/RUNNING.md) | The low-level test tools `fpprobe`, `fppair` and `fpmatch` |
| [docs/READER.md](docs/READER.md) | Technical notes about the sensor |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |

## Building

GitHub Actions builds everything on `macos-26-intel`. On an Intel Mac with Xcode's command line tools and CMake:

```sh
bash scripts/build-deps.sh    # libusb, OpenSSL and OpenCV; only needed once
make && make test && make pkg
```

The libraries are linked statically, so the result needs nothing from Homebrew.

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
