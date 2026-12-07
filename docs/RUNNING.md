# Running the tools

> **New in 0.11:** a background service that does all of this for you and
> adds fingerprint for `sudo`. See `docs/DAEMON.md`. The tools below still work
> for diagnosis.


Two programs:

- **fpprobe** - read-only. Reports firmware, chip ID, calibration and the
  pairing records. Cannot erase, flash, pair or change anything.
- **fppair** - gives macOS its own pairing key. It writes **one** thing, the
  reader's key slot, and only when you pass `--write`. It can never erase,
  flash or change firmware/calibration (those commands are refused in code).

Both refuse any command outside their allowed set before it reaches USB.

## 1. Unpack

GitHub wraps the download in a zip. Inside is `hackintoshfp-macos-x86_64.tar.gz`
(a tar keeps the programs executable). In Terminal:

```sh
cd ~/Downloads
unzip hackintoshfp-macos-x86_64.zip     # skip if Safari already unzipped it
mkdir -p hackintoshfp && tar -xzf hackintoshfp-macos-x86_64.tar.gz -C hackintoshfp
cd hackintoshfp
xattr -dr com.apple.quarantine .
```

## 2. fpprobe (read-only, safe to run any time)

```sh
./fpprobe | tee ~/Desktop/fpprobe-report.txt
```

| Option | What it does |
|---|---|
| `-v` | print every USB frame to stderr |
| `--save-seal FILE` | save the sealed pairing record to FILE |
| `--check-key FILE` | report whether the reader uses the key in FILE (computation only) |

## 3. fppair (writes the pairing key)

Dry run first - it changes nothing and shows exactly what a write would do:

```sh
sudo ./fppair
```

When you are ready to give macOS its own pairing:

```sh
sudo ./fppair --write | tee ~/Desktop/fppair-write.txt
```

This generates a key, writes it to the reader's key slot, confirms the reader
accepted it (via the reader's own key hash), and stores the key on the Mac
(root only). It saves a read-only snapshot next to your home folder first.
**After this, Windows Hello will re-pair the reader the next time you use
Windows.** Firmware and calibration are untouched; nothing is erased or flashed.

Then test coexistence on your hardware:

1. Boot Windows, sign in with Windows Hello (it re-pairs itself).
2. Boot back to macOS and run:
   ```sh
   sudo ./fppair --check
   ```
   - **MATCH**: clean coexistence - each OS keeps its own pairing.
   - **NO MATCH**: Windows took the reader; `sudo ./fppair --write` takes it back.

| Option | What it does |
|---|---|
| (none) | dry run: snapshot + explain, write nothing |
| `--write` | generate, write and verify the macOS pairing key |
| `--check` | is the macOS key still the one the reader uses? |
| `--ensure` | pair only if the reader isn't already on the macOS key (no needless re-pair) |
| `--handshake` | open a TLS session with the stored key (proves the key works; writes nothing) |
| `--capture` | expose one frame on command and save it (direct; writes nothing persistent) |
| `--scan` | finger-detection capture: baseline, then capture when you press (writes nothing persistent) |
| `--backup FILE` | save a read-only snapshot and stop |
| `-v` | print USB frames (key material redacted) |

Prefer `--ensure` over `--write` for day-to-day use: `--write` always installs a
new key (fine, but needless churn), while `--ensure` writes only when the reader
isn't already on your macOS key.

Finger-detection capture (the capture enrollment will use):

```sh
sudo ./fppair --scan | tee ~/Desktop/fppair-scan.txt
```

Keep your finger off while it samples the baseline, then press when prompted. On
success it writes `~/Desktop/goodix-scan.pgm`. This is the finicky step; if no
image comes back, re-run with `-v` and send the output so I can tune detection.

## fpmatch: enroll and verify (stage 2)

`fpmatch` turns captures into fingerprint templates and matches them. It needs
OpenCV, which is why the download includes a `libs/` folder next to it - keep
them together. Templates store SIGFM features only, never raw images.

```sh
sudo ./fpmatch --enroll index          # 20 presses in two rounds (-n to change, max 32)
sudo ./fpmatch --verify                # press once; matches against all fingers
sudo ./fpmatch --list
sudo ./fpmatch --delete index
sudo ./fpmatch --recalibrate           # retake the no-finger baseline (rarely needed)
```

**Calibration.** The reader only notices a finger relative to a no-finger
reading. The first run takes one ("Calibrating - keep your finger OFF the
reader") and saves it to `/usr/local/hack-touchid/baseline.bin` once a real
press has proven it clean. After that there's no "keep your finger off" step:
just press, like Touch ID. If a finger was resting on the reader while the
baseline was taken, presses can't register; after 8 seconds without feeling a
finger `fpmatch` says so, retakes the baseline, and keeps waiting, so it never
just sits there. The same happens if the reader keeps triggering on empty
frames.

**Enrollment** has two rounds, like Touch ID: first the middle of the
fingertip, then ("adjust your grip") its edges and tip. Lift completely between
presses and move a little each time: the sensor is only 80x64 pixels (about
4 x 3 mm), so the template is a patchwork of small views. A press in the same
spot as an earlier one is rejected ("same spot as before"); that cut-off is
`GOODIX_ENROLL_DUP_SCORE` (default 50000, about 75% overlap; it was 2000 in
0.10.0, which also threw away presses that were half new).

**Verify** gives you up to 3 presses (lift between them). A score of exactly 0
means that press landed on a part of the finger the template doesn't have yet.

**Learning.** Like Touch ID, a verify that matches confidently (score 150 or
more, `GOODIX_LEARN_MIN_SCORE`) and shows a part of the finger the template
lacks (scores below the duplicate cut-off) is added to that finger ("learned a new part of 'index'"). Up to 16
learned areas are kept per finger, oldest replaced first; your enrollment
presses are never replaced. Presses that don't match are never learned.
`GOODIX_LEARN=0` turns this off.

Accept threshold: `GOODIX_SIGFM_SCORE_THRESHOLD` (default 20, Rockytkg's value).
Other fingers score 0.

Images are prepared the same way as Rockytkg's driver (no-finger baseline
subtracted, background flattened). `GOODIX_IMGPROC_BASELINE=0` /
`GOODIX_IMGPROC_FLATFIELD=0` switch those steps off for comparison.

**Re-enroll after updating to 0.10:** the matcher had a bug (fixed) that threw
away many matching points, so scores are now on a different scale.

To see what the matcher sees, run with `FPMATCH_DUMP=1`, for enroll as well as
verify (e.g. `sudo FPMATCH_DUMP=1 ./fpmatch --enroll index`). Each capture is
saved to `~/Desktop/fpmatch-dump/` twice: `<tag>-<time>-NN.pgm` is what the
matcher sees and `...-raw.pgm` the untouched frame, plus the run's no-finger
baseline as `base-<time>-raw.pgm`. Files from different runs no longer
overwrite each other.

After the handshake works, try capturing an image. Hold a finger on the reader
while it runs:

```sh
sudo ./fppair --capture | tee ~/Desktop/fppair-capture.txt
```

On success it writes `~/Desktop/goodix-image.pgm` (open it in Preview) and the
raw 16-bit frame `goodix-image-raw.bin`. This downloads the sensor's runtime
config (not firmware) and exposes one frame; it writes nothing persistent to
the reader. If no image comes back, re-run with `-v` and send the output.

After a successful `--write`, confirm the encrypted channel actually opens:

```sh
sudo ./fppair --handshake | tee ~/Desktop/fppair-handshake.txt
```

`TLS handshake OK` means the pairing key is correct end to end and the reader
accepts the encrypted channel - the last checkpoint before reading a finger.
It writes nothing to the reader.

## If something goes wrong

| Message | Try |
|---|---|
| "could not open it" / "try again with sudo" | run the same command with `sudo` |
| "did not answer GetEvkVersion" | `./fpprobe -v 2> ~/Desktop/fpprobe-debug.txt \| tee ~/Desktop/fpprobe-report.txt` and send both |
| fppair "did not confirm the new key" | boot Windows once to re-pair (restores Windows Hello), then send the output |

If a write ever leaves the reader unusable on both sides, booting Windows once
lets its Goodix driver re-pair the reader from scratch. The firmware is never
touched by these tools.
