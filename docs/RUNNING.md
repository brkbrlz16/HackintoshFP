# Running the tools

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
sudo ./fpmatch --enroll index          # 12 presses for finger "index" (-n to change)
sudo ./fpmatch --verify                # press once; matches against all fingers
sudo ./fpmatch --list
sudo ./fpmatch --delete index
```

During enrollment, lift your finger completely when told to, and shift it a
little each time (left/right/up/down, tip, sides): the sensor is only 80x64,
so the template needs several overlapping views of the finger. A press in the
same spot as an earlier one is rejected ("same spot as before") and doesn't
count. That cut-off is `GOODIX_ENROLL_DUP_SCORE` (default 2000).

`--verify` gives you up to 3 presses (lift between them), like Touch ID's
retries. Images are prepared the same way as Rockytkg's driver: the no-finger
baseline is subtracted and the background flattened before matching. Templates
enrolled with 0.8 or earlier were made without that, so re-enroll after
updating. To compare, `GOODIX_IMGPROC_BASELINE=0` / `GOODIX_IMGPROC_FLATFIELD=0`
switch those steps off.

To see what the matcher sees, run with `FPMATCH_DUMP=1` (e.g.
`sudo FPMATCH_DUMP=1 ./fpmatch --verify`): every processed capture is saved to
`~/Desktop/fpmatch-dump/` as a PGM.

If genuine presses score below the threshold, tune it per-reader with
`GOODIX_SIGFM_SCORE_THRESHOLD` (lower = more lenient), e.g.
`sudo GOODIX_SIGFM_SCORE_THRESHOLD=6 ./fpmatch --verify`, and tell me the
scores so I can set a sensible default.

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
