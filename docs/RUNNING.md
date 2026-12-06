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
| `--handshake` | open a TLS session with the stored key (proves the key works; writes nothing) |
| `--capture` | bring the sensor up and save one image you can look at (writes nothing persistent) |
| `--backup FILE` | save a read-only snapshot and stop |
| `-v` | print USB frames (key material redacted) |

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
