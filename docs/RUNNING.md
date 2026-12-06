# Running fpprobe

fpprobe only **reads** from the fingerprint reader: firmware version, chip ID,
factory calibration (OTP) and the pairing records. It cannot erase, flash,
pair or change anything. Commands outside a fixed read-only list are refused
before they reach USB. Windows Hello is not affected.

## 1. Unpack

GitHub wraps the download in a zip. Inside is `fpprobe-macos-x86_64.tar.gz`
(a tar keeps the program executable). In Terminal:

```sh
cd ~/Downloads
unzip fpprobe-macos-x86_64.zip     # skip if Safari already unzipped it
mkdir -p fpprobe && tar -xzf fpprobe-macos-x86_64.tar.gz -C fpprobe
cd fpprobe
xattr -dr com.apple.quarantine .
```

## 2. Run

```sh
./fpprobe | tee ~/Desktop/fpprobe-report.txt
```

It takes a few seconds. Send `fpprobe-report.txt` from your Desktop.

## If something goes wrong

| Message | Try |
|---|---|
| "could not open it" / "try again with sudo" | `sudo ./fpprobe \| tee ~/Desktop/fpprobe-report.txt` |
| "did not answer GetEvkVersion" | `./fpprobe -v 2> ~/Desktop/fpprobe-debug.txt \| tee ~/Desktop/fpprobe-report.txt` and send both files |
| "no Goodix ... reader found" | check `ioreg -p IOUSB` still lists "Goodix Fingerprint Device" |

`-v` prints every USB frame. Replies that carry pairing data are cut to their
header, so the debug file is safe to share.
