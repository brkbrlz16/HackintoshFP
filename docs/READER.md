# The sensor (Goodix 27c6:5125)

Technical notes for anyone working on this sensor.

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

## The test suite

`make test` runs the protocol code against a simulated reader: frame
encoding against captured frames, the read-only allowlist, the key envelope
against an independent Python implementation, and every probe outcome
(shaped like the real reader, Windows-paired, never paired, Linux-paired,
damaged key, bootloader mode, silent reader), the DPAPI header parser and
the key check.
