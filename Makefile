# HackintoshFP - tools for the Goodix 27c6:5125 reader
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   make        build build/fpprobe (read-only) and build/fppair (pairing)
#   make test   build and run the tests against a simulated reader
#   make clean

CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Isrc
BUILD  := build

CORE_SRC  := src/fp_proto.c src/fp_wb.c src/fp_dpapi.c src/fp_probe.c
PROBE_SRC := $(CORE_SRC) src/fp_usb.c src/fpprobe.c
PAIR_SRC  := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c src/fp_usb.c src/fppair.c
TEST_SRC  := $(CORE_SRC) src/fp_pair.c src/fp_tls.c src/fp_img.c src/fp_capture.c tests/mock_dev.c tests/test_main.c
HEADERS   := $(wildcard src/*.h tests/*.h)

UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
  LIBUSB_PREFIX  ?= $(shell brew --prefix libusb 2>/dev/null)
  OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
  USB_CFLAGS    := -I$(LIBUSB_PREFIX)/include/libusb-1.0
  CRYPTO_CFLAGS := -I$(OPENSSL_PREFIX)/include
  FRAMEWORKS    := -lobjc -framework IOKit -framework CoreFoundation -framework Security
  # Linked statically, so the binaries run on a Mac without Homebrew.
  PROBE_LIBS := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  PAIR_LIBS  := $(LIBUSB_PREFIX)/lib/libusb-1.0.a $(OPENSSL_PREFIX)/lib/libssl.a \
                $(OPENSSL_PREFIX)/lib/libcrypto.a $(FRAMEWORKS)
  TEST_LIBS  := $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a
  SIGN       := codesign --force --sign -
else
  USB_CFLAGS    := $(shell pkg-config --cflags libusb-1.0 2>/dev/null)
  CRYPTO_CFLAGS :=
  PROBE_LIBS    := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lcrypto
  PAIR_LIBS     := $(shell pkg-config --libs libusb-1.0 2>/dev/null) -lssl -lcrypto
  TEST_LIBS     := -lssl -lcrypto
  SIGN          := true
endif

.PHONY: all test clean

all: $(BUILD)/fpprobe $(BUILD)/fppair

$(BUILD)/fpprobe: $(PROBE_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(USB_CFLAGS) $(CRYPTO_CFLAGS) -o $@ $(PROBE_SRC) $(PROBE_LIBS)
	$(SIGN) $@

$(BUILD)/fppair: $(PAIR_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(USB_CFLAGS) $(CRYPTO_CFLAGS) -o $@ $(PAIR_SRC) $(PAIR_LIBS)
	$(SIGN) $@

$(BUILD)/fptests: $(TEST_SRC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -Itests -o $@ $(TEST_SRC) $(TEST_LIBS)

test: $(BUILD)/fptests
	./$(BUILD)/fptests

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD) dist
